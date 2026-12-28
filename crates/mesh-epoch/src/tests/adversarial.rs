// SPDX-License-Identifier: Apache-2.0

//! Two endpoints talk through a hostile network, from fixed seeds.
//!
//! The network loses, reorders, duplicates, replays, reflects, corrupts and
//! forges cells, goes dark for a while in one or both directions, and the clock
//! sometimes steps back.
//! For every delivery an oracle states the exact verdict WIRE_FORMAT.md calls
//! for, so a receiver that wrongly drops good cells fails just like one that
//! accepts bad ones.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::format;
use std::string::String;
use std::vec::Vec;

use mesh_wire::{CELL_SIZE, Cell, CellType, VERSION_V1};

use super::{Plaintext, Probe, Rng, SESSION, at, key, nonce, pattern};
use crate::duplex::Halves;
use crate::params::Params;
use crate::receiver::Receiver;
use crate::replay::REPLAY_WINDOW;
use crate::sender::Sender;
use crate::{KeySlot, ReceiverState, Reject, TimerOutcome, TransportKey};

/// Short intervals, so that a few thousand steps cross many epochs.
const FAST: Params = Params {
    rekey_interval_ms: 400,
    grace_cap_ms: 120,
};

type Wire = [u8; CELL_SIZE];

/// What the test knows about one direction, kept apart from the code under test.
#[derive(Default)]
struct Ledger {
    sent: HashMap<u64, (Wire, Plaintext)>,
    last_sent: Option<u64>,
    accepted: HashSet<u64>,
    /// Where the receiver should be.
    current_epoch: u64,
    /// The epoch it should still keep a key for, and until when.
    previous: Option<(u64, u64)>,
}

struct Endpoint {
    halves: Halves<Probe>,
    cipher: Probe,
    /// The latest time this endpoint has been shown.
    clock: u64,
    /// Whether the peer acknowledged this sending epoch.
    acked: bool,
    /// Timer rekeys since a matching ACK.
    unheard_rekeys: u32,
}

struct World {
    rng: Rng,
    session_id: [u8; 16],
    ends: [Endpoint; 2],
    /// `ledgers[i]` describes cells sent by endpoint i.
    ledgers: [Ledger; 2],
    in_flight: Vec<(usize, Wire)>,
    captured: Vec<(usize, Wire)>,
    now: u64,
    /// Until when the cells sent by endpoint i are lost.
    dark_until: [u64; 2],
    seen: BTreeMap<String, u32>,
}

fn session(rng: &mut Rng, toy: bool) -> ([u8; 16], [Endpoint; 2], [Ledger; 2]) {
    let session_id = core::array::from_fn(|_| rng.next() as u8);
    let keys: [[u8; 32]; 2] = [(); 2].map(|()| core::array::from_fn(|_| rng.next() as u8));
    // Often start just before the 2^16 boundary, so the count trigger fires.
    let starts = [(); 2].map(|()| {
        let sequence = if rng.below(2) == 0 { 0 } else { 0xfff0 };
        nonce(rng.below(3) as u64, sequence + rng.below(16) as u16)
    });
    let ends = [0, 1].map(|me| {
        let peer = 1 - me;
        let cipher = Probe {
            toy,
            ..Probe::default()
        };
        let key = |index: usize| TransportKey::from_bytes(keys[index]);
        let sender =
            Sender::starting_at(cipher.clone(), key(me), session_id, starts[me], FAST, at(0));
        let receiver = Receiver::starting_at(
            cipher.clone(),
            key(peer),
            session_id,
            starts[peer].epoch(),
            FAST,
            at(0),
        );
        Endpoint {
            halves: Halves { sender, receiver },
            cipher,
            clock: 0,
            acked: false,
            unheard_rekeys: 0,
        }
    });
    let ledgers = starts.map(|start| Ledger {
        current_epoch: start.epoch(),
        ..Ledger::default()
    });
    (session_id, ends, ledgers)
}

impl World {
    fn new(round: u64, toy: bool) -> Self {
        let mut rng = Rng::new(round);
        let (session_id, ends, ledgers) = session(&mut rng, toy);
        Self {
            rng,
            session_id,
            ends,
            ledgers,
            in_flight: Vec::new(),
            captured: Vec::new(),
            now: 0,
            dark_until: [0; 2],
            seen: BTreeMap::new(),
        }
    }

    fn note(&mut self, event: impl Into<String>) {
        *self.seen.entry(event.into()).or_default() += 1;
    }

    /// A reading for endpoint `me`, now and then earlier than the last one.
    fn read_clock(&mut self, me: usize) -> u64 {
        let reading = if self.rng.below(20) == 0 {
            self.note("clock stepped back");
            self.now.saturating_sub(self.rng.below(500) as u64)
        } else {
            self.now
        };
        self.ends[me].clock = self.ends[me].clock.max(reading);
        reading
    }

    fn send(&mut self, me: usize) {
        let mut plaintext = pattern();
        for byte in plaintext.iter_mut().take(32) {
            *byte = self.rng.next() as u8;
        }
        let reading = self.read_clock(me);
        let before = self.ends[me].halves.sender.state();
        // Piggyback the highest epoch actually received on the reverse path.
        let echo = self.ledgers[1 - me].accepted.iter().max().map(|n| n >> 16);
        assert_eq!(self.ends[me].halves.receiver.epoch_echo(), echo);
        let echo = echo.unwrap_or(u64::MAX);
        plaintext[..8].copy_from_slice(&echo.to_le_bytes());
        let cell = match self.ends[me].halves.seal(&plaintext, at(reading)) {
            Ok(cell) => cell,
            Err(crate::SendError::RehandshakeRequired) => {
                assert!(!self.ends[me].acked);
                assert_eq!(before.next_sequence, Some(u16::MAX));
                self.note("missing ACK at count limit");
                self.rehandshake();
                return;
            }
            Err(e) => panic!("{e:?}"),
        };
        let after = self.ends[me].halves.sender.state();

        // Strictly increasing within a session: no nonce is ever reused.
        let nonce = cell.nonce();
        let ledger = &mut self.ledgers[me];
        assert!(ledger.last_sent.is_none_or(|last| nonce > last));
        assert_ne!(nonce, u64::MAX);
        ledger.last_sent = Some(nonce);
        ledger.sent.insert(nonce, (*cell.as_bytes(), plaintext));

        let by_count = nonce & 0xffff == 0xffff;
        let by_timer = nonce >> 16 != before.current_epoch;
        assert_eq!(
            after.current_epoch - before.current_epoch,
            u64::from(by_count) + u64::from(by_timer)
        );
        if by_timer {
            self.timer_rekeyed(me);
        }
        if by_count {
            assert!(self.ends[me].acked);
            self.note("count rekey");
            self.ends[me].acked = false;
        }
        assert_eq!(after.epoch_acked, self.ends[me].acked);

        self.captured.push((me, *cell.as_bytes()));
        if self.now < self.dark_until[me] {
            let both = self.now < self.dark_until[1 - me];
            self.note(if both {
                "lost in outage"
            } else {
                "lost in one direction"
            });
        } else {
            self.in_flight.push((1 - me, *cell.as_bytes()));
        }
    }

    fn timer_rekeyed(&mut self, me: usize) {
        self.note("timer rekey");
        assert!(self.ends[me].acked, "the timer fired without ACK");
        self.ends[me].acked = false;
        self.ends[me].unheard_rekeys += 1;
        assert!(self.ends[me].unheard_rekeys <= 1, "timer drift above one");
    }

    fn tick(&mut self, me: usize) {
        let reading = self.read_clock(me);
        let outcome = self.ends[me].halves.tick(at(reading)).unwrap();
        match outcome {
            TimerOutcome::Idle => {}
            TimerOutcome::Held => {
                assert!(!self.ends[me].acked, "held despite ACK");
                self.note("timer held");
            }
            TimerOutcome::Rekeyed => self.timer_rekeyed(me),
        }
        self.check_grace(me);
    }

    fn check_grace(&self, me: usize) {
        let state = self.ends[me].halves.receiver.state();
        if let Some(expires_at) = state.prev_expires_at {
            assert!(self.ends[me].clock < expires_at.as_millis());
            assert!(expires_at.as_millis() <= self.ends[me].clock + FAST.grace_cap_ms);
        }
        assert_eq!(state.prev_epoch.is_some(), state.prev_expires_at.is_some());
        assert!(
            state
                .next_key_epoch
                .is_none_or(|epoch| epoch == state.current_epoch + 1)
        );
    }

    /// The verdict the spec calls for, worked out from the ledger alone.
    fn oracle(&mut self, to: usize, cell: &Cell) -> Result<KeySlot, Reject> {
        let clock = self.ends[to].clock;
        let ledger = &mut self.ledgers[1 - to];
        if cell.cell_type() != CellType::Transport {
            return Err(Reject::NotTransport);
        }
        if cell.routing_context() != &self.session_id {
            return Err(Reject::WrongSession);
        }
        let nonce = cell.nonce();
        if nonce == u64::MAX {
            return Err(Reject::ReservedNonce);
        }
        let genuine = ledger
            .sent
            .get(&nonce)
            .is_some_and(|(wire, _)| wire == cell.as_bytes());
        let verdict = |slot| {
            if genuine {
                Ok(slot)
            } else {
                Err(Reject::AuthFailed)
            }
        };
        // Judged from every nonce ever accepted, not from the window's bits.
        let replayed = || {
            let highest = ledger
                .accepted
                .iter()
                .filter(|&&accepted| accepted >> 16 == nonce >> 16)
                .max();
            ledger.accepted.contains(&nonce)
                || highest
                    .is_some_and(|&highest| highest > nonce && highest - nonce >= REPLAY_WINDOW)
        };

        let epoch = nonce >> 16;
        if epoch > ledger.current_epoch + 1 {
            Err(Reject::EpochJump)
        } else if epoch == ledger.current_epoch + 1 {
            if genuine {
                ledger.previous = Some((ledger.current_epoch, clock + FAST.grace_cap_ms));
                ledger.current_epoch = epoch;
            }
            verdict(KeySlot::Next)
        } else if epoch == ledger.current_epoch {
            if replayed() {
                return Err(Reject::Replay);
            }
            verdict(KeySlot::Current)
        } else if ledger
            .previous
            .is_some_and(|(previous, _)| previous == epoch)
        {
            if replayed() {
                return Err(Reject::Replay);
            }
            verdict(KeySlot::Previous)
        } else {
            Err(Reject::Replay)
        }
    }

    fn deliver(&mut self, to: usize, wire: &Wire) {
        let Ok(cell) = Cell::parse(wire) else {
            self.note("rejected by codec");
            return;
        };
        let reading = self.read_clock(to);
        let clock = self.ends[to].clock;

        // What the receiver should look like if only time had passed.
        let ledger = &mut self.ledgers[1 - to];
        ledger.previous = ledger.previous.filter(|&(_, until)| clock < until);
        let idle = ReceiverState {
            current_epoch: ledger.current_epoch,
            prev_epoch: ledger.previous.map(|(epoch, _)| epoch),
            prev_expires_at: ledger.previous.map(|(_, until)| at(until)),
            ..self.ends[to].halves.receiver.state()
        };
        let expected = self.oracle(to, &cell);

        let sender_before = self.ends[to].halves.sender.state();
        let opens_before = self.ends[to].cipher.calls.open.get();
        let result = self.ends[to].halves.open(&cell, at(reading));
        let opens = self.ends[to].cipher.calls.open.get() - opens_before;
        let after = self.ends[to].halves.receiver.state();
        let sender_after = self.ends[to].halves.sender.state();

        let verdict = result.as_ref().map(|opened| opened.slot()).map_err(|e| *e);
        assert_eq!(verdict, expected, "nonce {:#x} at {clock}", cell.nonce());
        self.note(format!("{verdict:?}"));
        self.check_grace(to);

        // One AEAD check if a key was tried, none otherwise.
        let tried_a_key = matches!(verdict, Ok(_) | Err(Reject::AuthFailed));
        assert_eq!(opens, u32::from(tried_a_key));

        match result {
            Ok(opened) => {
                let ledger = &mut self.ledgers[1 - to];
                assert!(ledger.accepted.insert(cell.nonce()), "accepted twice");
                assert_eq!(opened.plaintext(), &ledger.sent[&cell.nonce()].1);
                if opened.slot() == KeySlot::Next {
                    assert_eq!(after.current_epoch, idle.current_epoch + 1);
                    assert_eq!(after.prev_epoch, Some(idle.current_epoch));
                    assert_eq!(after.prev_expires_at, Some(at(clock + FAST.grace_cap_ms)));
                    assert_eq!(after.next_key_epoch, None);
                } else {
                    assert_eq!(after.current_epoch, idle.current_epoch);
                    assert_eq!(after.prev_expires_at, idle.prev_expires_at);
                }
                assert_eq!(sender_before, sender_after);
                let echo = u64::from_le_bytes(opened.plaintext()[..8].try_into().unwrap());
                if echo == sender_before.current_epoch {
                    self.ends[to].unheard_rekeys = 0;
                    self.ends[to].acked = true;
                }
                self.ends[to]
                    .halves
                    .sender
                    .on_epoch_ack(echo, at(reading))
                    .unwrap();
                let sender_after = self.ends[to].halves.sender.state();
                if sender_after.current_epoch != sender_before.current_epoch {
                    self.note("held timer released");
                    self.timer_rekeyed(to);
                }
            }
            Err(_) => {
                let claims_next = cell.nonce() >> 16 == idle.current_epoch + 1;
                let mut comparable = after;
                if claims_next {
                    comparable.next_key_epoch = idle.next_key_epoch;
                }
                assert_eq!(comparable, idle, "a rejected cell changed state");
                assert_eq!(
                    (sender_after.current_epoch, sender_after.epoch_acked),
                    (sender_before.current_epoch, sender_before.epoch_acked),
                    "a rejected cell counted as an acknowledgement"
                );
            }
        }
    }

    /// Builds something the network made up and delivers it.
    fn attack(&mut self) {
        let to = self.rng.below(2);
        let epoch = self.ends[to].halves.receiver.state().current_epoch;
        let sequence = self.rng.next() & 0xffff;
        let wire = match self.rng.below(8) {
            // Anything seen before, in this session or an earlier one. Half of
            // these go back to whoever sent them.
            0 | 1 if !self.captured.is_empty() => {
                let recent = self.captured.len().min(200);
                let index = self.captured.len() - 1 - self.rng.below(recent);
                let (from, wire) = self.captured[index];
                self.deliver(1 - from, &wire);
                self.deliver(from, &wire);
                return;
            }
            // A real cell with one bit changed, in the header or anywhere.
            2 | 3 if !self.captured.is_empty() => {
                let recent = self.captured.len().min(20);
                let (_, mut wire) = self.captured[self.captured.len() - 1 - self.rng.below(recent)];
                let span = if self.rng.below(2) == 0 {
                    28
                } else {
                    CELL_SIZE
                };
                wire[self.rng.below(span)] ^= 1 << self.rng.below(8);
                wire
            }
            // Noise with a valid header and a chosen epoch.
            kind => {
                let target = match kind {
                    4 => epoch + 1,
                    5 => epoch + 2 + self.rng.next() % 1000,
                    _ => epoch.saturating_sub(self.rng.next() % 3),
                };
                let cell_type = match self.rng.below(10) {
                    0 => CellType::Handshake,
                    1 => CellType::Relay,
                    _ => CellType::Transport,
                };
                let mut cell = Cell::new(VERSION_V1, cell_type).unwrap();
                cell.set_routing_context(&self.session_id);
                cell.set_nonce(if self.rng.below(50) == 0 {
                    u64::MAX
                } else {
                    target << 16 | sequence
                });
                for byte in cell.payload_mut().iter_mut().step_by(37) {
                    *byte = self.rng.next() as u8;
                }
                // Sometimes a flood, to exercise the cached key.
                if kind == 4 && self.rng.below(2) == 0 {
                    for _ in 0..8 {
                        self.deliver(to, cell.as_bytes());
                    }
                }
                *cell.as_bytes()
            }
        };
        self.deliver(to, &wire);
    }

    fn stranded(&self) -> bool {
        (0..2).any(|me| {
            let sender = self.ends[me].halves.sender.state();
            let receiver = self.ends[1 - me].halves.receiver.state();
            sender.current_epoch > receiver.current_epoch + 1
        })
    }

    /// New keys, new session id. Old cells stay in flight and captured.
    fn rehandshake(&mut self) {
        let toy = self.ends[0].cipher.toy;
        (self.session_id, self.ends, self.ledgers) = session(&mut self.rng, toy);
        self.now = 0;
        self.dark_until = [0; 2];
        self.note("re-handshake");
    }

    fn step(&mut self) {
        self.now += self.rng.below(12) as u64;
        match self.rng.below(100) {
            0..40 => {
                let me = self.rng.below(2);
                self.send(me);
            }
            40..75 if !self.in_flight.is_empty() => {
                let index = self.rng.below(self.in_flight.len());
                let (to, wire) = self.in_flight.swap_remove(index);
                self.deliver(to, &wire);
                if self.rng.below(10) == 0 {
                    self.deliver(to, &wire);
                }
            }
            75..85 => self.attack(),
            85..95 => {
                let me = self.rng.below(2);
                self.tick(me);
            }
            95 => {
                self.in_flight.clear();
                self.note("burst loss");
            }
            96 if self.rng.below(4) == 0 => {
                self.dark_until = [self.now + FAST.rekey_interval_ms * 3; 2];
                self.note("outage");
            }
            97 if self.rng.below(4) == 0 => {
                let me = self.rng.below(2);
                self.dark_until[me] = self.now + FAST.rekey_interval_ms * 3;
                self.note("one-way outage");
            }
            98 if self.rng.below(10) == 0 => self.rehandshake(),
            _ => {}
        }
    }
}

fn run(rounds: u64, steps: usize, toy: bool) -> BTreeMap<String, u32> {
    let mut seen = BTreeMap::new();
    for round in 0..rounds {
        let mut world = World::new(round, toy);
        for _ in 0..steps {
            world.step();
            assert!(!world.stranded());
        }
        for (event, count) in world.seen {
            *seen.entry(event).or_default() += count;
        }
    }
    seen
}

/// Every one of these must actually happen, or the sweep proves nothing.
const MUST_OCCUR: [&str; 21] = [
    "Ok(Current)",
    "Ok(Previous)",
    "Ok(Next)",
    "Err(NotTransport)",
    "Err(WrongSession)",
    "Err(ReservedNonce)",
    "Err(EpochJump)",
    "Err(Replay)",
    "Err(AuthFailed)",
    "rejected by codec",
    "count rekey",
    "missing ACK at count limit",
    "timer rekey",
    "timer held",
    "held timer released",
    "burst loss",
    "lost in outage",
    "one-way outage",
    "lost in one direction",
    "clock stepped back",
    "re-handshake",
];

#[test]
fn chaos_matches_the_oracle_at_every_step() {
    let seen = run(12, 5_000, true);
    for event in MUST_OCCUR {
        let count = seen.get(event).copied().unwrap_or(0);
        assert!(count >= 20, "{event}: only {count} in {seen:#?}");
    }
}

#[test]
fn chaos_with_the_real_cipher() {
    let seen = run(3, 800, false);
    for event in ["Ok(Current)", "Ok(Next)", "Err(Replay)", "Err(AuthFailed)"] {
        assert!(seen.contains_key(event), "{event} missing in {seen:#?}");
    }
}

/// Flips each of the 9600 bits of a genuine cell in turn.
#[test]
fn every_single_bit_flip_is_rejected() {
    let cipher = Probe::toy();
    let params = Params::V1;
    let mut sender =
        Sender::starting_at(cipher.clone(), key(), SESSION, nonce(6, 100), params, at(0));
    let mut receiver = Receiver::starting_at(cipher, key(), SESSION, 6, params, at(0));
    let genuine = sender.seal(&pattern(), at(0)).unwrap();
    let before = receiver.state();

    for bit in 0..CELL_SIZE * 8 {
        let mut wire = *genuine.as_bytes();
        wire[bit / 8] ^= 1 << (bit % 8);
        if let Ok(cell) = Cell::parse(&wire) {
            assert!(receiver.open(&cell, at(0)).is_err(), "bit {bit} accepted");
        }
        let after = receiver.state();
        assert_eq!(after.current_epoch, before.current_epoch);
        assert_eq!(after.highest_nonce, before.highest_nonce);
        assert_eq!(after.prev_epoch, None);
    }
    assert_eq!(
        receiver.open(&genuine, at(0)).unwrap().plaintext(),
        &pattern()
    );
}

/// The same for the real cipher: the whole header, and a sample of the rest.
#[test]
fn bit_flips_against_the_real_cipher() {
    let mut sender = Sender::new(Probe::default(), key(), SESSION, Params::V1, at(0));
    let mut receiver = Receiver::new(Probe::default(), key(), SESSION, Params::V1, at(0));
    let genuine = sender.seal(&pattern(), at(0)).unwrap();
    let header = 0..28 * 8;
    let payload = (28 * 8..CELL_SIZE * 8).step_by(61);
    let tag = CELL_SIZE * 8 - 128..CELL_SIZE * 8;
    for bit in header.chain(payload).chain(tag) {
        let mut wire = *genuine.as_bytes();
        wire[bit / 8] ^= 1 << (bit % 8);
        if let Ok(cell) = Cell::parse(&wire) {
            assert!(receiver.open(&cell, at(0)).is_err(), "bit {bit} accepted");
        }
    }
    receiver.open(&genuine, at(0)).unwrap();
}

/// Many checks share one derivation.
#[test]
fn forged_next_epoch_flood_is_bounded() {
    let cipher = Probe::toy();
    let mut receiver = Receiver::new(cipher.clone(), key(), SESSION, Params::V1, at(0));
    let mut forged = Cell::new(VERSION_V1, CellType::Transport).unwrap();
    forged.set_routing_context(&SESSION);
    forged.set_nonce(1 << 16);

    let seconds = 20;
    for now in 0..seconds * 1000 {
        for _ in 0..3 {
            receiver.open(&forged, at(now)).unwrap_err();
        }
    }
    assert_eq!(cipher.calls.open.get(), (seconds * 3000) as u32);
    assert_eq!(cipher.calls.rekey.get(), 1);
    assert_eq!(receiver.state().current_epoch, 0);
}
