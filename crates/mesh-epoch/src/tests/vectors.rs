// SPDX-License-Identifier: Apache-2.0

//! Exercise the same events as the independent reference model. Arbitrary
//! starting nonces and cipher instrumentation stay private to this test.
use super::required_vectors::{first_cell, forged, sender_from};
use super::{Probe, SESSION, at, pattern};
use crate::cipher::{ChaChaPoly, TransportCipher};
use crate::{
    Instant, KEY_SIZE, Nonce, Reject, SendError, TransportKey, params::Params, receiver::Receiver,
    replay::REPLAY_WINDOW, sender::Sender,
};
use mesh_conformance::rekey::*;
use mesh_wire::Cell;
use std::format;

fn parse(s: &str) -> u64 {
    u64::from_str_radix(s.strip_prefix("0x").unwrap(), 16).unwrap()
}

/// One handshake's session id and keys. No two handshakes share either.
#[derive(Clone, Copy)]
struct Session(u8);

impl Session {
    fn id(self) -> [u8; 16] {
        SESSION.map(|byte| byte ^ self.0)
    }

    fn key_at(self, epoch: u64) -> TransportKey {
        let first = TransportKey::from_bytes([self.0; KEY_SIZE]);
        (0..epoch).fold(first, |key, _| ChaChaPoly.rekey(&key).unwrap())
    }

    fn receiver(self, cipher: Probe, epoch: u64, now: Instant) -> Receiver<Probe> {
        let key = self.key_at(epoch);
        Receiver::starting_at(cipher, key, self.id(), epoch, Params::V1, now)
    }

    fn cell(self, nonce: Nonce) -> Cell {
        let key = self.key_at(nonce.epoch());
        let sender = Sender::starting_at(ChaChaPoly, key, self.id(), nonce, Params::V1, at(0));
        first_cell(sender)
    }

    fn forged(self, nonce: Nonce) -> Cell {
        let mut cell = forged(nonce);
        cell.set_routing_context(&self.id());
        cell
    }
}

#[test]
fn production_rekey_vectors() {
    let file = load();
    assert!(!file.tests.is_empty());
    let p = Params::V1;
    assert_eq!(file.spec_parameters.rekey_interval_ms, p.rekey_interval_ms);
    assert_eq!(file.spec_parameters.grace_cap_ms, p.grace_cap_ms);
    assert_eq!(file.parameters.replay_window, REPLAY_WINDOW);
    for case in file.tests {
        match case {
            Test::Receiver {
                id,
                initial_state,
                events,
                ..
            } => receive(&id, initial_state.current_epoch, events),
            Test::Sender {
                id,
                initial_state,
                events,
                ..
            } => send(&id, initial_state, events),
        }
    }
}

fn receive(id: &str, epoch: u64, events: std::vec::Vec<ReceiverEvent>) {
    let probe = Probe::default();
    let mut session = Session(0);
    let mut rx = session.receiver(probe.clone(), epoch, at(0));
    for (i, event) in events.into_iter().enumerate() {
        let expected = match event {
            ReceiverEvent::Tick { t_ms, expect, .. } => {
                rx.tick(at(t_ms));
                expect.state
            }
            ReceiverEvent::Rehandshake { t_ms, expect, .. } => {
                let old = session.cell(Nonce::from_u64(0));
                session.0 += 1;
                rx = session.receiver(probe.clone(), 0, at(t_ms));
                assert_eq!(rx.open(&old, at(t_ms)).unwrap_err(), Reject::WrongSession);
                expect.state
            }
            ReceiverEvent::Cell {
                t_ms,
                nonce,
                auth_ok,
                expect,
                ..
            } => {
                let n = Nonce::from_u64(parse(&nonce));
                let wire = if auth_ok {
                    session.cell(n)
                } else {
                    session.forged(n)
                };
                let current = rx.state().current_epoch;
                let before = probe.calls.open.get();
                let verdict = match rx.open(&wire, at(t_ms)) {
                    Ok(opened) => {
                        assert_eq!(opened.plaintext(), &pattern());
                        Verdict::Accept
                    }
                    Err(Reject::Replay) => Verdict::DropReplay,
                    Err(Reject::EpochJump) => Verdict::DropEpochJump,
                    Err(Reject::AuthFailed) => Verdict::DropAuthFail,
                    Err(e) => panic!("{id} event {i}: {e:?}"),
                };
                let slot = match probe.calls.open.get() - before {
                    0 => AeadKey::None,
                    1 if n.epoch() == current => AeadKey::Current,
                    1 if n.epoch() == current + 1 => AeadKey::Next,
                    1 if n.epoch() + 1 == current => AeadKey::Prev,
                    _ => panic!("{id} event {i}: unexpected AEAD checks"),
                };
                assert_eq!(
                    (verdict, slot),
                    (expect.verdict, expect.aead_key),
                    "{id} event {i}"
                );
                expect.state
            }
        };
        let s = rx.state();
        assert_eq!(
            ReceiverStateView {
                current_epoch: s.current_epoch,
                highest_nonce: s.highest_nonce.map(|n| format!("0x{:016x}", n.as_u64())),
                prev_epoch: s.prev_epoch,
                prev_expires_at_ms: s.prev_expires_at.map(Instant::as_millis),
                next_key_epoch: s.next_key_epoch,
            },
            expected,
            "{id} event {i}"
        );
    }
}

fn send(id: &str, initial: SenderState, events: std::vec::Vec<SenderEvent>) {
    assert_eq!(initial.epoch_started_at_ms, 0);
    assert!(!initial.epoch_acked);
    let mut tx = sender_from(super::nonce(
        initial.current_epoch,
        initial.next_seq.unwrap().try_into().unwrap(),
    ));
    for (i, event) in events.into_iter().enumerate() {
        let epoch = tx.state().current_epoch;
        let (result, expect) = match event {
            SenderEvent::Send { t_ms, expect, .. } => {
                let sealed = tx.seal(&pattern(), at(t_ms));
                (sealed.map(|cell| Some(cell.nonce())), expect)
            }
            SenderEvent::Tick { t_ms, expect, .. } => (tx.tick(at(t_ms)).map(|_| None), expect),
            SenderEvent::EpochAck {
                epoch,
                t_ms,
                expect,
                ..
            } => (tx.on_epoch_ack(epoch, at(t_ms)).map(|_| None), expect),
        };
        let (emitted, stopped) = match result {
            Ok(emitted) => (emitted, false),
            Err(SendError::RehandshakeRequired) => (None, true),
            Err(e) => panic!("{id} event {i}: {e:?}"),
        };
        assert_eq!(stopped, expect.rehandshake_required, "{id} event {i}");
        let s = tx.state();
        assert_eq!(
            emitted,
            expect.emitted_nonce.as_deref().map(parse),
            "{id} event {i}"
        );
        assert_eq!(s.current_epoch != epoch, expect.rekeyed, "{id} event {i}");
        assert_eq!(s.timer_held, expect.timer_held, "{id} event {i}");
        assert_eq!(
            SenderState {
                current_epoch: s.current_epoch,
                next_seq: s.next_sequence.map(u64::from),
                epoch_started_at_ms: s.epoch_started_at.as_millis(),
                epoch_acked: s.epoch_acked,
            },
            expect.state,
            "{id} event {i}"
        );
    }
}
