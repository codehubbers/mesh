// SPDX-License-Identifier: Apache-2.0

//! The twelve "Required test vectors" of WIRE_FORMAT.md, then the edge cases
//! around them. The real cipher runs everywhere except in the tests that walk
//! through a whole epoch, which would take too long in a debug build.

use std::format;
use std::rc::Rc;
use std::vec::Vec;

use mesh_wire::{Cell, CellType, PAYLOAD_SIZE, VERSION_V1};

use super::{Probe, SESSION, at, key, key_at, nonce, pattern};
use crate::cipher::{ChaChaPoly, CipherError, PLAINTEXT_SIZE, TransportCipher};
use crate::params::Params;
use crate::receiver::Receiver;
use crate::replay::REPLAY_WINDOW;
use crate::sender::Sender;
use crate::{Duplex, KeySlot, Nonce, Reject, SendError, SharedKey, TimerOutcome, TransportKey};

const INTERVAL: u64 = Params::V1.rekey_interval_ms;
const GRACE: u64 = Params::V1.grace_cap_ms;

pub(super) fn sender_from(first: Nonce) -> Sender<ChaChaPoly> {
    let key = key_at(first.epoch());
    Sender::starting_at(ChaChaPoly, key, SESSION, first, Params::V1, at(0))
}

fn receiver_at(epoch: u64) -> Receiver<Probe> {
    Receiver::starting_at(
        Probe::default(),
        key_at(epoch),
        SESSION,
        epoch,
        Params::V1,
        at(0),
    )
}

/// A genuine cell for any nonce, independent of any running sender.
fn cell(nonce: Nonce) -> Cell {
    first_cell(sender_from(nonce))
}

/// The first cell of any sender. Sequence 0xFFFF needs a confirmed epoch.
pub(super) fn first_cell(mut tx: Sender<ChaChaPoly>) -> Cell {
    let state = tx.state();
    if state.next_sequence == Some(u16::MAX) {
        tx.on_epoch_ack(state.current_epoch, at(0)).unwrap();
    }
    tx.seal(&pattern(), at(0)).unwrap()
}

/// A cell with the right session id and a chosen nonce, but no valid tag.
pub(super) fn forged(nonce: Nonce) -> Cell {
    let mut cell = Cell::new(VERSION_V1, CellType::Transport).unwrap();
    cell.set_routing_context(&SESSION);
    cell.set_nonce(nonce.as_u64());
    cell
}

fn open(receiver: &mut Receiver<Probe>, cell: &Cell, millis: u64) -> Result<KeySlot, Reject> {
    receiver.open(cell, at(millis)).map(|opened| {
        assert_eq!(opened.plaintext(), &pattern());
        opened.slot()
    })
}

fn opens(receiver: &mut Receiver<Probe>, cipher: &Probe, cell: &Cell, millis: u64) -> u32 {
    let before = cipher.calls.open.get();
    let _ = receiver.open(cell, at(millis));
    cipher.calls.open.get() - before
}

#[test]
fn vector_1_count_triggered_epoch_boundary() {
    // All 2^16 messages of an epoch, with the toy cipher to keep it quick.
    let cipher = Probe::toy();
    let mut sender = Sender::new(cipher.clone(), key(), SESSION, Params::V1, at(0));
    let mut receiver = Receiver::new(cipher, key(), SESSION, Params::V1, at(0));
    let plaintext = pattern();
    for sequence in 0..=u16::MAX {
        if sequence == 1 {
            sender.on_epoch_ack(0, at(1)).unwrap();
        }
        let cell = sender.seal(&plaintext, at(1)).unwrap();
        assert_eq!(cell.nonce(), nonce(0, sequence).as_u64());
        let opened = receiver.open(&cell, at(1)).unwrap();
        assert_eq!(opened.slot(), KeySlot::Current);
    }

    // The count trigger clears the ACK.
    let state = sender.state();
    assert!(!state.epoch_acked);
    assert_eq!((state.current_epoch, state.next_sequence), (1, Some(0)));

    let first = sender.seal(&pattern(), at(2)).unwrap();
    assert_eq!(first.nonce(), 1 << 16);
    assert_eq!(open(&mut receiver, &first, 2), Ok(KeySlot::Next));
    assert_eq!(receiver.state().current_epoch, 1);
}

#[test]
fn vector_1_boundary_with_the_real_cipher() {
    let mut sender = sender_from(nonce(3, 0xfffe));
    sender.on_epoch_ack(3, at(0)).unwrap();
    let mut receiver = receiver_at(3);
    for expected in [KeySlot::Current, KeySlot::Current, KeySlot::Next] {
        let cell = sender.seal(&pattern(), at(1)).unwrap();
        assert_eq!(open(&mut receiver, &cell, 1), Ok(expected));
    }
    assert_eq!(receiver.state().highest_nonce, Some(nonce(4, 0)));
}

#[test]
fn vector_2_delayed_in_window_cell() {
    let mut receiver = receiver_at(3);
    let delayed = cell(nonce(3, 10));
    assert_eq!(
        open(&mut receiver, &cell(nonce(3, 11)), 0),
        Ok(KeySlot::Current)
    );
    assert_eq!(
        open(&mut receiver, &cell(nonce(4, 0)), 100),
        Ok(KeySlot::Next)
    );

    let last_moment = 100 + GRACE - 1;
    assert_eq!(
        open(&mut receiver, &delayed, last_moment),
        Ok(KeySlot::Previous)
    );
    // The old window also remembers it, and everything accepted before.
    assert_eq!(
        open(&mut receiver, &delayed, last_moment),
        Err(Reject::Replay)
    );
    assert_eq!(
        open(&mut receiver, &cell(nonce(3, 11)), last_moment),
        Err(Reject::Replay)
    );
}

#[test]
fn vector_2_old_window_is_checked_before_decryption() {
    let cipher = Probe::default();
    let mut receiver =
        Receiver::starting_at(cipher.clone(), key_at(3), SESSION, 3, Params::V1, at(0));
    let seen = cell(nonce(3, 11));
    receiver.open(&seen, at(0)).unwrap();
    receiver.open(&cell(nonce(4, 0)), at(100)).unwrap();
    assert_eq!(opens(&mut receiver, &cipher, &seen, 200), 0);
}

#[test]
fn vector_3_expired_grace_cap() {
    let mut receiver = receiver_at(3);
    open(&mut receiver, &cell(nonce(3, 5)), 0).unwrap();
    open(&mut receiver, &cell(nonce(4, 0)), 100).unwrap();

    // Traffic from the old epoch does not move the deadline.
    open(&mut receiver, &cell(nonce(3, 6)), 100 + GRACE - 1).unwrap();
    assert_eq!(receiver.state().prev_expires_at, Some(at(100 + GRACE)));

    let before = receiver.state();
    assert_eq!(
        open(&mut receiver, &cell(nonce(3, 7)), 100 + GRACE),
        Err(Reject::Replay)
    );
    let state = receiver.state();
    assert_eq!((state.prev_epoch, state.prev_expires_at), (None, None));
    assert_eq!(state.current_epoch, before.current_epoch);
    assert_eq!(state.highest_nonce, before.highest_nonce);
}

#[test]
fn vector_3_a_quiet_direction_expires_on_tick() {
    let mut receiver = receiver_at(3);
    open(&mut receiver, &cell(nonce(4, 0)), 100).unwrap();
    receiver.tick(at(100 + GRACE - 1));
    assert_eq!(receiver.state().prev_epoch, Some(3));
    receiver.tick(at(100 + GRACE));
    assert_eq!(receiver.state().prev_epoch, None);
}

#[test]
fn vector_4_forged_future_epoch() {
    let cipher = Probe::default();
    let mut receiver =
        Receiver::starting_at(cipher.clone(), key_at(3), SESSION, 3, Params::V1, at(0));
    receiver.open(&cell(nonce(3, 0)), at(0)).unwrap();
    let before = receiver.state();

    // More than one epoch ahead is dropped without touching the cipher.
    assert_eq!(
        receiver.open(&forged(nonce(5, 0)), at(1)).unwrap_err(),
        Reject::EpochJump
    );
    assert_eq!(cipher.calls.open.get(), 1);
    assert_eq!(receiver.state(), before);

    // One ahead costs one check each, and one derivation between them.
    for failures in 1..=16 {
        let cell = forged(nonce(4, 0));
        assert_eq!(receiver.open(&cell, at(1)).unwrap_err(), Reject::AuthFailed);
        assert_eq!(cipher.calls.open.get(), 1 + failures);
    }
    assert_eq!(cipher.calls.rekey.get(), 1);

    assert_eq!(receiver.state().current_epoch, before.current_epoch);
    assert_eq!(receiver.state().highest_nonce, before.highest_nonce);

    // The active key still works throughout.
    receiver.open(&cell(nonce(3, 1)), at(3)).unwrap();
}

#[test]
fn vector_5_stale_cached_key_disposal() {
    let cipher = Probe::default();
    let mut receiver =
        Receiver::starting_at(cipher.clone(), key_at(3), SESSION, 3, Params::V1, at(0));
    open(&mut receiver, &forged(nonce(4, 0)), 0).unwrap_err();
    assert_eq!(receiver.state().next_key_epoch, Some(4));

    // Commit: the cached key becomes the active one and the cache is empty.
    open(&mut receiver, &cell(nonce(4, 0)), 1).unwrap();
    assert_eq!(receiver.state().next_key_epoch, None);

    // The next epoch derives a new key instead of reusing that one.
    open(&mut receiver, &cell(nonce(5, 0)), 2).unwrap();

    // Re-handshake: the new receiver takes the old one's place, which drops the
    // old keys, the cached one included, and shares nothing with them.
    open(&mut receiver, &forged(nonce(6, 0)), 3).unwrap_err();
    assert_eq!(receiver.state().next_key_epoch, Some(6));
    assert_eq!(Rc::strong_count(&cipher.calls), 2);
    let fresh = TransportKey::from_bytes([9; 32]);
    receiver = Receiver::new(Probe::default(), fresh, [1; 16], Params::V1, at(4));
    assert_eq!(Rc::strong_count(&cipher.calls), 1, "the old one is gone");
    let state = receiver.state();
    assert_eq!((state.current_epoch, state.highest_nonce), (0, None));
    assert_eq!((state.prev_epoch, state.next_key_epoch), (None, None));
    assert_eq!(
        open(&mut receiver, &cell(nonce(6, 0)), 5),
        Err(Reject::WrongSession)
    );
}

#[test]
fn vector_6_cross_boundary_burst_loss() {
    let mut sender = sender_from(nonce(7, 0xfff0));
    sender.on_epoch_ack(7, at(0)).unwrap();
    let mut receiver = receiver_at(7);
    let cells: Vec<Cell> = (0..64)
        .map(|_| sender.seal(&pattern(), at(1)).unwrap())
        .collect();

    open(&mut receiver, &cells[0], 1).unwrap();
    // Cells 1 to 40 are lost; the boundary is at 16.
    assert_eq!(cells[41].nonce(), nonce(8, 25).as_u64());
    assert_eq!(open(&mut receiver, &cells[41], 2), Ok(KeySlot::Next));
    for cell in &cells[42..] {
        assert_eq!(open(&mut receiver, cell, 2), Ok(KeySlot::Current));
    }
}

#[test]
fn vector_7_multi_interval_outage_recovery() {
    let mut sender = sender_from(nonce(4, 0));
    let mut receiver = receiver_at(4);
    open(&mut receiver, &sender.seal(&pattern(), at(0)).unwrap(), 0).unwrap();
    sender.on_epoch_ack(4, at(10)).unwrap();

    // Five minutes of keepalives into a dead path, one every ten seconds.
    let outage = INTERVAL / 2..INTERVAL * 3;
    for now in outage.clone().step_by(10_000) {
        sender.seal(&pattern(), at(now)).unwrap();
        assert!(sender.state().current_epoch <= 5);
    }
    assert_eq!(sender.state().current_epoch, 5);
    assert_eq!(sender.tick(at(outage.end)), Ok(TimerOutcome::Held));
    assert!(sender.state().timer_held);

    let first = sender.seal(&pattern(), at(outage.end)).unwrap();
    assert_eq!(open(&mut receiver, &first, outage.end), Ok(KeySlot::Next));
    assert_eq!(receiver.state().current_epoch, 5);

    // An ACK for epoch 5 releases the held jump at once.
    assert_eq!(
        sender.on_epoch_ack(5, at(outage.end + 1)),
        Ok(TimerOutcome::Rekeyed)
    );
    let next = sender.seal(&pattern(), at(outage.end + 2)).unwrap();
    assert_eq!(
        open(&mut receiver, &next, outage.end + 2),
        Ok(KeySlot::Next)
    );
}

/// F1 in model/FINDINGS.md: every cell of an epoch is lost, and the count limit
/// comes before any confirmation.
#[test]
fn vector_8_and_12_a_lost_epoch_ends_in_a_rehandshake() {
    let cipher = Probe::toy();
    let mut sender = Sender::new(cipher.clone(), key(), SESSION, Params::V1, at(0));
    let mut receiver = Receiver::new(cipher.clone(), key(), SESSION, Params::V1, at(0));
    open(&mut receiver, &sender.seal(&pattern(), at(0)).unwrap(), 0).unwrap();
    let confirmed = receiver.epoch_echo().unwrap();
    sender.on_epoch_ack(confirmed, at(0)).unwrap();

    // The rest of epoch 0 and all of epoch 1 are lost. The peer still confirms
    // epoch 0 now and then.
    let plaintext = pattern();
    let mut last = None;
    let refused = loop {
        match sender.seal(&plaintext, at(1)) {
            Ok(cell) => last = Some(cell),
            Err(error) => break error,
        }
        assert!(sender.state().current_epoch <= 1, "left epoch 1 too early");
        if sender.state().next_sequence == Some(0x8000) {
            sender.on_epoch_ack(confirmed, at(1)).unwrap();
        }
    };
    assert_eq!(refused, SendError::RehandshakeRequired);
    assert_eq!(sender.state().current_epoch, 1);
    let last = last.unwrap();
    assert_eq!(last.nonce(), nonce(1, 0xfffe).as_u64());

    // Nothing more is sealed, even if the confirmation is only late.
    let sealed = cipher.calls.seal.get();
    assert_eq!(open(&mut receiver, &last, 2), Ok(KeySlot::Next));
    assert_eq!(
        sender.on_epoch_ack(receiver.epoch_echo().unwrap(), at(2)),
        Err(SendError::RehandshakeRequired)
    );
    assert_eq!(
        sender.seal(&plaintext, at(2)).unwrap_err(),
        SendError::RehandshakeRequired
    );
    assert_eq!(cipher.calls.seal.get(), sealed);
}

/// F2: after an outage the peer is heard before it has heard us. Its cell can
/// only confirm the epoch before, so the timer stays held.
#[test]
fn vector_9_hearing_the_peer_first_after_an_outage_keeps_the_timer_held() {
    let mut sender = sender_from(nonce(4, 0));
    let mut receiver = receiver_at(4);
    open(&mut receiver, &sender.seal(&pattern(), at(0)).unwrap(), 0).unwrap();
    sender
        .on_epoch_ack(receiver.epoch_echo().unwrap(), at(0))
        .unwrap();

    // The outage: one timer rekey, then the hold. Every cell of epoch 5 is lost.
    assert_eq!(sender.tick(at(INTERVAL)), Ok(TimerOutcome::Rekeyed));
    sender.seal(&pattern(), at(INTERVAL)).unwrap();
    assert_eq!(sender.tick(at(INTERVAL * 2)), Ok(TimerOutcome::Held));

    let resumed = INTERVAL * 2 + 1;
    let echo = receiver.epoch_echo().unwrap();
    assert_eq!(echo, 4);
    assert_eq!(
        sender.on_epoch_ack(echo, at(resumed)),
        Ok(TimerOutcome::Held)
    );
    let first = sender.seal(&pattern(), at(resumed)).unwrap();
    assert_eq!(open(&mut receiver, &first, resumed), Ok(KeySlot::Next));

    // Now the peer can confirm epoch 5, and the held jump is safe.
    let echo = receiver.epoch_echo().unwrap();
    assert_eq!(
        sender.on_epoch_ack(echo, at(resumed)),
        Ok(TimerOutcome::Rekeyed)
    );
    let next = sender.seal(&pattern(), at(resumed)).unwrap();
    assert_eq!(open(&mut receiver, &next, resumed), Ok(KeySlot::Next));
}

/// F3: cells keep arriving from the peer but none of ours reach it. An attacker
/// who can drop one direction causes the same thing.
#[test]
fn vector_10_one_way_loss_holds_after_one_rekey() {
    let mut sender = sender_from(nonce(4, 0));
    let mut receiver = receiver_at(4);
    open(&mut receiver, &sender.seal(&pattern(), at(0)).unwrap(), 0).unwrap();

    let end = INTERVAL * 5;
    for now in (1000..end).step_by(10_000) {
        sender
            .on_epoch_ack(receiver.epoch_echo().unwrap(), at(now))
            .unwrap();
        // Lost.
        sender.seal(&pattern(), at(now)).unwrap();
        assert!(sender.state().current_epoch <= 5);
    }
    assert_eq!(sender.state().current_epoch, 5);
    assert!(sender.state().timer_held);
    let first = sender.seal(&pattern(), at(end)).unwrap();
    assert_eq!(open(&mut receiver, &first, end), Ok(KeySlot::Next));
}

#[test]
fn vector_11_genuine_transition_survives_repeated_failed_checks() {
    let mut rx = receiver_at(3);
    let n = nonce(4, 0);
    for now in 0..32 {
        assert_eq!(open(&mut rx, &forged(n), now), Err(Reject::AuthFailed));
    }
    assert_eq!(open(&mut rx, &cell(n), 32), Ok(KeySlot::Next));
    assert_eq!(open(&mut rx, &cell(n), 33), Err(Reject::Replay));
}

// Edge cases.

/// Written out, because the other tests count in terms of these constants and
/// would follow them if they changed.
#[test]
fn version_1_parameters() {
    // From WIRE_FORMAT.md.
    assert_eq!(Params::V1.rekey_interval_ms, 2 * 60 * 1000);
    assert_eq!(Params::V1.grace_cap_ms, 10 * 1000);
    // Not in the spec. These are the values the vectors in #34 declare.
    assert_eq!(REPLAY_WINDOW, 2048);
}

/// Acknowledgement has to be shown in the epoch the sender is in. An ACK from
/// before a count rekey must not release the timer after it.
#[test]
fn a_count_rekey_clears_acknowledgement() {
    let mut sender = sender_from(nonce(0, u16::MAX));
    sender.on_epoch_ack(0, at(0)).unwrap();
    assert!(sender.state().epoch_acked);
    sender.seal(&pattern(), at(1000)).unwrap();
    assert_eq!(sender.state().current_epoch, 1);
    assert!(!sender.state().epoch_acked);
    assert_eq!(sender.state().epoch_started_at, at(1000));
    assert_eq!(sender.tick(at(1000 + INTERVAL)), Ok(TimerOutcome::Held));
    assert_eq!(sender.state().current_epoch, 1);
}

/// The next key is what zeros encrypt to under the reserved nonce, so sealing a
/// message there would publish it.
#[test]
fn the_cipher_refuses_messages_under_the_reserved_nonce() {
    let header = *forged(Nonce::RESERVED).header();
    let mut buffer = [0; PLAINTEXT_SIZE];
    let sealed = ChaChaPoly.seal(&key(), Nonce::RESERVED, &header, &mut buffer);
    assert_eq!(sealed, Err(CipherError));
    assert_eq!(buffer, [0; PLAINTEXT_SIZE]);
    let tag = [0; PAYLOAD_SIZE - PLAINTEXT_SIZE];
    let opened = ChaChaPoly.open(&key(), Nonce::RESERVED, &header, &mut buffer, &tag);
    assert_eq!(opened, Err(CipherError));
}

#[test]
fn timer_is_due_at_exactly_the_interval() {
    let mut sender = sender_from(nonce(0, 1));
    sender.on_epoch_ack(0, at(0)).unwrap();
    assert_eq!(sender.tick(at(INTERVAL - 1)), Ok(TimerOutcome::Idle));
    assert_eq!(sender.tick(at(INTERVAL)), Ok(TimerOutcome::Rekeyed));
    assert_eq!(sender.state().epoch_started_at, at(INTERVAL));
    // Acknowledgement has to be shown again in the new epoch, but only once it is due.
    assert!(!sender.state().epoch_acked && !sender.state().timer_held);
    assert_eq!(sender.tick(at(INTERVAL * 2)), Ok(TimerOutcome::Held));
    assert!(sender.state().timer_held);
}

#[test]
fn a_due_rekey_happens_before_the_cell_is_sealed() {
    let mut sender = sender_from(nonce(0, 40));
    sender.on_epoch_ack(0, at(0)).unwrap();
    let cell = sender.seal(&pattern(), at(INTERVAL)).unwrap();
    assert_eq!(cell.nonce(), 1 << 16);
}

#[test]
fn a_clock_that_steps_back_revives_nothing() {
    let mut receiver = receiver_at(3);
    open(&mut receiver, &cell(nonce(4, 0)), 100).unwrap();
    receiver.tick(at(100 + GRACE));
    assert_eq!(
        open(&mut receiver, &cell(nonce(3, 0)), 0),
        Err(Reject::Replay)
    );
    // A commit at the stepped-back time still counts from the latest reading.
    open(&mut receiver, &cell(nonce(5, 0)), 0).unwrap();
    assert_eq!(
        receiver.state().prev_expires_at,
        Some(at(100 + GRACE + GRACE))
    );

    // The sender's clock holds too: an epoch entered late does not start early.
    let mut sender = sender_from(nonce(0, u16::MAX));
    sender.on_epoch_ack(0, at(5000)).unwrap();
    sender.seal(&pattern(), at(0)).unwrap();
    assert_eq!(sender.state().epoch_started_at, at(5000));
}

#[test]
fn replay_window_edge() {
    let mut receiver = receiver_at(0);
    open(&mut receiver, &cell(nonce(0, 3000)), 0).unwrap();
    let edge = 3000 - REPLAY_WINDOW as u16;
    assert_eq!(
        open(&mut receiver, &cell(nonce(0, edge)), 0),
        Err(Reject::Replay)
    );
    assert_eq!(
        open(&mut receiver, &cell(nonce(0, edge + 1)), 0),
        Ok(KeySlot::Current)
    );
}

#[test]
fn a_failed_check_does_not_use_up_the_nonce() {
    let mut receiver = receiver_at(0);
    assert_eq!(
        open(&mut receiver, &forged(nonce(0, 9)), 0),
        Err(Reject::AuthFailed)
    );
    assert_eq!(
        open(&mut receiver, &cell(nonce(0, 9)), 0),
        Ok(KeySlot::Current)
    );
}

#[test]
fn a_second_commit_inside_the_grace_cap_drops_the_older_key() {
    let mut receiver = receiver_at(3);
    open(&mut receiver, &cell(nonce(4, 0)), 0).unwrap();
    open(&mut receiver, &cell(nonce(5, 0)), 1).unwrap();
    assert_eq!(receiver.state().prev_epoch, Some(4));
    assert_eq!(
        open(&mut receiver, &cell(nonce(3, 0)), 2),
        Err(Reject::Replay)
    );
    assert_eq!(
        open(&mut receiver, &cell(nonce(4, 1)), 2),
        Ok(KeySlot::Previous)
    );
}

/// A sender that waits for confirmations never gets two epochs ahead. If one
/// does, a late cell from the skipped epoch still brings the receiver along.
#[test]
fn a_late_cell_from_the_skipped_epoch_recovers_the_direction() {
    let mut receiver = receiver_at(4);
    let ahead = cell(nonce(6, 0));
    assert_eq!(open(&mut receiver, &ahead, 0), Err(Reject::EpochJump));
    assert_eq!(
        open(&mut receiver, &cell(nonce(5, 3)), 1),
        Ok(KeySlot::Next)
    );
    assert_eq!(open(&mut receiver, &ahead, 2), Ok(KeySlot::Next));
}

/// Nothing is lost and nobody attacks: one side sends a request, then downloads
/// for ten minutes without sending. Its timer may fire once, not twice.
#[test]
fn only_receiving_never_outruns_the_peer() {
    let other = || TransportKey::from_bytes([9; 32]);
    let mut client = Duplex::new(key(), other(), SESSION, at(0)).unwrap();
    let mut server = Duplex::new(other(), key(), SESSION, at(0)).unwrap();
    let request = client.seal(&pattern(), at(0)).unwrap();
    server.open(&request, at(0)).unwrap();

    let end = INTERVAL * 5;
    for now in (0..=end).step_by(10_000) {
        let mut plaintext = pattern();
        plaintext[..8].copy_from_slice(&server.epoch_echo().unwrap().to_le_bytes());
        let cell = server.seal(&plaintext, at(now)).unwrap();
        let opened = client.open(&cell, at(now)).unwrap();
        let echo = u64::from_le_bytes(opened.plaintext()[..8].try_into().unwrap());
        client.on_epoch_ack(echo, at(now)).unwrap();
    }
    assert_eq!(client.sender_state().current_epoch, 1);
    assert!(client.sender_state().timer_held);
    let reply = client.seal(&pattern(), at(end)).unwrap();
    assert_eq!(server.open(&reply, at(end)).unwrap().slot(), KeySlot::Next);
}

/// `current_epoch` is 0 before anything has arrived, so it must not be echoed.
#[test]
fn there_is_no_epoch_to_echo_before_the_first_accepted_cell() {
    let mut receiver = receiver_at(0);
    assert_eq!(receiver.state().current_epoch, 0);
    assert_eq!(receiver.epoch_echo(), None);
    for n in [nonce(0, 0), nonce(1, 0)] {
        open(&mut receiver, &forged(n), 0).unwrap_err();
        assert_eq!(receiver.epoch_echo(), None);
    }
    open(&mut receiver, &cell(nonce(0, 0)), 0).unwrap();
    assert_eq!(receiver.epoch_echo(), Some(0));
    open(&mut receiver, &cell(nonce(1, 7)), 0).unwrap();
    assert_eq!(receiver.epoch_echo(), Some(1));
    // A late cell from the previous epoch does not lower it.
    open(&mut receiver, &cell(nonce(0, 1)), 0).unwrap();
    assert_eq!(receiver.epoch_echo(), Some(1));
}

#[test]
fn missing_ack_stops_count_rekey_even_after_late_ack() {
    let probe = Probe::default();
    let mut tx = Sender::starting_at(
        probe.clone(),
        key(),
        SESSION,
        nonce(0, u16::MAX),
        Params::V1,
        at(0),
    );
    for now in [0, INTERVAL] {
        assert_eq!(
            tx.seal(&pattern(), at(now)).unwrap_err(),
            SendError::RehandshakeRequired
        );
        assert_eq!(
            tx.on_epoch_ack(0, at(now)),
            Err(SendError::RehandshakeRequired)
        );
        assert_eq!(tx.state().next_sequence, None);
        assert!(!tx.state().timer_held);
    }
    assert_eq!(probe.calls.seal.get(), 0);
    assert_eq!(probe.calls.rekey.get(), 0);
}

#[test]
fn only_current_epoch_ack_releases_the_timer_after_loss() {
    let mut tx = sender_from(nonce(4, 1));
    tx.on_epoch_ack(4, at(1)).unwrap();
    assert_eq!(tx.tick(at(INTERVAL)), Ok(TimerOutcome::Rekeyed));
    tx.on_epoch_ack(5, at(INTERVAL)).unwrap(); // no cell sent yet
    tx.seal(&pattern(), at(INTERVAL)).unwrap();
    for epoch in [4, 6, 4] {
        assert_eq!(
            tx.on_epoch_ack(epoch, at(3 * INTERVAL)),
            Ok(TimerOutcome::Held)
        );
        assert_eq!(tx.state().current_epoch, 5);
    }
    assert_eq!(
        tx.on_epoch_ack(5, at(3 * INTERVAL)),
        Ok(TimerOutcome::Rekeyed)
    );
    assert_eq!(tx.on_epoch_ack(5, at(4 * INTERVAL)), Ok(TimerOutcome::Held));
}

#[test]
fn the_reserved_nonce_is_never_sent_or_accepted() {
    let max = Nonce::MAX_EPOCH;
    let start = |first| Sender::starting_at(ChaChaPoly, key(), SESSION, first, Params::V1, at(0));

    let mut sender = start(nonce(max, 0xfffd));
    for expected in [u64::MAX - 2, u64::MAX - 1] {
        let cell = sender.seal(&pattern(), at(0)).unwrap();
        assert_eq!(cell.nonce(), expected);
    }
    for _ in 0..3 {
        assert_eq!(
            sender.seal(&pattern(), at(0)).unwrap_err(),
            SendError::NonceSpaceExhausted
        );
    }
    assert_eq!(sender.state().next_sequence, None);
    assert_eq!(sender.state().current_epoch, max);
    // A due timer has nothing left to wait for, so it does not read as held.
    assert_eq!(
        sender.tick(at(INTERVAL)).unwrap_err(),
        SendError::NonceSpaceExhausted
    );
    assert!(!sender.state().timer_held);
    assert_eq!(
        start(Nonce::RESERVED).seal(&pattern(), at(0)).unwrap_err(),
        SendError::NonceSpaceExhausted
    );

    let cipher = Probe::default();
    let mut receiver =
        Receiver::starting_at(cipher.clone(), key(), SESSION, max, Params::V1, at(0));
    assert_eq!(
        receiver.open(&forged(Nonce::RESERVED), at(0)).unwrap_err(),
        Reject::ReservedNonce
    );
    assert_eq!(cipher.calls.open.get(), 0);
}

#[test]
fn the_timer_in_the_last_epoch_ends_the_direction() {
    let first = nonce(Nonce::MAX_EPOCH, 1);
    let mut sender = Sender::starting_at(ChaChaPoly, key(), SESSION, first, Params::V1, at(0));
    sender.on_epoch_ack(Nonce::MAX_EPOCH, at(0)).unwrap();
    sender.seal(&pattern(), at(INTERVAL - 1)).unwrap();
    assert_eq!(
        sender.seal(&pattern(), at(INTERVAL)).unwrap_err(),
        SendError::NonceSpaceExhausted
    );
}

#[test]
fn a_cipher_failure_spends_no_nonce() {
    let cipher = Probe::default();
    for sequence in [7, u16::MAX] {
        let first = nonce(0, sequence);
        let mut sender =
            Sender::starting_at(cipher.clone(), key(), SESSION, first, Params::V1, at(0));
        sender.on_epoch_ack(0, at(0)).unwrap();
        let before = sender.state();
        cipher.broken.set(true);
        assert_eq!(
            sender.seal(&pattern(), at(1)).unwrap_err(),
            SendError::CipherFailure
        );
        assert_eq!(sender.state(), before);
        cipher.broken.set(false);
        let cell = sender.seal(&pattern(), at(1)).unwrap();
        assert_eq!(cell.nonce(), first.as_u64());
    }

    let mut receiver = Receiver::starting_at(cipher.clone(), key(), SESSION, 0, Params::V1, at(0));
    let before = receiver.state();
    cipher.broken.set(true);
    assert_eq!(
        receiver.open(&cell(nonce(1, 0)), at(0)).unwrap_err(),
        Reject::CipherFailure
    );
    assert_eq!(receiver.state(), before);
}

/// The last cell of an epoch, when only the rekey after it fails. Had the cell
/// been sealed first, its nonce would be spent and then used again.
#[test]
fn a_failed_rekey_seals_nothing() {
    let cipher = Probe::default();
    let last = nonce(0, u16::MAX);
    let mut sender = Sender::starting_at(cipher.clone(), key(), SESSION, last, Params::V1, at(0));
    sender.on_epoch_ack(0, at(0)).unwrap();
    let before = sender.state();
    cipher.rekey_broken.set(true);
    assert_eq!(
        sender.seal(&pattern(), at(1)).unwrap_err(),
        SendError::CipherFailure
    );
    assert_eq!(cipher.calls.seal.get(), 0);
    assert_eq!(sender.state(), before);

    cipher.rekey_broken.set(false);
    assert_eq!(
        sender.seal(&pattern(), at(1)).unwrap().nonce(),
        last.as_u64()
    );
    assert_eq!(sender.state().current_epoch, 1);
}

#[test]
fn cells_for_someone_else_never_reach_the_cipher() {
    let cipher = Probe::default();
    let mut receiver = Receiver::new(cipher.clone(), key(), SESSION, Params::V1, at(0));
    let before = receiver.state();

    for cell_type in [CellType::Handshake, CellType::Relay] {
        let mut other = Cell::new(VERSION_V1, cell_type).unwrap();
        other.set_routing_context(&SESSION);
        assert_eq!(
            receiver.open(&other, at(0)).unwrap_err(),
            Reject::NotTransport
        );
    }
    let mut other = forged(nonce(0, 0));
    other.set_routing_context(&[0; 16]);
    assert_eq!(
        receiver.open(&other, at(0)).unwrap_err(),
        Reject::WrongSession
    );
    assert_eq!(cipher.calls.open.get(), 0);
    assert_eq!(receiver.state(), before);
}

#[test]
fn reverse_traffic_alone_never_rekeys_an_idle_sender() {
    let other = || TransportKey::from_bytes([9; 32]);
    let mut a = Duplex::new(key(), other(), SESSION, at(0)).unwrap();
    let mut b = Duplex::new(other(), key(), SESSION, at(0)).unwrap();

    assert_eq!(a.tick(at(INTERVAL)), Ok(TimerOutcome::Held));
    let hello = b.seal(&pattern(), at(INTERVAL)).unwrap();

    // A rejected cell proves nothing about the peer.
    let mut tampered = hello;
    tampered.payload_mut()[0] ^= 1;
    a.open(&tampered, at(INTERVAL)).unwrap_err();
    assert_eq!(a.sender_state().current_epoch, 0);

    a.open(&hello, at(INTERVAL)).unwrap();
    let another = b.seal(&pattern(), at(2 * INTERVAL)).unwrap();
    a.open(&another, at(2 * INTERVAL)).unwrap();
    assert_eq!(a.tick(at(2 * INTERVAL)), Ok(TimerOutcome::Held));
    let first = a.seal(&pattern(), at(2 * INTERVAL)).unwrap();
    assert_eq!(first.nonce(), 0);
    b.open(&first, at(2 * INTERVAL)).unwrap();
}

#[test]
fn duplex_expires_the_previous_key_while_only_sending() {
    let other = || TransportKey::from_bytes([9; 32]);
    let mut a = Duplex::new(other(), key(), SESSION, at(0)).unwrap();
    a.open(&cell(nonce(1, 0)), at(0)).unwrap();
    assert_eq!(a.receiver_state().prev_epoch, Some(0));
    a.seal(&pattern(), at(GRACE)).unwrap();
    assert_eq!(a.receiver_state().prev_epoch, None);
}

#[test]
fn duplex_refuses_one_key_for_both_directions() {
    let shared = Duplex::new(key(), key(), SESSION, at(0));
    assert_eq!(shared.unwrap_err(), SharedKey);
}

#[test]
fn debug_output_contains_no_secrets() {
    let secret = |byte| TransportKey::from_bytes([byte; 32]);
    let mut plaintext = pattern();
    plaintext.fill(0xcd);
    let mut a = Duplex::new(secret(0xab), secret(0xac), SESSION, at(0)).unwrap();
    let mut b = Duplex::new(secret(0xac), secret(0xab), SESSION, at(0)).unwrap();
    let opened = b.open(&a.seal(&plaintext, at(0)).unwrap(), at(0)).unwrap();

    let rendered = format!("{:?} {a:?} {opened:?}", secret(0xab));
    assert_eq!(rendered.matches("<redacted>").count(), 3);
    for leak in ["171", "172", "205", "ab, ab", "ac, ac", "cd, cd"] {
        assert!(!rendered.contains(leak), "{leak} in {rendered}");
    }
}
