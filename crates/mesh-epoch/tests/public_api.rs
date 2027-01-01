// SPDX-License-Identifier: Apache-2.0

//! Uses the crate the way a caller does: no test hooks, the real cipher, and the
//! times of wire version 1 written out instead of read from the crate.

use mesh_epoch::{
    Duplex, Instant, KeySlot, PLAINTEXT_SIZE, Reject, SendError, SharedKey, TimerOutcome,
    TransportKey,
};
use mesh_wire::Cell;

const SESSION: [u8; 16] = [7; 16];

fn at(millis: u64) -> Instant {
    Instant::from_millis(millis)
}

fn pair() -> (Duplex, Duplex) {
    let key = |byte| TransportKey::from_bytes([byte; 32]);
    (
        Duplex::new(key(1), key(2), SESSION, at(0)).unwrap(),
        Duplex::new(key(2), key(1), SESSION, at(0)).unwrap(),
    )
}

fn seal(from: &mut Duplex, fill: u8, now: u64) -> Cell {
    from.seal(&[fill; PLAINTEXT_SIZE], at(now)).unwrap()
}

#[test]
fn a_session_survives_its_first_timed_rekey() -> Result<(), SendError> {
    let (mut a, mut b) = pair();
    let sent = seal(&mut a, 0, 0);
    assert_eq!(b.epoch_echo(), None);
    b.open(&sent, at(0)).unwrap();
    let echo = b.epoch_echo().unwrap();
    // Test-only encoding. The framing layer owns the actual ACK format.
    let mut ack = [0; PLAINTEXT_SIZE];
    ack[..8].copy_from_slice(&echo.to_le_bytes());
    let reply = b.seal(&ack, at(0))?;
    let accepted = a.open(&reply, at(0)).unwrap();
    let epoch = u64::from_le_bytes(accepted.plaintext()[..8].try_into().unwrap());
    a.on_epoch_ack(epoch, at(0))?;
    let late = [2, 3].map(|fill| seal(&mut a, fill, 119_999));

    // Two minutes in, with the epoch acknowledged, a changes its key.
    assert_eq!(a.tick(at(119_999))?, TimerOutcome::Idle);
    assert_eq!(a.tick(at(120_000))?, TimerOutcome::Rekeyed);
    let first = seal(&mut a, 4, 120_000);
    assert_eq!(first.nonce(), 1 << 16);
    let opened = b.open(&first, at(120_000)).unwrap();
    assert_eq!(opened.slot(), KeySlot::Next);
    assert_eq!(opened.nonce().epoch(), 1);
    assert_eq!(opened.plaintext(), &[4; PLAINTEXT_SIZE]);

    // Cells from before the change still open for ten seconds, and not after.
    let opened = b.open(&late[0], at(129_999)).unwrap();
    assert_eq!(opened.slot(), KeySlot::Previous);
    assert_eq!(opened.plaintext(), &[2; PLAINTEXT_SIZE]);
    assert_eq!(b.open(&late[1], at(130_000)).unwrap_err(), Reject::Replay);
    assert_eq!(b.receiver_state().prev_epoch, None);

    // Reverse traffic alone never advances b.
    assert_eq!(b.sender_state().current_epoch, 0);
    Ok(())
}

#[test]
fn one_key_for_both_directions_is_refused() {
    let key = || TransportKey::from_bytes([1; 32]);
    assert_eq!(
        Duplex::new(key(), key(), SESSION, at(0)).unwrap_err(),
        SharedKey
    );
}
