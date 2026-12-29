// SPDX-License-Identifier: Apache-2.0

//! Checks that `mesh-crypto` and `mesh-epoch` agree on the bytes of a sealed
//! transport cell, in both directions and across a rekey.
//!
//! `mesh-epoch` keeps its cipher private, so this drives it through `Duplex`
//! and checks the cells it emits and accepts. If the two ever read the nonce
//! layout or `Rekey()` differently, a test here fails.

use mesh_crypto::aead::{self, CipherKey, TAG_SIZE};
use mesh_epoch::{Duplex, Instant, KeySlot, PLAINTEXT_SIZE, TimerOutcome, TransportKey};
use mesh_wire::{CELL_SIZE, Cell, CellType, HEADER_SIZE, VERSION_V1};

const SESSION: [u8; 16] = [7; 16];
const A_TO_B: [u8; 32] = [1; 32];
const B_TO_A: [u8; 32] = [2; 32];

fn at(millis: u64) -> Instant {
    Instant::from_millis(millis)
}

fn pair() -> (Duplex, Duplex) {
    let key = TransportKey::from_bytes;
    (
        Duplex::new(key(A_TO_B), key(B_TO_A), SESSION, at(0)).unwrap(),
        Duplex::new(key(B_TO_A), key(A_TO_B), SESSION, at(0)).unwrap(),
    )
}

/// Opens a cell with `mesh-crypto` alone: the header is the associated data,
/// the nonce comes from header bytes 20 to 27, and the tag ends the cell.
fn open_with_mesh_crypto(key: &CipherKey, cell: &Cell) -> [u8; PLAINTEXT_SIZE] {
    let bytes = cell.as_bytes();
    let mut plaintext: [u8; PLAINTEXT_SIZE] =
        bytes[HEADER_SIZE..CELL_SIZE - TAG_SIZE].try_into().unwrap();
    let tag: [u8; TAG_SIZE] = bytes[CELL_SIZE - TAG_SIZE..].try_into().unwrap();
    aead::open_in_place(key, cell.nonce(), cell.header(), &mut plaintext, &tag).unwrap();
    plaintext
}

/// Seals a transport cell with `mesh-crypto` alone.
fn seal_with_mesh_crypto(key: &CipherKey, nonce: u64, plaintext: &[u8; PLAINTEXT_SIZE]) -> Cell {
    let mut cell = Cell::new(VERSION_V1, CellType::Transport).unwrap();
    cell.set_routing_context(&SESSION);
    cell.set_nonce(nonce);
    let (header, payload) = cell.split_payload_mut();
    let (buffer, tag_area) = payload.split_at_mut(PLAINTEXT_SIZE);
    buffer.copy_from_slice(plaintext);
    let tag = aead::seal_in_place(key, nonce, header, buffer).unwrap();
    tag_area.copy_from_slice(&tag);
    cell
}

#[test]
fn mesh_crypto_opens_what_mesh_epoch_seals() {
    let (mut alice, _) = pair();
    for fill in 0..3u8 {
        let cell = alice.seal(&[fill; PLAINTEXT_SIZE], at(0)).unwrap();
        assert_eq!(cell.nonce(), u64::from(fill));
        let plaintext = open_with_mesh_crypto(&CipherKey::from_bytes(A_TO_B), &cell);
        assert_eq!(plaintext, [fill; PLAINTEXT_SIZE]);
    }
}

#[test]
fn mesh_epoch_opens_what_mesh_crypto_seals() {
    let (_, mut bob) = pair();
    let key = CipherKey::from_bytes(A_TO_B);
    for nonce in [0, 1, 0xFFFE] {
        let cell = seal_with_mesh_crypto(&key, nonce, &[0x5a; PLAINTEXT_SIZE]);
        let opened = bob.open(&cell, at(0)).unwrap();
        assert_eq!(opened.slot(), KeySlot::Current);
        assert_eq!(opened.plaintext(), &[0x5a; PLAINTEXT_SIZE]);
    }
}

#[test]
fn both_derive_the_same_next_key() {
    let (mut alice, mut bob) = pair();
    let next = aead::rekey(&CipherKey::from_bytes(A_TO_B)).unwrap();

    // mesh-epoch -> mesh-crypto: alice rekeys on her two-minute timer, which
    // waits until she has heard from bob.
    let hello = bob.seal(&[1; PLAINTEXT_SIZE], at(0)).unwrap();
    alice.open(&hello, at(0)).unwrap();
    assert_eq!(alice.tick(at(120_000)).unwrap(), TimerOutcome::Rekeyed);
    let cell = alice.seal(&[2; PLAINTEXT_SIZE], at(120_000)).unwrap();
    assert_eq!(cell.nonce(), 1 << 16);
    assert_eq!(open_with_mesh_crypto(&next, &cell), [2; PLAINTEXT_SIZE]);

    // mesh-crypto -> mesh-epoch: bob accepts an epoch 1 cell sealed under the
    // key mesh-crypto derived.
    let cell = seal_with_mesh_crypto(&next, (1 << 16) | 1, &[3; PLAINTEXT_SIZE]);
    let opened = bob.open(&cell, at(120_000)).unwrap();
    assert_eq!(opened.slot(), KeySlot::Next);
    assert_eq!(opened.plaintext(), &[3; PLAINTEXT_SIZE]);
}
