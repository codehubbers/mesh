// SPDX-License-Identifier: Apache-2.0

use mesh_handshake::{Error, Initiator, Responder, Session};
use mesh_wire::{CELL_SIZE, Cell, HEADER_SIZE};

// RFC 7748, section 6.1.
const ALICE_PRIVATE: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const ALICE_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const BOB_PRIVATE: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";

const SESSION_ID: [u8; 16] = [0x5E; 16];

type Outcome = Result<(Session, Session), Error>;

fn key(hex: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

// `on_wire` sees every cell (1 to 3) and can change it.
fn run(mut on_wire: impl FnMut(u8, &mut [u8; CELL_SIZE])) -> Outcome {
    let mut deliver = |n, cell: Cell| {
        let mut bytes = cell.into_bytes();
        on_wire(n, &mut bytes);
        Cell::parse(&bytes).map_err(|_| Error::UnexpectedCell)
    };

    let (mut alice, msg1) = Initiator::start(&key(ALICE_PRIVATE), SESSION_ID)?;
    let (mut bob, msg2) = Responder::accept(&key(BOB_PRIVATE), &deliver(1, msg1)?)?;
    let (alice, msg3) = alice.finish(&deliver(2, msg2)?)?;
    let bob = bob.finish(&deliver(3, msg3)?)?;
    Ok((alice, bob))
}

fn flip(cell: u8, byte: usize) -> Outcome {
    run(|n, bytes| {
        if n == cell {
            bytes[byte] ^= 1;
        }
    })
}

#[test]
fn same_handshake_hash() {
    let (alice, bob) = run(|_, _| {}).unwrap();
    assert_eq!(alice.handshake_hash, bob.handshake_hash);
}

#[test]
fn session_id_and_peer_keys() {
    let (alice, bob) = run(|_, _| {}).unwrap();
    assert_eq!(alice.session_id, SESSION_ID);
    assert_eq!(bob.session_id, SESSION_ID);
    assert_eq!(alice.peer_key, key(BOB_PUBLIC));
    assert_eq!(bob.peer_key, key(ALICE_PUBLIC));
}

#[test]
fn header_on_the_wire() {
    let mut header = [0; HEADER_SIZE];
    header[0] = 1;
    header[4..20].copy_from_slice(&SESSION_ID);
    run(|_, bytes| assert_eq!(bytes[..HEADER_SIZE], header)).unwrap();
}

#[test]
fn prologue_covers_the_first_header() {
    // Bob sees another session id, Alice sees the right one.
    let mut last = 0;
    let result = run(|n, bytes| {
        last = n;
        bytes[4] ^= 1;
    });
    assert_eq!(result, Err(Error::Noise));
    assert_eq!(last, 2);
}

#[test]
fn changed_header_is_rejected() {
    for cell in 1..=3 {
        for byte in 0..HEADER_SIZE {
            // Reserved bytes are ignored on receipt.
            let ignored = cell > 1 && (byte == 2 || byte == 3);
            assert_eq!(flip(cell, byte).is_ok(), ignored, "cell {cell} byte {byte}");
        }
    }
}

#[test]
fn changed_payload_is_rejected() {
    // First byte of every Noise field, and the last padding byte.
    for (cell, offsets) in [
        (1, &[0, 32, 1171][..]),
        (2, &[0, 32, 80, 1171]),
        (3, &[0, 48, 1171]),
    ] {
        for offset in offsets {
            let result = flip(cell, HEADER_SIZE + offset);
            assert!(result.is_err(), "cell {cell} offset {offset}");
        }
    }
}

#[test]
fn bad_cell_does_not_end_the_handshake() {
    let (mut alice, msg1) = Initiator::start(&key(ALICE_PRIVATE), SESSION_ID).unwrap();
    let (mut bob, msg2) = Responder::accept(&key(BOB_PRIVATE), &msg1).unwrap();

    // Right header, garbage payload.
    let mut garbage = msg1;
    garbage.payload_mut().fill(0xAA);

    assert!(alice.finish(&garbage).is_err());
    let (alice, msg3) = alice.finish(&msg2).unwrap();
    assert!(bob.finish(&garbage).is_err());
    let bob = bob.finish(&msg3).unwrap();
    assert_eq!(alice.handshake_hash, bob.handshake_hash);
}

#[test]
fn reflected_cell_is_rejected() {
    let (mut alice, msg1) = Initiator::start(&key(ALICE_PRIVATE), SESSION_ID).unwrap();
    let (mut bob, msg2) = Responder::accept(&key(BOB_PRIVATE), &msg1).unwrap();
    assert!(alice.finish(&msg1).is_err());
    assert!(bob.finish(&msg2).is_err());
}
