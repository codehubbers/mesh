// SPDX-License-Identifier: Apache-2.0

//! Known-answer tests for the cell codec.
//!
//! The vectors in this file are stable byte-level examples. Other
//! implementations of WIRE_FORMAT.md should reproduce them exactly.

use mesh_wire::{CELL_SIZE, Cell, CellType, PAYLOAD_SIZE, ParseError, VERSION_V1};

fn unhex(hex: &str) -> Vec<u8> {
    assert!(
        hex.len().is_multiple_of(2),
        "hex string must have even length"
    );
    hex.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).unwrap();
            let lo = (pair[1] as char).to_digit(16).unwrap();
            ((hi << 4) | lo) as u8
        })
        .collect()
}

/// The full wire bytes of one canonical transport cell.
///
/// Header: version 1, type 1, reserved 0000, routing context
/// 000102030405060708090a0b0c0d0e0f, nonce 0807060504030201 (the
/// little-endian encoding of 0x0102030405060708), followed by a payload area
/// filled with the byte 0x41.
fn canonical_transport_cell_hex() -> String {
    let mut hex = String::from("01010000000102030405060708090a0b0c0d0e0f0807060504030201");
    hex.push_str(&"41".repeat(PAYLOAD_SIZE));
    hex
}

#[test]
fn canonical_transport_cell_matches_the_byte_vector() {
    let mut cell = Cell::new(VERSION_V1, CellType::Transport).unwrap();
    cell.set_routing_context(&[
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ]);
    cell.set_nonce(0x0102_0304_0506_0708);
    cell.payload_mut().fill(0x41);

    let expected = unhex(&canonical_transport_cell_hex());
    assert_eq!(cell.as_bytes().as_slice(), expected.as_slice());
    assert_eq!(expected.len(), CELL_SIZE);
}

#[test]
fn canonical_transport_cell_parses_back() {
    let bytes = unhex(&canonical_transport_cell_hex());
    let cell = Cell::parse(&bytes).unwrap();
    assert_eq!(cell.version(), VERSION_V1);
    assert_eq!(cell.cell_type(), CellType::Transport);
    assert_eq!(
        cell.routing_context(),
        &[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ]
    );
    assert_eq!(cell.nonce(), 0x0102_0304_0506_0708);
    assert!(cell.payload().iter().all(|&byte| byte == 0x41));
}

#[test]
fn cell_type_values_on_the_wire() {
    let handshake = Cell::new(VERSION_V1, CellType::Handshake).unwrap();
    let transport = Cell::new(VERSION_V1, CellType::Transport).unwrap();
    let relay = Cell::new(VERSION_V1, CellType::Relay).unwrap();
    assert_eq!(handshake.as_bytes()[1], 0);
    assert_eq!(transport.as_bytes()[1], 1);
    assert_eq!(relay.as_bytes()[1], 2);
}

#[test]
fn new_cells_zero_everything_but_version_and_type() {
    for cell_type in [CellType::Handshake, CellType::Transport, CellType::Relay] {
        let cell = Cell::new(VERSION_V1, cell_type).unwrap();
        assert_eq!(cell.version(), VERSION_V1);
        assert_eq!(cell.cell_type(), cell_type);
        assert!(cell.as_bytes()[2..].iter().all(|&byte| byte == 0));
    }
}

#[test]
fn nonce_is_little_endian_on_the_wire() {
    let mut cell = Cell::new(VERSION_V1, CellType::Transport).unwrap();
    cell.set_nonce(0x0807_0605_0403_0201);
    assert_eq!(
        &cell.as_bytes()[20..28],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
    );
    assert_eq!(cell.nonce(), 0x0807_0605_0403_0201);

    cell.set_nonce(u64::MAX);
    assert_eq!(&cell.as_bytes()[20..28], &[0xff; 8]);
    assert_eq!(cell.nonce(), u64::MAX);
}

#[test]
fn reserved_bytes_are_zero_on_send_and_ignored_on_receipt() {
    let mut cell = Cell::new(VERSION_V1, CellType::Handshake).unwrap();
    assert_eq!(&cell.as_bytes()[2..4], &[0, 0]);

    // A peer that left garbage in the reserved field still parses, and the
    // bytes are carried through untouched so a relay can forward the cell.
    let mut wire = *cell.as_bytes();
    wire[2] = 0xde;
    wire[3] = 0xad;
    let parsed = Cell::parse(&wire).unwrap();
    assert_eq!(&parsed.as_bytes()[2..4], &[0xde, 0xad]);

    // Cells this implementation builds always emit zeros there.
    cell.set_nonce(1);
    assert_eq!(&cell.as_bytes()[2..4], &[0, 0]);
}

#[test]
fn rejects_any_length_but_exactly_1200() {
    let cell = Cell::new(VERSION_V1, CellType::Transport).unwrap();
    let mut buffer = [0u8; 2 * CELL_SIZE];
    buffer[..CELL_SIZE].copy_from_slice(cell.as_bytes());

    for length in [0usize, 1, 27, 28, 1199, 1201, 2400] {
        let result = Cell::parse(&buffer[..length]);
        assert_eq!(
            result.unwrap_err(),
            ParseError::InvalidLength {
                expected: CELL_SIZE,
                actual: length
            }
        );
    }
}

#[test]
fn rejects_unknown_versions() {
    for version in [0u8, 2, 3, 255] {
        assert_eq!(
            Cell::new(version, CellType::Handshake).unwrap_err(),
            ParseError::UnknownVersion(version)
        );

        let mut wire = *Cell::new(VERSION_V1, CellType::Handshake)
            .unwrap()
            .as_bytes();
        wire[0] = version;
        assert_eq!(
            Cell::parse(&wire).unwrap_err(),
            ParseError::UnknownVersion(version)
        );
    }
}

#[test]
fn rejects_unknown_cell_types() {
    for cell_type in [3u8, 4, 127, 255] {
        let mut wire = *Cell::new(VERSION_V1, CellType::Handshake)
            .unwrap()
            .as_bytes();
        wire[1] = cell_type;
        assert_eq!(
            Cell::parse(&wire).unwrap_err(),
            ParseError::UnknownCellType(cell_type)
        );
    }
}

#[test]
fn parse_is_total_for_arbitrary_input() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut input = [0u8; CELL_SIZE];
    for _ in 0..1000 {
        for byte in input.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        // Whatever the other bytes hold, a version-1 cell with a known type
        // parses back to identical bytes. Never panics, never allocates.
        input[0] = VERSION_V1;
        input[1] %= 3;
        let cell = Cell::parse(&input).unwrap();
        assert_eq!(cell.as_bytes(), &input);
    }
}

#[test]
fn round_trip_through_wire_bytes() {
    for cell_type in [CellType::Handshake, CellType::Transport, CellType::Relay] {
        let mut cell = Cell::new(VERSION_V1, cell_type).unwrap();
        cell.set_routing_context(&[0xaa; 16]);
        cell.set_nonce(42);
        cell.payload_mut().fill(0x5a);

        let wire = *cell.as_bytes();
        let parsed = Cell::parse(&wire).unwrap();
        assert_eq!(parsed, cell);
        assert_eq!(Cell::try_from(wire.as_slice()).unwrap(), cell);
        assert_eq!(<[u8; CELL_SIZE]>::from(parsed), wire);
    }
}

#[test]
fn routing_context_round_trips() {
    let mut cell = Cell::new(VERSION_V1, CellType::Relay).unwrap();
    let context: [u8; 16] = core::array::from_fn(|index| index as u8);
    cell.set_routing_context(&context);
    assert_eq!(cell.routing_context(), &context);
}
