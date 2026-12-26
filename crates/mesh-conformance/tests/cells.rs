// SPDX-License-Identifier: Apache-2.0

//! Runs `vectors/cells.json` against the real `mesh-wire` codec.

mod common;

use std::collections::HashSet;

use common::{assert_spec_ref, parse_nonce, read_repo_file, unhex};
use mesh_wire::{CELL_SIZE, Cell, CellType, HEADER_SIZE, PAYLOAD_SIZE, ParseError, VERSION_V1};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorFile {
    #[serde(rename = "$schema")]
    _schema: String,
    #[serde(rename = "name")]
    _name: String,
    spec: String,
    #[serde(rename = "header")]
    _header: Vec<String>,
    constants: Constants,
    parameters: Parameters,
    notes: std::collections::BTreeMap<String, String>,
    number_of_tests: usize,
    tests: Vec<Test>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Constants {
    cell_size: usize,
    header_size: usize,
    payload_size: usize,
    version: u8,
    cell_types: CellTypes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CellTypes {
    handshake: u8,
    transport: u8,
    relay: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Parameters {
    error_precedence: Vec<String>,
}

#[derive(Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Valid,
    Invalid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
enum Test {
    Parse {
        id: String,
        comment: String,
        spec_ref: String,
        flags: Vec<String>,
        input_hex: String,
        result: Outcome,
        parsed: Option<Parsed>,
        error: Option<ExpectedError>,
    },
    Build {
        id: String,
        comment: String,
        spec_ref: String,
        flags: Vec<String>,
        build: BuildFields,
        result: Outcome,
        output_hex: Option<String>,
        error: Option<ExpectedError>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Parsed {
    version: u8,
    cell_type: u8,
    reserved_hex: String,
    routing_context_hex: String,
    nonce: String,
    payload_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildFields {
    version: u8,
    cell_type: u8,
    routing_context_hex: String,
    nonce: String,
    payload_hex: String,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
enum ExpectedError {
    InvalidLength {
        expected_length: usize,
        actual_length: usize,
    },
    UnknownVersion {
        value: u8,
    },
    UnknownCellType {
        value: u8,
    },
}

impl From<ParseError> for ExpectedError {
    fn from(error: ParseError) -> Self {
        match error {
            ParseError::InvalidLength { expected, actual } => Self::InvalidLength {
                expected_length: expected,
                actual_length: actual,
            },
            ParseError::UnknownVersion(value) => Self::UnknownVersion { value },
            ParseError::UnknownCellType(value) => Self::UnknownCellType { value },
        }
    }
}

fn load() -> VectorFile {
    serde_json::from_str(&read_repo_file("vectors/cells.json")).expect("cells.json is malformed")
}

/// Builds a cell through the public construction API, the way a sender would.
fn build(fields: &BuildFields) -> Result<Cell, ParseError> {
    if fields.version != VERSION_V1 {
        return Err(ParseError::UnknownVersion(fields.version));
    }
    let cell_type = CellType::try_from(fields.cell_type)?;
    let mut cell = Cell::new(fields.version, cell_type)?;
    let context: [u8; 16] = unhex(&fields.routing_context_hex)
        .try_into()
        .expect("routing context must be 16 bytes");
    cell.set_routing_context(&context);
    cell.set_nonce(parse_nonce(&fields.nonce));
    let payload = unhex(&fields.payload_hex);
    assert_eq!(payload.len(), PAYLOAD_SIZE, "payload must be 1172 bytes");
    cell.payload_mut().copy_from_slice(&payload);
    Ok(cell)
}

fn check_parse(
    id: &str,
    input_hex: &str,
    result: &Outcome,
    parsed: Option<&Parsed>,
    error: Option<&ExpectedError>,
) {
    let input = unhex(input_hex);
    match (result, Cell::parse(&input)) {
        (Outcome::Valid, Ok(cell)) => {
            let want = parsed.unwrap_or_else(|| panic!("{id}: valid vector needs 'parsed'"));
            assert!(error.is_none(), "{id}: valid vector must not carry 'error'");
            assert_eq!(cell.version(), want.version, "{id}: version");
            assert_eq!(cell.cell_type().to_u8(), want.cell_type, "{id}: cell_type");
            assert_eq!(
                &cell.as_bytes()[2..4],
                unhex(&want.reserved_hex).as_slice(),
                "{id}: reserved bytes must be carried through verbatim"
            );
            assert_eq!(
                cell.routing_context().as_slice(),
                unhex(&want.routing_context_hex).as_slice(),
                "{id}: routing_context"
            );
            assert_eq!(cell.nonce(), parse_nonce(&want.nonce), "{id}: nonce");
            assert_eq!(
                cell.payload(),
                unhex(&want.payload_hex).as_slice(),
                "{id}: payload"
            );
            assert_eq!(
                cell.as_bytes().as_slice(),
                input.as_slice(),
                "{id}: parse then serialize must reproduce the input bytes"
            );
        }
        (Outcome::Invalid, Err(actual)) => {
            assert!(
                parsed.is_none(),
                "{id}: invalid vector must not carry 'parsed'"
            );
            let want = error.unwrap_or_else(|| panic!("{id}: invalid vector needs 'error'"));
            assert_eq!(&ExpectedError::from(actual), want, "{id}: error");
        }
        (Outcome::Valid, Err(actual)) => panic!("{id}: expected valid, got {actual:?}"),
        (Outcome::Invalid, Ok(cell)) => panic!("{id}: expected invalid, parsed {cell:?}"),
    }
}

fn check_build(
    id: &str,
    fields: &BuildFields,
    result: &Outcome,
    output_hex: Option<&str>,
    error: Option<&ExpectedError>,
) {
    match (result, build(fields)) {
        (Outcome::Valid, Ok(cell)) => {
            assert!(error.is_none(), "{id}: valid vector must not carry 'error'");
            let want = output_hex.unwrap_or_else(|| panic!("{id}: valid vector needs output_hex"));
            assert_eq!(cell.as_bytes().as_slice(), unhex(want).as_slice(), "{id}");
            assert_eq!(
                &cell.as_bytes()[2..4],
                &[0, 0],
                "{id}: reserved is zero on send"
            );
        }
        (Outcome::Invalid, Err(actual)) => {
            assert!(
                output_hex.is_none(),
                "{id}: invalid vector must not carry output_hex"
            );
            let want = error.unwrap_or_else(|| panic!("{id}: invalid vector needs 'error'"));
            assert_eq!(&ExpectedError::from(actual), want, "{id}: error");
        }
        (Outcome::Valid, Err(actual)) => panic!("{id}: expected valid, got {actual:?}"),
        (Outcome::Invalid, Ok(cell)) => panic!("{id}: expected invalid, built {cell:?}"),
    }
}

#[test]
fn header_constants_match_the_codec() {
    let file = load();
    assert_eq!(file.spec, "WIRE_FORMAT.md");
    assert_eq!(file.constants.cell_size, CELL_SIZE);
    assert_eq!(file.constants.header_size, HEADER_SIZE);
    assert_eq!(file.constants.payload_size, PAYLOAD_SIZE);
    assert_eq!(file.constants.version, VERSION_V1);
    assert_eq!(
        file.constants.cell_types.handshake,
        CellType::Handshake.to_u8()
    );
    assert_eq!(
        file.constants.cell_types.transport,
        CellType::Transport.to_u8()
    );
    assert_eq!(file.constants.cell_types.relay, CellType::Relay.to_u8());
    // mesh-wire checks length, then version, then type.
    assert_eq!(
        file.parameters.error_precedence,
        ["invalid_length", "unknown_version", "unknown_cell_type"]
    );
}

#[test]
fn every_vector_is_well_formed() {
    let file = load();
    let spec_text = read_repo_file("WIRE_FORMAT.md");
    assert_eq!(file.number_of_tests, file.tests.len());
    let mut ids = HashSet::new();
    for test in &file.tests {
        let (Test::Parse {
            id,
            comment,
            spec_ref,
            flags,
            ..
        }
        | Test::Build {
            id,
            comment,
            spec_ref,
            flags,
            ..
        }) = test;
        assert!(ids.insert(id.clone()), "duplicate id {id}");
        assert!(!comment.is_empty(), "{id}: empty comment");
        assert_spec_ref(id, spec_ref, &spec_text);
        for flag in flags {
            assert!(
                file.notes.contains_key(flag),
                "{id}: flag {flag} has no note"
            );
        }
    }
}

#[test]
fn every_vector_matches_the_codec() {
    let file = load();
    assert!(!file.tests.is_empty());
    for test in &file.tests {
        match test {
            Test::Parse {
                id,
                input_hex,
                result,
                parsed,
                error,
                ..
            } => check_parse(id, input_hex, result, parsed.as_ref(), error.as_ref()),
            Test::Build {
                id,
                build,
                result,
                output_hex,
                error,
                ..
            } => check_build(id, build, result, output_hex.as_deref(), error.as_ref()),
        }
    }
}
