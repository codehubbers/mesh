// SPDX-License-Identifier: Apache-2.0

//! Helpers shared by the vector checks: file loading, hex, nonce strings and
//! `spec_ref` validation.

use std::path::PathBuf;

/// Reads a file relative to the repository root.
pub fn read_repo_file(relative: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

/// Decodes lowercase hex. Uppercase or odd-length input is a vector bug.
pub fn unhex(hex: &str) -> Vec<u8> {
    assert!(
        hex.len().is_multiple_of(2),
        "hex string must have even length"
    );
    assert!(
        hex.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "hex string must be lowercase hex"
    );
    hex.as_bytes()
        .chunks(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        })
        .collect()
}

/// Parses a nonce written as `0x` followed by exactly 16 lowercase hex digits.
pub fn parse_nonce(text: &str) -> u64 {
    let digits = text
        .strip_prefix("0x")
        .unwrap_or_else(|| panic!("nonce {text:?} must start with 0x"));
    assert_eq!(digits.len(), 16, "nonce {text:?} must have 16 hex digits");
    assert_eq!(unhex(digits).len(), 8);
    u64::from_str_radix(digits, 16).unwrap()
}

/// Asserts that `spec_ref` is a comma-separated list of WIRE_FORMAT.md
/// requirement IDs (`"WIRE-105, WIRE-106"`).
///
/// Once WIRE_FORMAT.md carries `[WIRE-NNN]` tags, every listed ID must also
/// name a tagged requirement there. Before the tagged spec lands, only the
/// format is checked.
pub fn assert_spec_ref(id: &str, spec_ref: &str, spec_text: &str) {
    let spec_is_tagged = spec_text.contains("[WIRE-");
    for requirement in spec_ref.split(", ") {
        let digits = requirement.strip_prefix("WIRE-").unwrap_or_else(|| {
            panic!("{id}: spec_ref {spec_ref:?} must list IDs like \"WIRE-105, WIRE-106\"")
        });
        assert!(
            digits.len() == 3 && digits.bytes().all(|b| b.is_ascii_digit()),
            "{id}: malformed requirement ID {requirement:?}"
        );
        if spec_is_tagged {
            assert!(
                spec_text.contains(&format!("[{requirement}]")),
                "{id}: {requirement} is not a requirement ID in WIRE_FORMAT.md"
            );
        }
    }
}
