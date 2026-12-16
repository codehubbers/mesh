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

/// GitHub-style anchor for a markdown heading.
fn slug(heading: &str) -> String {
    heading
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_')
        .map(|c| if c == ' ' { '-' } else { c })
        .collect()
}

/// Asserts that `spec_ref` is `WIRE_FORMAT.md#<anchor>` and that the anchor
/// names a real heading of WIRE_FORMAT.md.
pub fn assert_spec_ref_exists(id: &str, spec_ref: &str, spec_text: &str) {
    let anchor = spec_ref
        .strip_prefix("WIRE_FORMAT.md#")
        .unwrap_or_else(|| panic!("{id}: spec_ref {spec_ref:?} must start with WIRE_FORMAT.md#"));
    let found = spec_text
        .lines()
        .filter(|line| line.starts_with('#'))
        .any(|line| slug(line.trim_start_matches('#')) == anchor);
    assert!(
        found,
        "{id}: spec_ref {spec_ref:?} does not match any heading in WIRE_FORMAT.md"
    );
}
