// SPDX-License-Identifier: Apache-2.0

//! Helpers shared by the test files.

/// Decodes hex, ignoring whitespace. Panics on bad input or a wrong length.
pub fn unhex<const N: usize>(hex: &str) -> [u8; N] {
    let digits: Vec<u8> = hex
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_digit(16).unwrap() as u8)
        .collect();
    let bytes: Vec<u8> = digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect();
    bytes.try_into().unwrap()
}
