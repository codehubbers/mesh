// SPDX-License-Identifier: Apache-2.0

//! BLAKE2s-256 against RFC 7693 appendix B.

mod common;

use common::unhex;
use mesh_crypto::hash::blake2s;

#[test]
fn blake2s_rfc7693_appendix_b() {
    let expected = unhex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
    assert_eq!(blake2s(&[b"abc"]), expected);
    assert_eq!(blake2s(&[b"a", b"", b"bc"]), expected);
}
