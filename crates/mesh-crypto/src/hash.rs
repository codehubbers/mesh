// SPDX-License-Identifier: Apache-2.0

//! BLAKE2s-256, the `HASH()` of wire version 1 (Noise section 4.3).
//!
//! HMAC-BLAKE2s and Noise's `HKDF()` are left out. Only the Noise key schedule
//! uses them, and that belongs to the handshake, which is a later milestone.

use blake2::{Blake2s256, Digest};
use zeroize::ZeroizeOnDrop;

/// Size of a BLAKE2s-256 digest, Noise's `HASHLEN`, in bytes.
pub const HASH_SIZE: usize = 32;

// Fails to compile if the dependency's "zeroize" feature is ever switched off.
// `Blake2s256` does not state the trait itself. Its core holds the chaining
// state and does; the same feature makes its input buffer wipe itself.
const _: () = {
    const fn assert_zeroized<T: ZeroizeOnDrop>() {}
    assert_zeroized::<blake2::Blake2sVarCore>();
};

/// BLAKE2s-256 of the concatenation of `parts`, unkeyed.
///
/// Taking the input in parts lets a caller hash `h || data`, as Noise's
/// `MixHash()` does, without a buffer. `blake2s(&[a, b])` equals
/// `blake2s(&[&[a, b].concat()])`.
///
/// The digest comes back as a plain array. If it is secret, the caller wraps
/// it in [`zeroize::Zeroizing`].
pub fn blake2s(parts: &[&[u8]]) -> [u8; HASH_SIZE] {
    let mut hasher = Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}
