// SPDX-License-Identifier: Apache-2.0

//! ChaCha20-Poly1305 as Noise uses it, and Noise's default `REKEY()`.
//!
//! Two parts of this module follow the Noise specification (revision 34)
//! because WIRE_FORMAT.md does not say yet how they work:
//!
//! - [`noise_nonce`]: how the 8-byte wire nonce fills the AEAD's 12 bytes
//!   (Noise section 12.3).
//! - [`rekey`]: what `Rekey()` computes (Noise section 4.2).
//!
//! Both are open questions in the spec. If the spec settles on something
//! else, these two functions change and nothing else in the crate does.
//!
//! The functions work in place on the caller's buffer and return the tag
//! separately, so a cell can be sealed and opened without a copy or a heap.

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Size of a cipher key, in bytes.
pub const KEY_SIZE: usize = 32;

/// Size of the authentication tag, in bytes.
pub const TAG_SIZE: usize = 16;

/// The nonce Noise reserves for [`rekey`]: 2^64 - 1.
///
/// Noise section 5.1 never uses it for a message, so [`seal_in_place`] and
/// [`open_in_place`] refuse it. If they did not, a message of 32 zero bytes
/// sealed under it would put the next key on the wire.
pub const RESERVED_NONCE: u64 = u64::MAX;

/// The cipher refused an operation, or the input did not authenticate.
///
/// It carries no detail on purpose: telling a forged tag apart from a wrong
/// key would help nobody but an attacker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error;

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AEAD operation refused or authentication failed")
    }
}

impl core::error::Error for Error {}

/// A 32-byte ChaCha20-Poly1305 key, the `k` of a Noise `CipherState`.
///
/// It cannot be cloned, prints as redacted, and is overwritten with zeros when
/// dropped. Moving a value in Rust may leave a copy of its bytes behind, and
/// safe code cannot reach that copy, so zeroizing narrows the window for a
/// memory dump without closing it.
pub struct CipherKey(Zeroizing<[u8; KEY_SIZE]>);

impl CipherKey {
    /// Takes raw key bytes, normally one half of a Noise `Split()`.
    ///
    /// Arrays are copied, so the caller still has to wipe its own.
    pub fn from_bytes(bytes: [u8; KEY_SIZE]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The raw key. Named so that every use stands out in review.
    pub fn expose_secret(&self) -> &[u8; KEY_SIZE] {
        &self.0
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        // Built per call and dropped (zeroized) right after, so the library
        // never holds a copy of the key for longer than one operation.
        ChaCha20Poly1305::new(self.expose_secret().into())
    }
}

// The field does the work; this only states it for callers.
impl ZeroizeOnDrop for CipherKey {}

impl core::fmt::Debug for CipherKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CipherKey(<redacted>)")
    }
}

// Fails to compile if the dependency's "zeroize" feature is ever switched off.
const _: () = {
    const fn assert_zeroized<T: ZeroizeOnDrop>() {}
    assert_zeroized::<ChaCha20Poly1305>();
};

/// The 12-byte AEAD nonce for the 64-bit counter `n`.
///
/// Noise section 12.3: 32 bits of zeros, then `n` in little-endian order. The
/// wire nonce is already little-endian, so the result is four zero bytes
/// followed by cell bytes 20 to 27 as they are.
///
/// This follows Noise because WIRE_FORMAT.md does not define it yet.
pub const fn noise_nonce(n: u64) -> [u8; 12] {
    let [a, b, c, d, e, f, g, h] = n.to_le_bytes();
    [0, 0, 0, 0, a, b, c, d, e, f, g, h]
}

/// Encrypts `buffer` in place and returns the tag.
///
/// `ad` is the associated data: it is authenticated but not encrypted. For a
/// transport cell it is the 28-byte header.
///
/// # Errors
///
/// Refuses [`RESERVED_NONCE`], and a buffer longer than ChaCha20-Poly1305
/// allows. On error the buffer is unchanged.
pub fn seal_in_place(
    key: &CipherKey,
    nonce: u64,
    ad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_SIZE], Error> {
    seal_raw(key, &message_nonce(nonce)?, ad, buffer)
}

/// Verifies `tag` and decrypts `buffer` in place.
///
/// # Errors
///
/// Fails if the tag does not match the key, nonce, associated data and
/// ciphertext, and refuses [`RESERVED_NONCE`]. On error the buffer is
/// unchanged, so no unauthenticated plaintext reaches the caller.
pub fn open_in_place(
    key: &CipherKey,
    nonce: u64,
    ad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_SIZE],
) -> Result<(), Error> {
    open_raw(key, &message_nonce(nonce)?, ad, buffer, tag)
}

/// Noise `REKEY(k)`: the first 32 bytes of `ENCRYPT(k, 2^64 - 1, "", zeros)`,
/// where `zeros` is 32 zero bytes. The tag is dropped.
///
/// This is the default in Noise section 4.2, and it uses only the cipher, not
/// the hash. It follows Noise because WIRE_FORMAT.md does not define
/// `Rekey()` yet. THREAT_MODEL.md calls it "a one-way hash", which could be
/// read as BLAKE2s and would give different keys.
///
/// # Errors
///
/// Never fails for a 32-byte block. The `Result` keeps the signature of
/// [`seal_in_place`] so that a caller handles every cipher call the same way.
pub fn rekey(key: &CipherKey) -> Result<CipherKey, Error> {
    let mut block = Zeroizing::new([0u8; KEY_SIZE]);
    seal_raw(key, &noise_nonce(RESERVED_NONCE), &[], block.as_mut_slice())?;
    Ok(CipherKey(block))
}

fn message_nonce(nonce: u64) -> Result<[u8; 12], Error> {
    if nonce == RESERVED_NONCE {
        return Err(Error);
    }
    Ok(noise_nonce(nonce))
}

fn seal_raw(
    key: &CipherKey,
    nonce: &[u8; 12],
    ad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_SIZE], Error> {
    key.cipher()
        .encrypt_inout_detached(nonce.into(), ad, buffer.into())
        .map(Into::into)
        .map_err(|_| Error)
}

fn open_raw(
    key: &CipherKey,
    nonce: &[u8; 12],
    ad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_SIZE],
) -> Result<(), Error> {
    key.cipher()
        .decrypt_inout_detached(nonce.into(), ad, buffer.into(), tag.into())
        .map_err(|_| Error)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8439 section 2.8.2. Its nonce starts with `07 00 00 00`, which the
    /// Noise layout cannot produce, so this goes through the raw functions.
    #[test]
    fn rfc8439_section_2_8_2() {
        let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        let nonce = [7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let ad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you \
only one tip for the future, sunscreen would be it.";
        let ciphertext = [
            0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
            0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7,
            0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa,
            0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
            0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
            0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
            0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4,
            0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
            0x61, 0x16,
        ];
        let tag = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];
        let key = CipherKey::from_bytes(key);

        let mut buffer = *plaintext;
        assert_eq!(seal_raw(&key, &nonce, &ad, &mut buffer), Ok(tag));
        assert_eq!(buffer, ciphertext);

        assert_eq!(open_raw(&key, &nonce, &ad, &mut buffer, &tag), Ok(()));
        assert_eq!(&buffer, plaintext);
    }

    #[test]
    fn noise_nonce_is_four_zero_bytes_then_the_counter_little_endian() {
        assert_eq!(
            noise_nonce(0x0807_0605_0403_0201),
            [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(noise_nonce(0), [0; 12]);
        assert_eq!(
            noise_nonce(RESERVED_NONCE),
            [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
    }
}
