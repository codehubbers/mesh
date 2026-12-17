// SPDX-License-Identifier: Apache-2.0

// The items here are `pub` because `Duplex` names them in its signature, but
// lib.rs does not export them. Only this crate's own tests can swap the cipher.

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use mesh_wire::{HEADER_SIZE, PAYLOAD_SIZE};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{KEY_SIZE, Nonce, TransportKey};

/// Size of the AEAD tag that ends every sealed payload, in bytes.
pub const TAG_SIZE: usize = 16;

/// Size of the plaintext inside a transport cell, in bytes.
///
/// Opaque to this crate. WIRE_FORMAT.md puts a 2-byte length first; reading it
/// is the job of the layer that owns the inner framing.
pub const PLAINTEXT_SIZE: usize = PAYLOAD_SIZE - TAG_SIZE;

/// The cipher refused an operation, or a cell did not authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CipherError;

/// The three operations the epoch state machines need from a cipher.
///
/// This is a seam for tests, not a negotiation point: wire version 1 has one
/// suite, [`ChaChaPoly`]. Every method can fail. When one does, no nonce is
/// spent and no cell is accepted.
pub trait TransportCipher {
    /// Encrypts `buffer` in place and returns the tag.
    fn seal(
        &self,
        key: &TransportKey,
        nonce: Nonce,
        header: &[u8; HEADER_SIZE],
        buffer: &mut [u8; PLAINTEXT_SIZE],
    ) -> Result<[u8; TAG_SIZE], CipherError>;

    /// Verifies `tag` and decrypts `buffer` in place.
    fn open(
        &self,
        key: &TransportKey,
        nonce: Nonce,
        header: &[u8; HEADER_SIZE],
        buffer: &mut [u8; PLAINTEXT_SIZE],
        tag: &[u8; TAG_SIZE],
    ) -> Result<(), CipherError>;

    /// Derives the key of the following epoch.
    fn rekey(&self, key: &TransportKey) -> Result<TransportKey, CipherError>;
}

// Fails to compile if the dependency's `zeroize` feature is ever switched off.
const _: () = {
    const fn assert_zeroized<T: ZeroizeOnDrop>() {}
    assert_zeroized::<ChaCha20Poly1305>();
};

/// ChaCha20-Poly1305 as Noise uses it, with the 28-byte cell header as
/// associated data.
#[derive(Debug, Clone, Copy)]
pub struct ChaChaPoly;

impl ChaChaPoly {
    // Built per operation and dropped (zeroized) right after, so the cipher never
    // holds a copy of the transport key for longer than one call.
    fn aead(key: &TransportKey) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(key.expose_secret().into())
    }

    /// `rekey` encrypts zeros under the reserved nonce and calls the result the
    /// next key. A message of zeros sealed under that nonce would put the next
    /// key on the wire. [`Sender`](crate::sender::Sender) never gets there; this
    /// makes sure of it where the damage would happen.
    fn message_nonce(nonce: Nonce) -> Result<[u8; 12], CipherError> {
        if nonce == Nonce::RESERVED {
            return Err(CipherError);
        }
        Ok(nonce.to_aead_nonce())
    }
}

impl TransportCipher for ChaChaPoly {
    fn seal(
        &self,
        key: &TransportKey,
        nonce: Nonce,
        header: &[u8; HEADER_SIZE],
        buffer: &mut [u8; PLAINTEXT_SIZE],
    ) -> Result<[u8; TAG_SIZE], CipherError> {
        Self::aead(key)
            .encrypt_inout_detached(
                &Self::message_nonce(nonce)?.into(),
                header,
                buffer.as_mut_slice().into(),
            )
            .map(Into::into)
            .map_err(|_| CipherError)
    }

    fn open(
        &self,
        key: &TransportKey,
        nonce: Nonce,
        header: &[u8; HEADER_SIZE],
        buffer: &mut [u8; PLAINTEXT_SIZE],
        tag: &[u8; TAG_SIZE],
    ) -> Result<(), CipherError> {
        Self::aead(key)
            .decrypt_inout_detached(
                &Self::message_nonce(nonce)?.into(),
                header,
                buffer.as_mut_slice().into(),
                tag.into(),
            )
            .map_err(|_| CipherError)
    }

    /// Noise `REKEY(k)`: the first 32 bytes of encrypting 32 zero bytes under
    /// nonce 2^64 - 1 with empty associated data. The hash function is not
    /// involved.
    fn rekey(&self, key: &TransportKey) -> Result<TransportKey, CipherError> {
        let mut block = Zeroizing::new([0u8; KEY_SIZE]);
        Self::aead(key)
            .encrypt_inout_detached(
                &Nonce::RESERVED.to_aead_nonce().into(),
                &[],
                block.as_mut_slice().into(),
            )
            .map_err(|_| CipherError)?;
        Ok(block.into())
    }
}
