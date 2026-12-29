// SPDX-License-Identifier: Apache-2.0

//! X25519 Diffie-Hellman (RFC 7748), the `DH()` of wire version 1.
//!
//! The crate picks no random number generator. The caller passes 32 random
//! bytes to [`SecretKey::from_bytes`], so the same code runs with an
//! operating system RNG, a hardware RNG or a test vector.
//!
//! [`SecretKey::diffie_hellman`] rejects an all-zero shared secret. That
//! happens when the peer's public key is a point of small order. RFC 7748
//! section 6.1 says both sides MAY check for it and abort. Noise section 12.1
//! allows the check but discourages it, because it adds implementation
//! variance. WIRE_FORMAT.md does not say either way yet, so this is a choice
//! of this crate, and the spec may still overrule it.

use x25519_dalek::{SharedSecret as DalekShared, StaticSecret};
use zeroize::ZeroizeOnDrop;

/// Size of a public key, a secret key and a shared secret, Noise's `DHLEN`,
/// in bytes.
pub const KEY_SIZE: usize = 32;

// Fails to compile if the dependency's "zeroize" feature is ever switched off.
const _: () = {
    const fn assert_zeroized<T: ZeroizeOnDrop>() {}
    assert_zeroized::<StaticSecret>();
    assert_zeroized::<DalekShared>();
};

/// The Diffie-Hellman result was all zeros, because the peer's public key has
/// small order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZeroSharedSecret;

impl core::fmt::Display for ZeroSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("X25519 shared secret is all zeros")
    }
}

impl core::error::Error for ZeroSharedSecret {}

/// An X25519 public key, the u-coordinate of a point in RFC 7748 encoding.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PublicKey([u8; KEY_SIZE]);

impl PublicKey {
    /// Takes the 32 bytes as they arrive on the wire. Every value is accepted
    /// here; RFC 7748 section 5 ignores the top bit.
    pub const fn from_bytes(bytes: [u8; KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// The 32 bytes to put on the wire.
    pub const fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.0
    }
}

/// An X25519 secret key, for a static identity or one handshake's ephemeral.
///
/// It cannot be cloned, prints as redacted, and is overwritten with zeros when
/// dropped.
pub struct SecretKey(StaticSecret);

impl SecretKey {
    /// Takes 32 bytes, which must come from a cryptographically secure random
    /// number generator. RFC 7748 section 5 clamps them when they are used,
    /// so any 32 bytes are a valid key.
    ///
    /// Arrays are copied, so the caller still has to wipe its own.
    pub fn from_bytes(random: [u8; KEY_SIZE]) -> Self {
        Self(StaticSecret::from(random))
    }

    /// The matching public key, `X25519(k, 9)`.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(x25519_dalek::PublicKey::from(&self.0).to_bytes())
    }

    /// `X25519(k, their_public)`.
    ///
    /// # Errors
    ///
    /// [`ZeroSharedSecret`] if the result is all zeros. The check runs in
    /// constant time.
    pub fn diffie_hellman(
        &self,
        their_public: &PublicKey,
    ) -> Result<SharedSecret, ZeroSharedSecret> {
        let shared = self
            .0
            .diffie_hellman(&x25519_dalek::PublicKey::from(their_public.0));
        if !shared.was_contributory() {
            return Err(ZeroSharedSecret);
        }
        Ok(SharedSecret(shared))
    }
}

// The field does the work; this only states it for callers.
impl ZeroizeOnDrop for SecretKey {}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

/// The output of [`SecretKey::diffie_hellman`]. Never all zeros.
///
/// It cannot be cloned, prints as redacted, and is overwritten with zeros when
/// dropped.
pub struct SharedSecret(DalekShared);

impl SharedSecret {
    /// The raw secret, for the key schedule. Named so that every use stands
    /// out in review.
    pub fn expose_secret(&self) -> &[u8; KEY_SIZE] {
        self.0.as_bytes()
    }
}

// The field does the work; this only states it for callers.
impl ZeroizeOnDrop for SharedSecret {}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}
