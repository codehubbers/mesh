// SPDX-License-Identifier: Apache-2.0

//! Thin wrappers over audited crates for the primitives of
//! [wire version 1](https://github.com/codehubbers/mesh/blob/main/WIRE_FORMAT.md):
//! ChaCha20-Poly1305, BLAKE2s and X25519.
//!
//! Every primitive comes from a maintained RustCrypto or dalek crate. This
//! crate implements no primitive and no protocol combiner. It fixes the few
//! choices that sit between a primitive and the protocol, names them, and
//! tests them against published vectors:
//!
//! - [`aead`] seals and opens with ChaCha20-Poly1305 in place, lays out the
//!   Noise nonce, and computes Noise's default `REKEY()`.
//! - [`hash`] computes BLAKE2s-256.
//! - [`x25519`] builds key pairs from caller randomness, and runs
//!   Diffie-Hellman that rejects an all-zero result.
//!
//! Four of those choices are not in WIRE_FORMAT.md yet. Until the spec
//! settles them, [`aead::noise_nonce`], [`aead::rekey`] and the refusal of
//! [`aead::RESERVED_NONCE`] follow the Noise specification (revision 34), and
//! the all-zero check in [`x25519::SecretKey::diffie_hellman`] follows
//! RFC 7748 section 6.1.
//!
//! Secret keys cannot be cloned, print as redacted, and are overwritten with
//! zeros when dropped. There is no randomness, no clock and no heap use here.
//!
//! This code has not been audited, and it makes no claim that the protocol is
//! complete or secure.
//!
//! ```
//! use mesh_crypto::aead::{self, CipherKey};
//!
//! let key = CipherKey::from_bytes([7; 32]); // from the handshake
//! let header = [1u8; 28];
//! let mut buffer = *b"hello";
//!
//! let tag = aead::seal_in_place(&key, 42, &header, &mut buffer)?;
//! aead::open_in_place(&key, 42, &header, &mut buffer, &tag)?;
//! assert_eq!(&buffer, b"hello");
//!
//! // Any other nonce fails.
//! aead::seal_in_place(&key, 42, &header, &mut buffer)?;
//! assert!(aead::open_in_place(&key, 43, &header, &mut buffer, &tag).is_err());
//! # Ok::<(), aead::Error>(())
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod aead;
pub mod hash;
pub mod x25519;
