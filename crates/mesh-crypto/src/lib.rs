// SPDX-License-Identifier: Apache-2.0

//! Thin wrappers over audited crates for the primitives of
//! [wire version 1](https://github.com/codehubbers/mesh/blob/main/WIRE_FORMAT.md):
//! ChaCha20-Poly1305, BLAKE2s and X25519.
//!
//! Every primitive comes from a maintained RustCrypto or dalek crate. This
//! crate implements no primitive and no protocol combiner. It fixes the few
//! choices that sit between a primitive and the protocol, names them, and
//! tests them against published vectors.
//!
//! This code has not been audited, and it makes no claim that the protocol is
//! complete or secure.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
