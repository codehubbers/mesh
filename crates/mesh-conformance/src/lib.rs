// SPDX-License-Identifier: Apache-2.0

//! Test-only crate that checks the language-neutral conformance vectors in
//! `vectors/` against this repository's code.
//!
//! The shared rekey types let `mesh-epoch` run these same vectors with private
//! test fixtures. The reference checks live in `tests/`.
//!
//! - `tests/cells.rs` runs `vectors/cells.json` against the real
//!   [`mesh-wire`](https://github.com/codehubbers/mesh/tree/main/crates/mesh-wire)
//!   codec.
//! - `tests/rekey.rs` runs `vectors/rekey.json` against a small reference
//!   epoch state machine defined inside that test, to prove the vectors are
//!   self-consistent with the spec text.
//! - `tests/crypto_seam.rs` checks that `mesh-crypto` and `mesh-epoch` seal
//!   and open each other's transport cells, before and after a rekey.

#![forbid(unsafe_code)]

pub mod rekey;
