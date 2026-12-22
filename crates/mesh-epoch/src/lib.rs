// SPDX-License-Identifier: Apache-2.0

//! Per-direction transport keys, replay windows and implicit key epochs for
//! the [mesh wire format](https://github.com/codehubbers/mesh/blob/main/WIRE_FORMAT.md).
//!
//! This crate implements the "Rekey and key epochs" section. It turns a
//! 1156-byte plaintext into a sealed transport [`Cell`](mesh_wire::Cell) and
//! back, over a network that drops, reorders, duplicates and forges cells.
//!
//! [`Duplex`] is one session. It seals outgoing cells and opens incoming ones,
//! and each direction changes keys on its own.
//!
//! What it enforces:
//!
//! 1. Every check that needs no key runs before decryption, and each cell
//!    costs at most one AEAD verification.
//! 2. A received cell changes the epoch, the active key or a replay window only
//!    after it authenticates.
//! 3. A retained key and its replay window are one value, so neither can
//!    outlive the other.
//! 4. One `Duplex` never uses a nonce twice. It refuses to seal rather than
//!    wrap. Building two from the same keys is the caller's to avoid.
//!
//! The caller supplies the time and the keys. There is no clock, no socket,
//! no randomness and no heap use here. Handshakes, the framing inside the
//! plaintext, acknowledgements and I/O belong to other layers.
//!
//! This code has not been audited, and it makes no claim that the protocol is
//! complete or secure. The design document next to it lists the known gaps. One
//! of them matters to every caller today: an endpoint that only receives for two
//! rekey intervals can no longer be heard by its peer.
//!
//! ```
//! use mesh_epoch::{Duplex, Instant, PLAINTEXT_SIZE, TransportKey};
//!
//! let (a_to_b, b_to_a) = ([1u8; 32], [2u8; 32]); // from the handshake
//! let session_id = [7u8; 16];
//! let now = Instant::from_millis(0);
//! let key = TransportKey::from_bytes;
//!
//! let mut alice = Duplex::new(key(a_to_b), key(b_to_a), session_id, now)?;
//! let mut bob = Duplex::new(key(b_to_a), key(a_to_b), session_id, now)?;
//!
//! let cell = alice.seal(&[0x5a; PLAINTEXT_SIZE], now)?;
//! let opened = bob.open(&cell, now)?;
//! assert_eq!(opened.plaintext(), &[0x5a; PLAINTEXT_SIZE]);
//!
//! // The same cell a second time is a replay.
//! assert!(bob.open(&cell, now).is_err());
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod cipher;
mod duplex;
mod key;
mod nonce;
mod params;
mod receiver;
mod replay;
mod sender;
#[cfg(test)]
mod tests;
mod time;

pub use cipher::PLAINTEXT_SIZE;
pub use duplex::{Duplex, SharedKey};
pub use key::{KEY_SIZE, TransportKey};
pub use nonce::Nonce;
pub use receiver::{KeySlot, Opened, ReceiverState, Reject};
pub use sender::{SendError, SenderState, TimerOutcome};
pub use time::Instant;
