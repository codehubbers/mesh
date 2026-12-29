// SPDX-License-Identifier: Apache-2.0

//! The tests live inside the crate because they start mid-session, shorten the
//! timers and swap the cipher. No caller should be able to do any of that, so
//! none of it is exported. `tests/public_api.rs` uses the crate from outside.

mod adversarial;
mod known_answers;
mod required_vectors;
mod vectors;

use std::cell::Cell as Counter;
use std::rc::Rc;

use mesh_wire::HEADER_SIZE;

use crate::cipher::{ChaChaPoly, CipherError, TAG_SIZE, TransportCipher};
use crate::{Instant, Nonce, PLAINTEXT_SIZE, TransportKey};

const SESSION: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];

type Plaintext = [u8; PLAINTEXT_SIZE];

fn at(millis: u64) -> Instant {
    Instant::from_millis(millis)
}

fn nonce(epoch: u64, sequence: u16) -> Nonce {
    Nonce::from_parts(epoch, sequence).expect("epoch fits 48 bits")
}

/// The key 00 01 02 .. 1f.
fn key() -> TransportKey {
    TransportKey::from_bytes(core::array::from_fn(|index| index as u8))
}

/// [`key`] moved forward to the given epoch.
fn key_at(epoch: u64) -> TransportKey {
    (0..epoch).fold(key(), |key, _| ChaChaPoly.rekey(&key).unwrap())
}

/// Byte i is i mod 251, so no two 64-byte cipher blocks see the same input.
fn pattern() -> Plaintext {
    core::array::from_fn(|index| (index % 251) as u8)
}

/// How often each cipher operation ran.
#[derive(Default)]
struct Calls {
    seal: Counter<u32>,
    open: Counter<u32>,
    rekey: Counter<u32>,
}

/// A cipher with its calls counted and two off switches.
///
/// Real ChaCha20-Poly1305 takes about a quarter of a millisecond per cell in an
/// unoptimized build. Tests that need tens of thousands of cells set `toy`,
/// which leaves the plaintext readable but still detects any changed bit in the
/// key, nonce, header, ciphertext or tag.
#[derive(Clone, Default)]
struct Probe {
    calls: Rc<Calls>,
    broken: Rc<Counter<bool>>,
    /// Breaks `rekey` alone, so that a seal still works right before it.
    rekey_broken: Rc<Counter<bool>>,
    toy: bool,
}

/// Each round is a bijection of the state for a fixed input word, so inputs
/// that differ in one word always end in different states.
fn toy_hash(key: &TransportKey, nonce: Nonce, parts: [&[u8]; 2]) -> [u8; TAG_SIZE] {
    let mut state = nonce.as_u64();
    let key: &[u8] = key.expose_secret();
    for part in [key, parts[0], parts[1]] {
        for chunk in part.chunks(8) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            state = (state ^ u64::from_le_bytes(word))
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .rotate_left(29);
        }
    }
    let mut tag = [0; TAG_SIZE];
    tag[..8].copy_from_slice(&state.to_le_bytes());
    tag
}

impl Probe {
    fn toy() -> Self {
        Self {
            toy: true,
            ..Self::default()
        }
    }

    fn gate(&self) -> Result<(), CipherError> {
        if self.broken.get() {
            Err(CipherError)
        } else {
            Ok(())
        }
    }
}

impl TransportCipher for Probe {
    fn seal(
        &self,
        key: &TransportKey,
        nonce: Nonce,
        header: &[u8; HEADER_SIZE],
        buffer: &mut Plaintext,
    ) -> Result<[u8; TAG_SIZE], CipherError> {
        self.calls.seal.set(self.calls.seal.get() + 1);
        self.gate()?;
        if self.toy {
            return Ok(toy_hash(key, nonce, [header, buffer]));
        }
        ChaChaPoly.seal(key, nonce, header, buffer)
    }

    fn open(
        &self,
        key: &TransportKey,
        nonce: Nonce,
        header: &[u8; HEADER_SIZE],
        buffer: &mut Plaintext,
        tag: &[u8; TAG_SIZE],
    ) -> Result<(), CipherError> {
        self.calls.open.set(self.calls.open.get() + 1);
        self.gate()?;
        if self.toy {
            let genuine = toy_hash(key, nonce, [header, buffer]) == *tag;
            return if genuine { Ok(()) } else { Err(CipherError) };
        }
        ChaChaPoly.open(key, nonce, header, buffer, tag)
    }

    fn rekey(&self, key: &TransportKey) -> Result<TransportKey, CipherError> {
        self.calls.rekey.set(self.calls.rekey.get() + 1);
        self.gate()?;
        if self.rekey_broken.get() {
            return Err(CipherError);
        }
        ChaChaPoly.rekey(key)
    }
}

/// xorshift64, seeded the same way as the mesh-wire tests.
struct Rng(u64);

impl Rng {
    fn new(round: u64) -> Self {
        Self(0x9e37_79b9_7f4a_7c15 ^ round.wrapping_mul(0xbf58_476d_1ce4_e5b9))
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() >> 16) as usize % bound
    }
}
