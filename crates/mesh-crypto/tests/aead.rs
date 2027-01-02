// SPDX-License-Identifier: Apache-2.0

//! ChaCha20-Poly1305 and `rekey` through the public API.
//!
//! - RFC 8439 appendix A.5. Its nonce is four zero bytes then 01 to 08, which
//!   is exactly the Noise layout of one 64-bit counter. Section 2.8.2 uses a
//!   nonce the Noise layout cannot express, so it is a unit test in
//!   `src/aead.rs`.
//! - The `rekey` chain in `mesh-epoch/src/tests/known_answers.rs`, which
//!   `mesh-epoch/src/tests/known_answers.py` prints with Python's
//!   `cryptography` (OpenSSL).
//! - What the wrappers refuse: changed bits, wrong nonces and keys, the
//!   reserved nonce, and secrets in debug output.

mod common;

use common::unhex;
use mesh_crypto::aead::{self, CipherKey, RESERVED_NONCE, TAG_SIZE};

#[test]
fn chacha20_poly1305_rfc8439_appendix_a5() {
    let key = CipherKey::from_bytes(unhex(
        "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
    ));
    let nonce = 0x0807_0605_0403_0201;
    let ad: [u8; 12] = unhex("f33388860000000000004e91");
    let tag: [u8; 16] = unhex("eead9d67890cbb22392336fea1851f38");
    let ciphertext: [u8; 265] = unhex(
        "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2
         4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf
         332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855
         9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4
         b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e
         af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a
         0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10
         49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29
         a6ad5cb4022b02709b",
    );
    let plaintext = "Internet-Drafts are draft documents valid for a maximum of six \
months and may be updated, replaced, or obsoleted by other documents at any time. It is \
inappropriate to use Internet-Drafts as reference material or to cite them other than as \
/\u{201c}work in progress./\u{201d}";
    assert_eq!(plaintext.len(), 265);

    let mut buffer = ciphertext;
    aead::open_in_place(&key, nonce, &ad, &mut buffer, &tag).unwrap();
    assert_eq!(&buffer[..], plaintext.as_bytes());

    assert_eq!(aead::seal_in_place(&key, nonce, &ad, &mut buffer), Ok(tag));
    assert_eq!(buffer, ciphertext);
}

/// Noise `REKEY(k)` from key 00..1f, three times.
#[test]
fn rekey_chain_matches_mesh_epoch_and_openssl() {
    let expected = [
        "50835543a205b22c9323f2022bc4f67d838f90e61d5ccf33c4513e01f85b5042",
        "30fe3726fa0f864af01d15663c77f95e490e30143788af57e90d56fb9aa71609",
        "83a272a70ec674e16167ca927f6556225f00403ccf784202ea421eec6250d359",
    ];
    let mut key = CipherKey::from_bytes(core::array::from_fn(|i| i as u8));
    for (epoch, hex) in expected.iter().enumerate() {
        key = aead::rekey(&key).unwrap();
        assert_eq!(
            key.expose_secret(),
            &unhex::<32>(hex),
            "epoch {}",
            epoch + 1
        );
    }
}

const NONCE: u64 = 0x0001_0000_0000_0002;
const AD: [u8; 28] = [0xa5; 28];

fn key(byte: u8) -> CipherKey {
    CipherKey::from_bytes([byte; 32])
}

fn sealed() -> ([u8; 64], [u8; TAG_SIZE]) {
    let mut buffer = [0x5a; 64];
    let tag = aead::seal_in_place(&key(1), NONCE, &AD, &mut buffer).unwrap();
    (buffer, tag)
}

/// Opens a copy and checks that a failure leaves the buffer as it was.
fn opens(key: &CipherKey, nonce: u64, ad: &[u8], buffer: &[u8; 64], tag: &[u8; 16]) -> bool {
    let mut copy = *buffer;
    let result = aead::open_in_place(key, nonce, ad, &mut copy, tag);
    if result.is_err() {
        assert_eq!(&copy, buffer, "a failed open changed the buffer");
    }
    result.is_ok()
}

#[test]
fn the_genuine_message_opens() {
    let (buffer, tag) = sealed();
    assert!(opens(&key(1), NONCE, &AD, &buffer, &tag));
}

#[test]
fn every_flipped_bit_fails() {
    let (buffer, tag) = sealed();
    for bit in 0..buffer.len() * 8 {
        let mut changed = buffer;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(
            !opens(&key(1), NONCE, &AD, &changed, &tag),
            "ciphertext bit {bit}"
        );
    }
    for bit in 0..TAG_SIZE * 8 {
        let mut changed = tag;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(
            !opens(&key(1), NONCE, &AD, &buffer, &changed),
            "tag bit {bit}"
        );
    }
    for bit in 0..AD.len() * 8 {
        let mut changed = AD;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(
            !opens(&key(1), NONCE, &changed, &buffer, &tag),
            "AD bit {bit}"
        );
    }
}

#[test]
fn a_wrong_nonce_or_key_fails() {
    let (buffer, tag) = sealed();
    for nonce in [0, NONCE - 1, NONCE + 1, NONCE ^ (1 << 63)] {
        assert!(
            !opens(&key(1), nonce, &AD, &buffer, &tag),
            "nonce {nonce:#x}"
        );
    }
    assert!(!opens(&key(2), NONCE, &AD, &buffer, &tag));
    assert!(!opens(&key(1), NONCE, &AD[..27], &buffer, &tag));
}

#[test]
fn the_reserved_nonce_is_refused_for_messages() {
    let mut buffer = [0u8; 32];
    assert_eq!(
        aead::seal_in_place(&key(1), RESERVED_NONCE, &[], &mut buffer),
        Err(aead::Error)
    );
    assert_eq!(buffer, [0; 32], "a refused seal changed the buffer");

    // Even a tag that is genuine for that nonce: its first 32 ciphertext bytes
    // of zeros would be the next key.
    let next = aead::rekey(&key(1)).unwrap();
    let mut buffer = *next.expose_secret();
    assert!(aead::open_in_place(&key(1), RESERVED_NONCE, &[], &mut buffer, &[0; 16]).is_err());

    // The last nonce a message may use still works.
    let tag = aead::seal_in_place(&key(1), RESERVED_NONCE - 1, &[], &mut buffer).unwrap();
    aead::open_in_place(&key(1), RESERVED_NONCE - 1, &[], &mut buffer, &tag).unwrap();
}

#[test]
fn rekey_gives_a_different_key_that_opens_nothing_old() {
    let (buffer, tag) = sealed();
    let next = aead::rekey(&key(1)).unwrap();
    assert_ne!(next.expose_secret(), key(1).expose_secret());
    assert!(!opens(&next, NONCE, &AD, &buffer, &tag));
}

#[test]
fn debug_output_contains_no_secrets() {
    assert_eq!(format!("{:?}", key(0x33)), "CipherKey(<redacted>)");
}
