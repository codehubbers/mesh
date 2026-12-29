// SPDX-License-Identifier: Apache-2.0

//! X25519 against RFC 7748 sections 5.2 and 6.1, and the all-zero check.

mod common;

use common::unhex;
use mesh_crypto::x25519::{PublicKey, SecretKey, ZeroSharedSecret};

#[test]
fn x25519_rfc7748_section_5_2() {
    let vectors = [
        (
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        ),
        // The top bit of this u-coordinate is set, and is ignored.
        (
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
        ),
    ];
    for (scalar, u, output) in vectors {
        let secret = SecretKey::from_bytes(unhex(scalar));
        let shared = secret
            .diffie_hellman(&PublicKey::from_bytes(unhex(u)))
            .unwrap();
        assert_eq!(shared.expose_secret(), &unhex::<32>(output));
    }
}

#[test]
fn x25519_rfc7748_section_6_1() {
    let alice = SecretKey::from_bytes(unhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob = SecretKey::from_bytes(unhex(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let alice_public = alice.public_key();
    let bob_public = bob.public_key();
    assert_eq!(
        alice_public.as_bytes(),
        &unhex::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );
    assert_eq!(
        bob_public.as_bytes(),
        &unhex::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    );

    let k = unhex::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(
        alice.diffie_hellman(&bob_public).unwrap().expose_secret(),
        &k
    );
    assert_eq!(
        bob.diffie_hellman(&alice_public).unwrap().expose_secret(),
        &k
    );
}

/// Small-order u-coordinates: 0, 1, the two points of order 8, and p - 1,
/// p and p + 1. Each makes the shared secret all zeros for every secret key.
/// OpenSSL (through Python's `cryptography`) refuses all seven too.
#[test]
fn small_order_public_keys_are_rejected() {
    let small_order = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    for secret in [[0u8; 32], [0x42; 32], [0xff; 32]] {
        let secret = SecretKey::from_bytes(secret);
        for hex in small_order {
            let public = PublicKey::from_bytes(unhex(hex));
            assert_eq!(
                secret.diffie_hellman(&public).unwrap_err(),
                ZeroSharedSecret,
                "{hex}"
            );
        }
    }
}

#[test]
fn debug_output_contains_no_secrets() {
    let secret = SecretKey::from_bytes([0x11; 32]);
    let peer = SecretKey::from_bytes([0x22; 32]).public_key();
    let shared = secret.diffie_hellman(&peer).unwrap();

    assert_eq!(format!("{secret:?}"), "SecretKey(<redacted>)");
    assert_eq!(format!("{shared:?}"), "SharedSecret(<redacted>)");
}
