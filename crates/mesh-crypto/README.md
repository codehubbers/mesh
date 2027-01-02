# mesh-crypto

Thin wrappers over audited crates for the primitives of [wire version 1](../../WIRE_FORMAT.md): ChaCha20-Poly1305, BLAKE2s and X25519.

> **Status: for review.** Not audited. [WIRE_FORMAT.md](../../WIRE_FORMAT.md) does not define four of its behaviours yet, so they follow the Noise specification for now. They change if the spec decides otherwise.

## What it does

- **`aead`**: ChaCha20-Poly1305 seal and open, in place on the caller's buffer, with the tag returned separately. The 64-bit wire nonce fills the 12-byte AEAD nonce as Noise lays it out. `rekey` derives the next key.
- **`hash`**: BLAKE2s-256 over one or more input parts.
- **`x25519`**: a key pair from 32 random bytes the caller supplies, and Diffie-Hellman.

Every primitive comes from a maintained crate. This crate adds no primitive and no protocol combiner.

## Where the spec is silent

| Question | Choice here | Source |
| --- | --- | --- |
| How does the 8-byte nonce fill the AEAD's 12 bytes? | Four zero bytes, then the counter in little-endian order | Noise rev. 34, section 12.3 |
| What does `Rekey()` compute? | The first 32 bytes of encrypting 32 zero bytes under nonce 2^64 - 1 with empty associated data | Noise rev. 34, section 4.2 |
| May a message use nonce 2^64 - 1? | No, seal and open refuse it | Noise rev. 34, section 5.1 |
| Is an all-zero X25519 result an error? | No, it is returned like any other result, as in `snow` | Noise rev. 34, section 12.1, which discourages the check that RFC 7748 section 6.1 allows |

`mesh-epoch` makes the same first three choices. Its `DESIGN.md` lists them too.

## Left out

- HMAC-BLAKE2s and Noise's `HKDF()`. Only the handshake key schedule needs them.
- ML-KEM. The milestone adds it later, with wire version 2.
- Handshakes, networking and a random number generator.

## Dependencies

| Crate | Version | License |
| --- | --- | --- |
| `chacha20poly1305` | 0.11 | Apache-2.0 OR MIT |
| `blake2` | 0.11 | MIT OR Apache-2.0 |
| `x25519-dalek` | 3.0 | BSD-3-Clause |
| `zeroize` | 1.8 | Apache-2.0 OR MIT |

All are built without default features. The three primitive crates have their `zeroize` feature on, and the build fails if one is switched off. The crate is `no_std` and forbids `unsafe` code.

## Checking it

```sh
cargo test -p mesh-crypto
```

The known answers come from RFC 8439 (ChaCha20-Poly1305), RFC 7748 (X25519) and RFC 7693 (BLAKE2s). The `rekey` chain matches the values in `mesh-epoch`, which Python's `cryptography` package produced. `crates/mesh-conformance/tests/crypto_seam.rs` checks that this crate and `mesh-epoch` seal and open each other's cells.

## Author

d3vn0mi

## License

Apache License 2.0, see [LICENSE](../../LICENSE).
