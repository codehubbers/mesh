# SPDX-License-Identifier: Apache-2.0
"""Prints the expected values in known_answers.rs.

Written from WIRE_FORMAT.md and the Noise specification. It shares no code with
the Rust crate.

    pip install cryptography
    python3 crates/mesh-epoch/src/tests/known_answers.py
"""

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

SESSION = bytes(range(0xA0, 0xB0))
PLAINTEXT = bytes(i % 251 for i in range(1156))


def aead_nonce(n):
    return bytes(4) + n.to_bytes(8, "little")


def rekey(key):
    """Noise REKEY(k): encrypt 32 zero bytes, keep the first 32 bytes."""
    sealed = ChaCha20Poly1305(key).encrypt(aead_nonce(2**64 - 1), bytes(32), b"")
    return sealed[:32]


def cell(key, n, reserved=bytes(2)):
    # Version 1, type 1 (transport), two reserved bytes.
    header = bytes([1, 1]) + reserved + SESSION + n.to_bytes(8, "little")
    return header + ChaCha20Poly1305(key).encrypt(aead_nonce(n), PLAINTEXT, header)


keys = [bytes(range(32))]
for _ in range(3):
    keys.append(rekey(keys[-1]))

print("rekey_chain_matches_the_noise_definition")
for epoch, key in enumerate(keys):
    print(f"  epoch {epoch}: {key.hex()}")

print("canonical_sealed_cell_matches_the_byte_vector")
canonical = cell(keys[1], 1 << 16 | 2).hex()
for start in range(0, len(canonical), 80):
    print(f"  {canonical[start:start + 80]}")

for test, cells in {
    "cells_on_both_sides_of_an_epoch_boundary": [
        cell(keys[0], 0xFFFF),
        cell(keys[1], 1 << 16),
    ],
    "cells_at_unusual_nonces": [
        cell(keys[0], 0x0807060504030201),
        cell(keys[0], 2**64 - 2),
    ],
    "cell_with_nonzero_reserved_bytes": [cell(keys[0], 5, b"\xaa\x55")],
}.items():
    print(test)
    for sealed in cells:
        print(f"  header      {sealed[:28].hex()}")
        print(f"  first block {sealed[28:44].hex()}")
        print(f"  tag         {sealed[-16:].hex()}")
