# 3. The v0 milestone runs on wire version 1

Status: proposed
Date: 2026-12-16
Comes out of: [GOALS.md](../../GOALS.md), [SUITE_2.md section 1](../../SUITE_2.md#1-suite-selection) and the [post-quantum discussion](https://github.com/codehubbers/mesh/discussions/18)

## Context

"v0" and "version 1" are different things that are easy to mix up:

- **v0** is the project milestone in GOALS.md: two nodes behind home NAT on different continents resolve each other by petname and move a file across a rekey, a re-handshake and a short outage, using only the docs.
- **Wire version 1** and **wire version 2** are values of the version byte in each cell. Each selects a complete parameter set.

WIRE_FORMAT.md defines only wire version 1 (classical Noise). SUITE_2.md then made wire version 1 an internal interoperability and test suite that must not be presented to users as production, and proposed wire version 2 (X25519 plus ML-KEM-1024) as the first public suite. No document said which wire version the v0 milestone uses.

Wire version 2 needs the hardest unfinished design work in the project: a multi-cell handshake, fragmentation and reassembly limits, the cookie gate, a combiner that has not been reviewed, and a Noise pattern that SUITE_2.md still lists as an open question.

## Decision

The v0 milestone runs on wire version 1. Wire version 2 remains the proposed first public suite.

v0 nodes are prototypes for testing the network. GOALS.md already warns that its first user, a journalist under censorship, should not rely on v0, because v0 has no traffic camouflage. Running v0 on the internal suite adds a second reason: SUITE_2.md says wire version 1 must not be presented to users as the production suite, so v0 is not a production release. GOALS.md now says so next to the v0 promises.

## Consequences

- Sessions, rekeying, NAT traversal, relays, naming and data reliability can be proven end to end without waiting for the post-quantum handshake design to settle.
- The v0 success test does not exercise the multi-cell handshake. Wire version 2 needs its own end-to-end test before any public release, and the GOALS.md success criteria have to be repeated on it.
- Anything that is recorded during v0 tests is protected by classical cryptography only. That is acceptable because v0 carries test traffic, and it is the reason v0 must not be advertised for real use.
- Code written for wire version 1 must keep the version byte as the only switch, so that adding version 2 does not add negotiation or a silent fallback. SUITE_2.md already forbids falling back from version 2 to version 1.

---

This document is licensed under [CC BY 4.0](../../LICENSE.docs).
