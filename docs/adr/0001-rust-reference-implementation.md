# 1. Rust for the reference implementation

Status: proposed
Date: 2026-12-04
Comes out of: [discussion 2 (goals and scope)](https://github.com/codehubbers/mesh/discussions/2)

## Context

mesh is a protocol project where the spec is the real deliverable and the prototype exists to prove the spec. That gives the reference implementation unusual requirements: it must express the protocol state machine precisely, it should make invalid states hard to write, and it should sit close to the crypto stack we already agreed on (Noise, with a single fixed cipher suite and no negotiation).

Two realistic candidates came up in the thread: Go and Rust. Go gets a working demo faster and has the larger contributor pool. Rust has the stronger type system for protocol code, a mature Noise implementation (`snow`), a solid QUIC stack (`quinn`) for when that transport lands, and a natural path down to small devices with little memory, which the goals thread already flagged as a later target.

## Decision

The reference implementation is written in Rust. The spec stays language neutral: a Go or other port is always possible and does not need anyone's permission.

## Consequences

- Slightly slower path to the first demo than Go.
- Smaller initial contributor pool. Mitigated with good first issues and short ADRs like this one.
- Protocol decisions get pressure tested by a stricter compiler. That is a feature here, not a cost: precision is what the spec needs.
- This ADR exists so the question is answered once, in writing, instead of being re-litigated in every new thread.

---

This document is licensed under [CC BY 4.0](../../LICENSE.docs).
