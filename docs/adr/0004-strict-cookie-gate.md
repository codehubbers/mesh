# 4. Strict cookie gate before any multi-cell handshake output

Status: proposed
Date: 2026-12-16
Comes out of: [issue #28](https://github.com/codehubbers/mesh/issues/28), [SUITE_2.md "Cookie and amplification budget"](../../SUITE_2.md#cookie-and-amplification-budget), and the model in [PR #24](https://github.com/codehubbers/mesh/pull/24)

## Context

SUITE_2.md could be read two ways about what a responder may send to a source that has not yet returned a valid cookie:

- **Strict:** step 3 allows the handshake to continue only after a valid cookie, and step 2 limits the reply to one cookie cell. Nothing else goes out before verification.
- **Loose:** step 4 counted "handshake messages" against the pre-verification byte budget, and the padding paragraph had the responder pace multi-cell output against `bytes_received` from an unverified source. Both only make sense if handshake cells may go out before verification.

The loose reading saves part of a round trip. It also keeps per-source byte accounting, initiator padding and paced multi-cell output on the path an unauthenticated, possibly spoofed source can reach, which is exactly where denial-of-service and amplification bugs live. PR #24's Z3 model already assumes the strict reading (its property P5).

## Decision

Use the strict reading. Before a source returns a valid cookie, the responder sends exactly one cookie cell per initiation cell received and nothing else: no handshake cells, no acknowledgements and no retransmissions. The responder never retransmits a cookie cell; the initiator retransmits its initiation instead.

Initiator padding stays, but as a property of every handshake flight after verification: a responder flight is never larger than the initiator flight that caused it, matching the handshake rule in WIRE_FORMAT.md that a responder never sends more bytes than it received.

## Consequences

- The pre-verification amplification budget holds by construction: one 1200-byte cookie cell answers one 1200-byte initiation cell, and the responder keeps no state per unverified source.
- A multi-cell handshake costs one extra round trip for the cookie exchange before any post-quantum material flows.
- SUITE_2.md steps 2 and 4, the padding paragraph and the summary paragraph were reworded to match. The responder's per-source `bytes_received` tracking now applies during the handshake after verification, not to unverified sources.
- THREAT_MODEL.md says nodes stay silent to unauthenticated packets, while any source that sends an initiation gets a cookie reply. That tension predates this decision and remains open.
