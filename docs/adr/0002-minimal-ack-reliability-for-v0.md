# 2. Minimal acknowledgement scheme for v0 data reliability

Status: proposed
Date: 2026-12-16
Comes out of: [WIRE_FORMAT.md, "Data reliability"](../../WIRE_FORMAT.md#data-reliability) (formerly "Data reliability: open decision") and the [transport discussion](https://github.com/codehubbers/mesh/discussions/5)

## Context

WIRE_FORMAT.md left open who recovers lost data cells, and called it "the main thing to settle before the first implementation". Three candidates came out of the thread:

- (a) v0 is unreliable and anything running on top handles loss. The simplest spec, but the [GOALS.md](../../GOALS.md) success test moves a file between two continents across a rekey and an outage, so every user of v0 would have to rebuild reliability first.
- (b) A minimal acknowledgement scheme with a fixed rate limit and no congestion control.
- (c) Full reliability with congestion control. That is QUIC territory, which the transport thread already deferred.

## Decision

v0 uses option (b): a minimal acknowledgement scheme for data cells.

- Acknowledgements travel inside the sealed payload of ordinary transport cells, so on the wire they look like any other transport cell.
- The sender paces data with a fixed rate limit. There is no congestion control.
- The rate limit and the number of unacknowledged data cells allowed in flight are versioned parameters of the wire version, so option (c) can replace this scheme later in a new version without a flag day.

The exact payload encoding and the starting values of both parameters are not decided here; they belong in WIRE_FORMAT.md.

## Consequences

- Two laptops can move a file without an application-level protocol on top, which is what the GOALS.md success test needs.
- **A retransmitted cell needs a fresh nonce.** The receiver's replay window drops a copy with a used nonce, and re-encrypting changed content (for example an updated acknowledgement) under a used nonce would break the AEAD. So the on-wire nonce identifies a transmission, not a piece of data. A receiver that already delivered data whose acknowledgement was lost cannot recognise the retransmission by its nonce. The payload therefore needs its own data sequence number, wide enough not to wrap within a session. A 1-bit alternating number is not enough even under stop-and-wait: UDP can deliver a delayed retransmission of old data after newer data, carrying the same bit as the data the receiver now expects. This narrows the earlier WIRE_FORMAT.md statement that the nonce counter doubles as the reliability sequence number: acknowledgements can name the nonce they acknowledge, but duplicate detection cannot rely on it.
- **Strict stop-and-wait is slow across continents.** Assuming a window of one cell in flight, each round trip carries at most about 1150 bytes of data: the 1172-byte sealed payload minus the 16-byte tag, the 2-byte length and the reliability fields. At a 200 ms round trip that is at most about 5.8 KB/s (roughly 46 kbit/s) before any loss. GOALS.md does not promise more than a few Mbps, but this is far below that. Making the in-flight window a versioned parameter lets wire version 1 start at a small window larger than 1 if measurements show stop-and-wait is too slow for the success test.
- Acknowledgements consume nonces, so they count toward the 2^16-message rekey trigger like any other transport cell. They also tell the sender which epoch the peer has accepted, which a fix for epoch drift could use (see the open questions in WIRE_FORMAT.md).
- Without congestion control, a fixed rate limit set too high can overload slow links. That is acceptable only because v0 targets small communities and a few Mbps, and the limit can be changed per version.

---

This document is licensed under [CC BY 4.0](../../LICENSE.docs).
