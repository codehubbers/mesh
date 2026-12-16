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
- **A retransmitted cell needs a fresh nonce.** Sending the same nonce twice would reuse an AEAD nonce under one key, and the receiver's replay window would drop the copy anyway. So the on-wire nonce identifies a transmission, not a piece of data. A receiver that already delivered data whose acknowledgement was lost cannot recognise the retransmission by its nonce. The payload therefore needs its own data sequence number, even a 1-bit alternating one under stop-and-wait. This narrows the earlier WIRE_FORMAT.md statement that the nonce counter doubles as the reliability sequence number: acknowledgements can name the nonce they acknowledge, but duplicate detection cannot rely on it.
- **Strict stop-and-wait is slow across continents.** With one 1172-byte payload per round trip and a 200 ms round trip, throughput is about 5.9 KB/s (roughly 47 kbit/s) before any loss. GOALS.md does not promise more than a few Mbps, but this is far below that. Making the in-flight window a versioned parameter lets v1 start at a small window larger than 1 if measurements show stop-and-wait is too slow for the success test.
- Acknowledgements consume nonces, so they count toward the 2^16-message rekey trigger like any other transport cell.
- Without congestion control, a fixed rate limit set too high can overload slow links. That is acceptable only because v0 targets small communities and a few Mbps, and the limit can be changed per version.
