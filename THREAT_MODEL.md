# mesh threat model

> **Status: draft.** This comes out of the [threat model discussion](https://github.com/codehubbers/mesh/discussions/4) and will change as the design settles. If something here is wrong or missing, comment on the PR or in that thread.

This document says what mesh protects, against whom, what it does **not** protect, and which design decision does the protecting. Every promise points to a mechanism, and every gap points to a known open problem. If a row has no mechanism, it's a wish, not a promise.

## Assumptions

Everything below rests on these. If one breaks, the guarantees that depend on it break too.

1. **There is at least one honest path between any two nodes.** We don't assume most relays are honest, only that an attacker can't control every possible route.
2. **The crypto primitives hold.** Curve25519, ChaCha20-Poly1305 and BLAKE2s, via the Noise framework.
3. **Your own device isn't compromised.** mesh can't protect you from malware on your machine or someone holding your unlocked laptop.
4. **Relays are untrusted by default.** A relay is treated like an ISP: it sees the endpoints it connects and that traffic exists (timing and volume), and nothing more. It never sees content. In v0 the relay fallback is a single hop, so the relay sees both endpoint IPs; hiding the pair from any one relay needs multi-hop, which is planned.

## Adversaries

| ID | Who | What they can do |
| --- | --- | --- |
| A1 | Hostile local network (café Wi-Fi, office LAN) | Watch, drop, delay and inject packets on your link |
| A2 | ISP or national network operator | Everything A1 can, for a whole country's traffic, plus blocking protocols (UDP, known ports) |
| A3 | Malicious relay or node inside mesh | Log what passes through it, drop or delay traffic, lie about routes |
| A4 | Sybil operator | Run many cheap nodes to surround a target or a part of the network |
| A5 | Global passive observer (state level) | Watch many links at once and correlate timing and volume |
| A6 | Someone who steals a device or key | Use your long-term key from the moment they get it |

## What we protect

**Status:** **v0** means in the first prototype. **Planned** means designed in, but built later. **Open** means we don't have an answer yet.

| What we protect | Against | Not protected | Mechanism | Status |
| --- | --- | --- | --- | --- |
| Content of your traffic (confidentiality and integrity) | A1, A2, A3, A4 | Nothing at this layer, if the assumptions hold | Noise handshake (IK when you know the peer's key, XX when you don't), ChaCha20-Poly1305, a single fixed cipher suite with no negotiation | v0 |
| Who you're talking to really is them | A1, A2, A3 | Losing your key means losing your identity; there's no recovery | Identity = public key. Names map to keys through signed records | v0 |
| Past sessions after your long-term key is stolen | A6 | Impersonation from the moment the key is stolen | Ephemeral DH in every handshake (IK and XX). The first IK payload is kept empty, because it's only encrypted to the responder's static key and isn't forward secret | v0 |
| Earlier traffic in a session after its live keys leak (forward secrecy) | A6 (device state: memory dump, live process) | Traffic in the key epoch that leaked, traffic in the previous epoch if its key is still held for the grace window, and everything after the leak until the next re-handshake | `Rekey()` on a timer and a message count, driven independently by each sender per direction (see [Rekey and key epochs](WIRE_FORMAT.md#rekey-and-key-epochs)). Both triggers are versioned parameters | v0 |
| Later traffic in a session after its live keys leak (post-compromise security) | A6 (device state: memory dump, live process) | Up to one re-handshake interval of traffic after the leak, and all traffic while the attacker still has the device | A full re-handshake with new ephemerals on a fixed cadence, a versioned parameter (hourly to start) | v0 |
| Packet length | A1, A2, A3 | Timing and total volume | Fixed-size cells. The cell size is a versioned protocol parameter, not a hardcoded constant | v0 (padding only) |
| Being probed or scanned | A1, A2 | Traffic fingerprinting can still reveal that a host runs mesh | Nodes stay silent to unauthenticated packets, except that a handshake initiation gets a reply: the next handshake message in wire version 1, or one cookie cell under suite 2 (see open questions) | v0 |
| Names pointing to the right key | A3, A4 | There is no global, human-readable namespace in v0 | Petnames (your own address book), using GNS-style signed name→key records so a real naming layer can come later without a flag day | v0 |
| Reaching peers behind NAT | A1, A2 (unreachable by default) | Relays still see timing and volume | UDP hole punching through any node acting as rendezvous, relay fallback, reachability check (AutoNAT-style). Relays are untrusted | v0 |
| Who talks to whom, hidden from relays | A3 | Your first hop sees your IP address | Layered encryption, so each relay only learns the hop before and after it | Planned |
| Who talks to whom, hidden from network observers | A2, A5 | Timing correlation by a global observer | Cover traffic and dummy packets. The wire format leaves room for them, but they're off by default | Planned |
| Getting through networks that block UDP | A2 | v0 only speaks UDP | Pluggable transport layer; a second transport that looks like HTTPS ([#5](https://github.com/codehubbers/mesh/discussions/5)) | Planned |
| Not being surrounded by attacker nodes | A4 | Not promised in v0 | Invite-based trust as policy, not protocol; sticky entry guards designed into the protocol; showing each node how diverse its paths really are. These raise the cost of an attack; none of them is a guarantee | Partial |
| The invite (voucher) graph | A2, A3, A5 | Each member can already see part of the graph from their own view, and A5 can stitch partial views into the full social map | Treat it as sensitive data: not public, encrypted at rest, minimize what each member's view reveals, never gossip voucher metadata along with routes | Open |

### Notes on session keys

- **No 0-RTT data in wire version 1.** IK lets the initiator send data in the first message, but that payload is only protected by the responder's static key (`es` + `ss`), so it isn't forward secret if that key leaks later. Keeping it empty costs one round trip we haven't measured yet. If we want 0-RTT later, it should come with a preshared key or a resumption scheme, and its own row in this table.
- **`Rekey()` only protects the past.** It's a one-way hash of the current key with no fresh DH, so it limits how much *earlier* traffic falls with a leaked key and does nothing for traffic *after* the leak. The periodic re-handshake covers that.
- **Rekey does not need lockstep.** Each direction rekeys on its own sender's schedule. The key epoch is carried in the upper 48 bits of the on-wire nonce, so the receiver learns about a new epoch from the first authenticated cell of that epoch, and ordinary loss and reordering do not leave the two sides on different keys. A sender leaves an epoch only after its peer has confirmed a cell of it, so an outage, one-way loss or a side that only receives cannot put it more than one epoch ahead. The cost is that a direction whose peer confirms nothing stops rekeying on the timer and re-handshakes when the epoch runs out of messages; until then, or until the hourly re-handshake, it keeps one key. Forward jumps are capped at one epoch, and the previous key is kept for a short, fixed grace period to absorb reordering. The full rules and their required test vectors are in [Rekey and key epochs](WIRE_FORMAT.md#rekey-and-key-epochs).
- **Starting values:** rekey every 2 minutes or 2^16 messages in an acknowledged epoch, and re-handshake every hour. Like the cell size, these are versioned protocol parameters, not constants, so measurements can change them.
- **The re-handshake does more than security.** It bounds how long a session lives, which matters for small devices with little memory. It's also where new algorithms, such as a hybrid post-quantum handshake, can come in later without touching identities or naming.

## Non-goals for v0

These are as binding as the promises above. We'd rather say "no" clearly than promise something that only works sometimes, because people plan around what we promise.

- **Hiding that you run mesh at all.** v0 traffic can be fingerprinted.
- **Resisting timing correlation by a global observer (A5).** The wire format is ready for it, but v0 doesn't defend against it.
- **Sybil resistance.** v0 relies on invites in a small community. We don't claim it holds at public-network scale.
- **Plausible deniability.** Deniability that only works sometimes is worse than none.
- **Protecting a compromised device.** See assumption 3.

## Open questions

- QUIC or our own framing over UDP, and how a Noise handshake fits with it ([#5](https://github.com/codehubbers/mesh/discussions/5)).
- How bootstrap works without a hardcoded list that someone controls, for example signed bootstrap lists you import from someone you trust ([#3](https://github.com/codehubbers/mesh/discussions/3)).
- How sticky guards behave while the network is still small and a few people run most nodes.
- Key backup and rotation that regular people will actually use, since a lost key is a lost identity.
- How a node stays silent to unauthenticated packets while still answering a handshake initiation: with the next handshake message in wire version 1, or with a cookie under suite 2 ([SUITE_2.md](SUITE_2.md#cookie-and-amplification-budget)). Either reply tells a scanner that the host runs mesh.
- Whether the hourly re-handshake survives relay paths, where every extra round trip is another chance to drop.
- Post-quantum: when to move to a hybrid handshake, and which one. The periodic re-handshake is where it would slot in.

### Resolved since the first draft

- Exact cell size: 1200 bytes in wire version 1 ([Version 1 parameter set](WIRE_FORMAT.md#version-1-parameter-set)). It stays a versioned parameter.
- How rekey recovers when the two sides drift apart after packet loss: per-direction implicit key epochs carried in the nonce ([Rekey and key epochs](WIRE_FORMAT.md#rekey-and-key-epochs)).

---

This document is licensed under [CC BY 4.0](LICENSE.docs).
