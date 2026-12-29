# mesh wire format

> **Status: draft skeleton.** Comes out of the [transport discussion](https://github.com/codehubbers/mesh/discussions/5) and implements what the [threat model](https://github.com/codehubbers/mesh/pull/6) promised. Numbers here are starting points; everything load bearing is a versioned parameter.

This document is deliberately small. It says what a cell looks like on the wire, which decisions are already made, and which are still open.

## Conventions

A statement tagged **[WIRE-nnn]** is a normative requirement. Test vectors, models and code cite requirements by these IDs. An ID is never reused or renumbered: when a requirement is removed, its ID is retired, and a changed requirement keeps its ID only if its meaning stays the same. A tag covers the text from the tag to the next tag or to the end of its paragraph or list item, whichever comes first. Untagged text is explanation.

Each section has its own block of IDs, starting at a multiple of ten (the rekey section starts at 100 and needs more than ten). A new requirement takes the next unused number in its section's block, so IDs may stop being in document order. Unused numbers are reserved for their section: they are never used to renumber existing requirements.

## Ground rules

1. **[WIRE-001]** Every cell on the wire has exactly the cell size set by its version (1200 bytes in version 1). No exceptions, including handshakes.
2. **[WIRE-002]** The version byte selects a whole parameter set. There is no per-parameter negotiation anywhere.
3. **[WIRE-003]** Plaintext header fields are authenticated as associated data of the sealed payload, so a relay can route a cell it cannot read, and any tampering with the header fails the AEAD at the next hop that holds the key (provisional for relay cells: see the open questions).
4. **[WIRE-004]** If a number here turns out to be wrong, we bump the version. We do not special case.

## Version 1 parameter set

Version 1 is the internal interoperability and test suite ([SUITE_2.md section 1](SUITE_2.md#1-suite-selection)). [ADR 0003](docs/adr/0003-v0-milestone-runs-on-wire-version-1.md) proposes that the v0 milestone in [GOALS.md](GOALS.md) runs on it; version 2 in [SUITE_2.md](SUITE_2.md) is the proposed first public suite.

- **[WIRE-010]** Cell size: 1200 bytes
- **[WIRE-011]** Rekey: every 2 minutes or 2^16 messages, whichever comes first
- **[WIRE-012]** Re-handshake: every hour
- **[WIRE-013]** Cipher suite: Noise (IK when the peer key is known, XX otherwise), ChaCha20-Poly1305, BLAKE2s. One fixed suite, no negotiation
- **[WIRE-014]** Previous-key grace cap: 10 seconds (versioned parameter; non-extendable)
- Replay window size, data rate limit and in-flight data window: not yet set (see open questions)

## Cell layout

- **[WIRE-020]** byte 0: version
- **[WIRE-021]** byte 1: type. Three values in wire version 1: handshake (0), transport (1), relay (2)
- **[WIRE-022]** bytes 2 to 3: reserved. Zero on send, ignore on receipt. Room for later without a flag day
- **[WIRE-023]** bytes 4 to 19: routing context, 16 bytes. For transport cells, the session id. For relay cells, the destination key prefix (12 bytes of a 32 byte key disambiguates fine at community scale) plus a 4-byte hint the relay uses to reach them
- **[WIRE-024]** bytes 20 to 27: nonce, an 8-byte little-endian counter
- **[WIRE-025]** bytes 28 to 1199: sealed payload, Noise encrypted, padded to the end

## Why the nonce is on the wire

Noise transport messages number themselves with an implicit counter: sender and receiver each keep a 64-bit counter in memory. That works on a reliable ordered stream. UDP is neither, so one lost or reordered cell would desynchronize the counters and every later cell would fail to decrypt. The counter therefore goes on the wire, the way WireGuard does it, with a sliding replay window on the receive side. **[WIRE-030]** The receiver keeps a sliding replay window per direction and, before decryption, drops any cell whose nonce is outside the window or already seen inside it. This is also our replay protection.

Acknowledgements in the data reliability scheme below name the nonce of the cell they acknowledge. A retransmission is a new cell with a fresh nonce, so duplicate detection uses a data sequence number inside the sealed payload. Neither job needs the 2-byte reserved field.

## Types on the outside, semantics on the inside

The plaintext type byte only answers one question: is this a handshake, a transport cell, or a relay cell. **[WIRE-031]** Whether a transport cell carries data or is a dummy is decided inside the sealed payload. If dummies were marked on the outside, anyone watching the wire could drop them, and they would hide nothing. The relay type stays on the outside because the relay routes on it.

## Padding

Everything leaves the wire at 1200 bytes, handshakes included. Noise handshake messages have recognizable fixed lengths; padding them to cell size removes the most obvious fingerprint. **[WIRE-040]** Handshake padding also has a second property worth stating: a responder never sends more bytes than it received, so the handshake cannot be used as an amplification reflector. The rule applies per handshake flight: a responder flight has no more cells than the initiator flight it answers, and because every cell has the same size, no more bytes. Under suite 2 the rule is met by the byte budget before the source is verified and by initiator padding after it ([SUITE_2.md](SUITE_2.md#cookie-and-amplification-budget)).

**[WIRE-041]** Inside a transport cell, the first 2 bytes of the sealed payload are the payload length. The receiver strips everything past that point after decryption.

**[WIRE-042]** Retransmit backoff is randomized within a window, because fixed retry intervals are a timing signature.

## Handshake

**[WIRE-050]** XX for peers you have not talked to, IK once the key is cached (petname resolution hands you the key anyway). **[WIRE-051]** The first IK payload stays empty in wire version 1: it is only protected by `es` and `ss`, so it is not forward secret, and 0-RTT is an optimization for traffic we do not have yet. If we want it later, it comes with a preshared key or a resumption scheme, and its own row in the threat model.

**[WIRE-052]** UDP is unreliable, so the handshake layer carries its own minimal reliability, driven by the initiator: stop and wait, exponential backoff with jitter, give up after N tries and report unreachable. The responder never retransmits on its own timer; it resends its last flight only when a retransmitted initiator flight arrives, so it never sends more than it received. Because nothing prompts a resend of the initiator's final flight (XX message 3, or the IK flight that completes the handshake), the initiator keeps retransmitting it with the same backoff until it receives an authenticated cell from the responder. Handshake cells are the only cells this layer retransmits verbatim. Data cells are recovered by the [data reliability](#data-reliability) scheme, which sends each retransmission as a new cell with a fresh nonce.

## Sessions

**[WIRE-060]** Each session has a random 16-byte session id, chosen by the initiator, carried in the routing context so the receiver can demultiplex. The session id is stable across rekeys within a session, and rotates at every re-handshake, so it can link traffic for one session lifetime and never beyond.

## Data reliability

Proposed in [ADR 0002](docs/adr/0002-minimal-ack-reliability-for-v0.md): wire version 1 uses a minimal acknowledgement scheme, option (b) of the three candidates from the thread.

- **[WIRE-070]** Acknowledgements travel inside the sealed payload of ordinary transport cells and name the nonce of the cell they acknowledge.
- **[WIRE-071]** A retransmitted data cell is a new cell with a fresh nonce: the replay window would drop a copy with a used nonce, and re-encrypting changed content (such as an updated acknowledgement) under a used nonce would break the AEAD. The sealed payload therefore carries a data sequence number for duplicate detection, wide enough not to wrap within a session. A 1-bit alternating number is not enough, because UDP can deliver a delayed retransmission of old data after newer data.
- **[WIRE-072]** The sender paces data with a fixed rate limit and no congestion control.
- **[WIRE-073]** The rate limit and the number of unacknowledged data cells in flight are versioned parameters, so full reliability with congestion control (option (c), QUIC territory) can replace this scheme in a later version.

The payload encoding and the starting parameter values are still open (see below).

## Relay cells

**[WIRE-080]** Wire version 1 relays are single hop. The outer header (type, destination prefix, hint) is plaintext because the relay needs it to forward. The sealed payload is the end-to-end cell for the destination (provisional: see the relay encapsulation open question below). This matches the threat model exactly: the relay learns the endpoint pair, timing and volume, and nothing more. Multi hop arrives together with layered encryption and gets its own format version.

## Dummy cells

**[WIRE-081]** A dummy is a transport cell whose sealed payload decodes to "no data", sent on an idle timer. Off by default per the threat model, but indistinguishable on the outside from real traffic, and it lets us exercise cover traffic behavior before it is ever promised.

## TCP transport conditions

**[WIRE-082]** The TCP fallback discussed in the transport thread follows the same rules: fixed size cells, same padding. We accept head-of-line blocking on TCP: fine for an ingress path, never the default path.

## What is deliberately not here

- Multiplexing: one logical stream per session in v0
- 0-RTT data: see the handshake section
- Cover traffic: the wire format leaves room, the default stays off
- QUIC: a later transport whose selling point is camouflage, not a v0 dependency

## Rekey and key epochs

**[WIRE-100]** Transport keys, nonce counters, rekey timers, and epoch states are strictly **per-direction** (each sender drives its own direction independently, and each receiver tracks incoming state per direction).

**[WIRE-101]** To avoid receiver-side lockstep and desynchronization under UDP packet loss, each direction's 64-bit on-wire nonce is strictly monotonic across rekeys and resets only on a full re-handshake (when `session_id` also rotates).

### Session initialization and state cleanup

- **[WIRE-102]** After a full handshake or re-handshake, each new directional session initializes its nonce counter at `0` (`epoch = 0`, `sequence = 0`) with a fresh replay window.
- **[WIRE-103]** Upon completing a full re-handshake (or tearing down a session), all prior directional state—including active keys, `prev_key`, any cached speculative `next_key`, and old replay windows—is zeroized and discarded.
- **[WIRE-104]** Any cached speculative `next_key` is also cleared as soon as the direction commits an epoch transition (promoting it to the active key) or on session reset.

### Implicit key epoch

- **[WIRE-105]** For a given direction, the key epoch is derived directly from the upper 48 bits of the nonce (`epoch = nonce >> 16`), and the lower 16 bits (`nonce & 0xFFFF`) form the per-epoch sequence number.
- This requires no additional header fields and leaves the 2 reserved bytes untouched.
- A burst of lost cells across a 2^16 boundary does not desynchronize the receiver; the first valid arriving cell from the new epoch explicitly identifies it.

### Sender-driven rekey triggers (count and timer)

- **[WIRE-106]** **Message-count trigger:** after sending the 2^16-th message in an epoch (sequence `0xFFFF`), the sender unconditionally calls `Rekey()` and starts the next epoch at sequence `0` (`nonce = (current_epoch + 1) << 16`).
- **[WIRE-107]** **Timer trigger (with liveness hold):** the 2-minute rekey timer is local to each sender direction. When the timer fires before 2^16 messages are sent on that direction, the sender advances to the next epoch (`nonce = (current_epoch + 1) << 16` and `Rekey()`) **only if** it has received at least one authenticated cell from the peer since entering `current_epoch` (proving peer liveness). If no peer cell has been authenticated during `current_epoch` (e.g., during a network outage), the sender holds the timer jump until peer liveness resumes. This bounds timer-driven drift to at most `+1` epoch regardless of outage duration while keeping the `+1` receiver cap intact. A direction whose peer sends nothing back (no data, acknowledgements or dummy cells) therefore rekeys only on the count trigger until the next full re-handshake.
- **[WIRE-108]** **Receiver clock rule:** the receiver **never** rekeys an incoming direction on its own local clock; incoming epoch transitions are strictly wire-driven by the first authenticated cell from the new epoch.

### Authenticated transition and DoS bounds

- **[WIRE-109]** Forward epoch jumps are capped at `current_epoch + 1` (larger jumps are dropped before decryption).
- **[WIRE-110]** The receiver derives `next_key` speculatively, caches it, and rate-limits failed verification attempts against it.
- **[WIRE-111]** Directional session state (`current_epoch`, active key, and active replay window) is mutated **only** after AEAD authentication succeeds. A forged future nonce costs at most one cached AEAD check and changes no `current_epoch`, active key or replay window; the only state it can touch is the `next_key` cache and the failure count of WIRE-110.

### Previous-key grace window

- **[WIRE-112]** To tolerate in-flight UDP reordering across an epoch boundary, the receiver retains `prev_key` **together with the old epoch's replay window** for a strictly bounded, versioned grace cap, then zeroizes and discards both together.
- **[WIRE-113]** The grace cap is non-extendable: receiving or replaying old-epoch cells does not reset the timer.
- **[WIRE-114]** A delayed old-epoch cell arriving within the grace cap is first checked against the **old epoch's replay window** before decryption, and only then authenticated against `prev_key`.
- **[WIRE-115]** Once the grace cap expires, both `prev_key` and the old epoch's replay state are discarded; any cell from an older epoch fails closed as a replay, even if it would otherwise have decrypted.

### Required test vectors

Any implementation must cover at minimum the vectors below. Each "Checks" list names the requirements a vector is designed to test. The lists are not a coverage matrix: a vector also depends on others, such as WIRE-102 for its starting state.

1. **Count-triggered epoch boundary:** sending 2^16 messages in an epoch triggers `Rekey()` and advances the sender to `(current_epoch + 1) << 16` (sequence `0`), with the receiver transitioning cleanly on the first cell of the new epoch. Checks WIRE-101, WIRE-105, WIRE-106, WIRE-108.
2. **Delayed in-window cell:** an out-of-order old-epoch cell arriving before the grace cap is checked against the old epoch's replay window before decryption and authenticates against `prev_key`. Checks WIRE-112, WIRE-114.
3. **Expired grace cap:** an old-epoch cell arriving after the grace cap fails closed as a replay, with both `prev_key` and the old replay window already discarded. An old-epoch cell accepted earlier in the grace window does not move the expiry. Checks WIRE-014, WIRE-112, WIRE-113, WIRE-115.
4. **Forged future epoch:** an unauthenticated cell with `current_epoch + 1` consumes at most one cached AEAD verification and leaves `current_epoch` and active keys unchanged. A cell claiming `current_epoch + 2` is dropped before any AEAD check. Checks WIRE-109, WIRE-110, WIRE-111.
5. **Stale cached-key disposal:** a speculatively cached `next_key` is zeroized/cleared on epoch commit and on full re-handshake, so stale speculative keys are never reused across transitions or sessions. Checks WIRE-103, WIRE-104.
6. **Cross-boundary burst loss:** dropping a contiguous burst of cells across a 2^16 boundary recovers cleanly on the first valid cell of the new epoch without stalling the direction. Checks WIRE-105, WIRE-108, WIRE-109.
7. **Multi-interval outage recovery:** after peer liveness is observed in epoch `E`, drop all traffic for two or more timer intervals (e.g., 5 minutes) while the sender continues sending low-volume cells or keepalives. Verify the sender advances at most once (to `E + 1`) and holds further timer jumps; when connectivity returns, the first valid cell from `E + 1` authenticates and transitions the receiver immediately without stalling until the hourly re-handshake. Checks WIRE-107, WIRE-109.

## Open questions

- Data reliability details ([ADR 0002](docs/adr/0002-minimal-ack-reliability-for-v0.md)): acknowledgement and data sequence number encoding inside the sealed payload, how the payload marks a cell as data, acknowledgement-only or dummy, and starting values for the rate limit, the in-flight window and the replay window size
- What exactly goes in the 4-byte relay hint
- Epoch drift beyond one epoch. The receiver accepts at most one epoch forward, but a sender can still get two or more epochs ahead, and the direction then stalls until the hourly re-handshake. The count trigger has no liveness hold, so losing 2^16 consecutive cells in one direction moves the sender to `E + 2`. The timer hold only checks that cells arrive from the peer, not that the peer received anything: with one-way loss the sender advances once per timer interval, and in test vector 7 liveness can return before any `E + 1` cell reaches the receiver. Drift also happens with no loss at all: a side that receives but does not send for two timer intervals keeps passing the liveness hold, so its first cell afterwards is two epochs ahead. A candidate fix is to let a sender leave an epoch only after the peer has acknowledged a cell from it, using the acknowledgements from [ADR 0002](docs/adr/0002-minimal-ack-reliability-for-v0.md). Holding alone is not enough for the count trigger: at sequence `0xFFFF` the sender has no nonces left in the epoch, so the fix must also start an immediate re-handshake there instead of stalling. A follow-up ADR should settle this once ADR 0002 is accepted, including whether the re-handshake starts before the cell with sequence `0xFFFF` is sealed or after
- What happens to a genuine next-epoch cell once the rate limit on failed `next_key` checks is reached. If it is dropped, an attacker who can only inject cells can delay the epoch transition, and together with the drift above can strand the direction. A candidate fix is to derive `next_key` at most once per epoch and keep it, and to remove the rate limit on AEAD checks against it, since such a check costs about the same as one against the active key
- Whether the old epoch's replay window is updated when an old-epoch cell is accepted during the grace window. If it is not, that cell can be replayed until the grace cap expires
- When the grace window starts (at the receiver's commit of the new epoch, or at the first cell of it), whether the cap boundary is inclusive, and whether a count-triggered rekey restarts the rekey timer
- How many previous epochs the receiver keeps. With one `prev_key` slot, epochs shorter than the grace cap cut the grace window short
- Required test vectors for the cases above, and for cells from the previous session arriving after a re-handshake
- How a relayed cell reaches its session at the destination. A relay cell's routing context holds the destination key prefix and hint, not the session id, and its 1172-byte sealed payload cannot hold a complete 1200-byte inner cell. The spec needs to say what the destination uses to find the session, which header fields are associated data for the end-to-end AEAD, and therefore where header tampering is detected: ground rule 3 says "at the next hop", but a relay cannot verify the end-to-end AEAD. The static 12-byte destination key prefix in the plaintext header also lets relays and observers link all of a destination's sessions, across source addresses; a redesign could replace it with a token per relay session that changes on every re-handshake

---

This document is licensed under [CC BY 4.0](LICENSE.docs).
