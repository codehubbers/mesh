# mesh wire format

> **Status: draft skeleton.** Comes out of the [transport discussion](https://github.com/codehubbers/mesh/discussions/5) and implements what the [threat model](https://github.com/codehubbers/mesh/pull/6) promised. Numbers here are starting points; everything load bearing is a versioned parameter.

This document is deliberately small. It says what a cell looks like on the wire, which decisions are already made, and which are still open.

## Ground rules

1. Every cell on the wire is exactly 1200 bytes. No exceptions, including handshakes.
2. The version byte selects a whole parameter set. There is no per-parameter negotiation anywhere.
3. Plaintext header fields are authenticated as associated data of the sealed payload, so a relay can route a cell it cannot read, and any tampering with the header fails the AEAD at the next hop.
4. If a number here turns out to be wrong, we bump the version. We do not special case.

## Version 1 parameter set

- Cell size: 1200 bytes
- Rekey: every 2 minutes or 2^16 messages, whichever comes first
- Re-handshake: every hour
- Cipher suite: Noise (IK when the peer key is known, XX otherwise), ChaCha20-Poly1305, BLAKE2s. One fixed suite, no negotiation
- Previous-key grace cap: 10 seconds (versioned parameter; non-extendable)

## Cell layout

- byte 0: version
- byte 1: type. Three values in v1: handshake (0), transport (1), relay (2)
- bytes 2 to 3: reserved. Zero on send, ignore on receipt. Room for later without a flag day
- bytes 4 to 19: routing context, 16 bytes. For transport cells, the session id. For relay cells, the destination key prefix (12 bytes of a 32 byte key disambiguates fine at community scale) plus a 4-byte hint the relay uses to reach them
- bytes 20 to 27: nonce, an 8-byte little-endian counter
- bytes 28 to 1199: sealed payload, Noise encrypted, padded to the end

## Why the nonce is on the wire

Noise transport messages number themselves with an implicit counter: sender and receiver each keep a 64-bit counter in memory. That works on a reliable ordered stream. UDP is neither, so one lost or reordered cell would desynchronize the counters and every later cell would fail to decrypt. The counter therefore goes on the wire, the way WireGuard does it, with a sliding replay window on the receive side. Old cells that fall outside the window are dropped before decryption, which is also our replay protection.

The counter doubles as the sequence number for the data reliability scheme in option (b) below, which also means the 2-byte reserved field does not have to carry that job.

## Types on the outside, semantics on the inside

The plaintext type byte only answers one question: is this a handshake, a transport cell, or a relay cell. Whether a transport cell carries data or is a dummy is decided inside the sealed payload. If dummies were marked on the outside, anyone watching the wire could drop them, and they would hide nothing. The relay type stays on the outside because the relay routes on it.

## Padding

Everything leaves the wire at 1200 bytes, handshakes included. Noise handshake messages have recognizable fixed lengths; padding them to cell size removes the most obvious fingerprint. Handshake padding also has a second property worth stating: a responder never sends more bytes than it received, so the handshake cannot be used as an amplification reflector.

Inside a transport cell, the first 2 bytes of the sealed payload are the payload length. The receiver strips everything past that point after decryption.

Retransmit backoff is randomized within a window, because fixed retry intervals are a timing signature.

## Handshake

XX for peers you have not talked to, IK once the key is cached (petname resolution hands you the key anyway). The first IK payload stays empty in v0: it is only protected by `es` and `ss`, so it is not forward secret, and 0-RTT is an optimization for traffic we do not have yet. If we want it later, it comes with a preshared key or a resumption scheme, and its own row in the threat model.

UDP is unreliable, so the handshake layer carries its own minimal reliability: stop and wait, exponential backoff with jitter, give up after N tries and report unreachable. Handshake cells are the only cells that ever get transport level retransmission.

## Sessions

Each session has a random 16-byte session id, chosen by the initiator, carried in the routing context so the receiver can demultiplex. The session id is stable across rekeys within a session, and rotates at every re-handshake, so it can link traffic for one session lifetime and never beyond.

## Data reliability: open decision

Who owns loss recovery for data cells is deliberately left open. The three candidates from the thread:

- (a) v0 is unreliable and pushes reliability to whatever runs on top. Honest, annoying.
- (b) Minimal ack scheme: sequence numbers come from the on-wire nonce counter, stop and wait, no congestion control beyond a fixed rate limit. The cheapest thing that makes two laptops sharing files not miserable.
- (c) Full reliability plus congestion control. QUIC territory, and we said later.

Leaning (b), with the rate limit as a versioned parameter so (c) can replace it later. This is the main thing to settle before the first implementation.

## Relay cells

v0 relays are single hop. The outer header (type, destination prefix, hint) is plaintext because the relay needs it to forward. The sealed payload is the end-to-end cell for the destination. This matches the threat model exactly: the relay learns the endpoint pair, timing and volume, and nothing more. Multi hop arrives together with layered encryption and gets its own format version.

## Dummy cells

A dummy is a transport cell whose sealed payload decodes to "no data", sent on an idle timer. Off by default per the threat model, but indistinguishable on the outside from real traffic, and it lets us exercise cover traffic behavior before it is ever promised.

## TCP transport conditions

The TCP fallback discussed in the transport thread follows the same rules: fixed size cells, same padding. We accept head-of-line blocking on TCP: fine for an ingress path, never the default path.

## What is deliberately not here

- Multiplexing: one logical stream per session in v0
- 0-RTT data: see the handshake section
- Cover traffic: the wire format leaves room, the default stays off
- QUIC: a later transport whose selling point is camouflage, not a v0 dependency

## Rekey and key epochs

Transport keys, nonce counters, rekey timers, and epoch states are strictly **per-direction** (each sender drives its own direction independently, and each receiver tracks incoming state per direction).

To avoid receiver-side lockstep and desynchronization under UDP packet loss, each direction's 64-bit on-wire nonce is strictly monotonic across rekeys and resets only on a full re-handshake (when `session_id` also rotates).

### Session initialization and state cleanup

- After a full handshake or re-handshake, each new directional session initializes its nonce counter at `0` (`epoch = 0`, `sequence = 0`) with a fresh replay window.
- Upon completing a full re-handshake (or tearing down a session), all prior directional state—including active keys, `prev_key`, any cached speculative `next_key`, and old replay windows—is zeroized and discarded.
- Any cached speculative `next_key` is also cleared as soon as the direction commits an epoch transition (promoting it to the active key) or on session reset.

### Implicit key epoch

- For a given direction, the key epoch is derived directly from the upper 48 bits of the nonce (`epoch = nonce >> 16`), and the lower 16 bits (`nonce & 0xFFFF`) form the per-epoch sequence number.
- This requires no additional header fields and leaves the 2 reserved bytes untouched.
- A burst of lost cells across a 2^16 boundary does not desynchronize the receiver; the first valid arriving cell from the new epoch explicitly identifies it.

### Sender-driven rekey triggers (count and timer)

- **Epoch acknowledgement:** an authenticated ACK echoes the highest epoch in which the peer has accepted a transport cell in this direction and session. No echo is available before the first such cell. Ignore stale and future echoes and echoes for an epoch with no sent cells. Reset acknowledgement on every epoch entry. An authenticated reverse cell alone proves nothing about forward delivery.
- **Message-count trigger:** before sealing sequence `0xFFFF`, require a matching ACK for the current epoch. Without one, stop sending immediately and initiate a fresh handshake, even if a late ACK arrives. Otherwise seal the last cell and advance to the next epoch at sequence zero. The reserved final nonce remains unavailable.
- **Timer trigger:** when the two-minute timer is due, advance only if the current epoch has been acknowledged. Otherwise hold until the matching ACK arrives. Run the timer before sealing. Each transition restarts the timer, so either trigger leaves the sender at most one epoch ahead of the peer’s confirmed receive epoch.
- **Receiver clock rule:** the receiver **never** rekeys an incoming direction on its own local clock; incoming epoch transitions are strictly wire-driven by the first authenticated cell from the new epoch.

### Authenticated transition and DoS bounds

- Forward epoch jumps are capped at `current_epoch + 1` (larger jumps are dropped before decryption).
- Derive `next_key` once on the first eligible cell for the next epoch. Cache it until commit or re-handshake. Each eligible cell gets one authentication attempt against that key regardless of earlier failures. A failed check leaves the replay windows and active epoch unchanged.
- Directional session state (`current_epoch`, active key, and active replay window) is mutated **only** after AEAD authentication succeeds. A forged future nonce costs at most one cached AEAD check and causes no state change.

### Previous-key grace window

- To tolerate in-flight UDP reordering across an epoch boundary, the receiver retains `prev_key` **together with the old epoch's replay window** for a strictly bounded, versioned grace cap, then zeroizes and discards both together.
- The grace cap is non-extendable: receiving or replaying old-epoch cells does not reset the timer.
- A delayed old-epoch cell arriving within the grace cap is first checked against the **old epoch's replay window** before decryption, and only then authenticated against `prev_key`.
- Once the grace cap expires, both `prev_key` and the old epoch's replay state are discarded; any cell from an older epoch fails closed as a replay, even if it would otherwise have decrypted.

### Required test vectors

Any implementation must cover at minimum:
1. **Count-triggered epoch boundary:** sending 2^16 messages in an acknowledged epoch triggers `Rekey()` and advances the sender to `(current_epoch + 1) << 16` (sequence `0`), with the receiver transitioning cleanly on the first cell of the new epoch.
2. **Delayed in-window cell:** an out-of-order old-epoch cell arriving before the grace cap is checked against the old epoch's replay window before decryption and authenticates against `prev_key`.
3. **Expired grace cap:** an old-epoch cell arriving after the grace cap fails closed as a replay, with both `prev_key` and the old replay window already discarded.
4. **Forged future epoch:** an unauthenticated cell with `current_epoch + 1` consumes at most one cached AEAD verification and leaves `current_epoch` and active keys unchanged.
5. **Stale cached-key disposal:** a speculatively cached `next_key` is zeroized/cleared on epoch commit and on full re-handshake, so stale speculative keys are never reused across transitions or sessions.
6. **Cross-boundary burst loss:** dropping a contiguous burst of cells across a 2^16 boundary recovers cleanly on the first valid cell of the new epoch without stalling the direction.
7. **Multi-interval outage recovery:** after an authenticated ACK for the sending epoch is received in epoch `E`, drop all traffic for two or more timer intervals (e.g., 5 minutes) while the sender continues sending low-volume cells or keepalives. Verify the sender advances at most once (to `E + 1`) and holds further timer jumps; when connectivity returns, the first valid cell from `E + 1` authenticates and transitions the receiver immediately without stalling until the hourly re-handshake.

## Open questions

- Data reliability: option (a), (b) or (c) above
- What exactly goes in the 4-byte relay hint

---

This document is licensed under [CC BY 4.0](LICENSE.docs).
