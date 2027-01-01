# 5. Acknowledgement-gated epoch advance and an unlimited next-key check

Status: proposed
Date: 2026-12-24
Comes out of: [WIRE_FORMAT.md, "Open questions"](../../WIRE_FORMAT.md#open-questions) (epoch drift and the `next_key` rate limit), findings F1 to F4 in [model/FINDINGS.md](../../model/FINDINGS.md), and the proposals on [PR #32](https://github.com/codehubbers/mesh/pull/32#issuecomment-7788218102) with [review](https://github.com/codehubbers/mesh/pull/32#pullrequestreview-6426021972)

## Context

The receiver accepts cells at most one epoch ahead, and a direction's nonces never go back ([Rekey and key epochs](../../WIRE_FORMAT.md#rekey-and-key-epochs)). Once a sender is two epochs ahead and no cell of the epoch in between is left in flight, the receiver drops every cell until the hourly re-handshake. Four paths lead there:

- **F1.** The count trigger has no liveness hold. If every cell of E+1 is lost, the sender still reaches E+2 after 2^16 sends, about 78.6 MB.
- **F2.** A held timer fires as soon as a peer cell authenticates, which can happen before any E+1 cell reaches the receiver (test vector 7).
- **F3.** The liveness hold proves the reverse path works, not the forward one. With the forward path black-holed, the sender advances every 2 minutes.
- **No loss.** A side that only receives keeps passing the liveness hold, so its first cell is two epochs ahead (PR #37, `known_gap_only_receiving_strands_the_other_direction`).

F4 is separate. The receiver rate-limits failed checks against `next_key`, and the vectors drop a genuine next-epoch cell once the limit is reached (`drop_rate_limited`, 4 failures per 1000 ms). An attacker who can inject but not drop can spend the budget before each genuine cell and, with F1, strand the direction.

## Decision

This decision depends on [ADR 0002](0002-minimal-ack-reliability-for-v0.md), which is still proposed, and takes effect only if ADR 0002 is accepted.

### Leaving an epoch needs an acknowledgement

- A sender's current epoch E is acknowledged once it has sent at least one cell in E and then authenticates, in this session, a cell in which the peer confirms that it accepted a cell of E. How a cell carries that confirmation is part of the ADR 0002 encoding.
- The sender ignores confirmations of other epochs and clears the acknowledged state on every epoch entry. Completing the handshake does not acknowledge epoch 0. A reverse cell without such a confirmation proves nothing about forward delivery.
- When the timer is due, the sender advances only if E is acknowledged, and otherwise holds. This replaces the liveness hold (WIRE-107 in [#35](https://github.com/codehubbers/mesh/pull/35)).
- The ADR 0002 encoding is still open. This decision needs one property from whatever format lands: the receiver confirms every epoch it accepts, including an epoch with only acknowledgement-only or dummy cells. Otherwise keepalives (test vector 7) and a direction that only acknowledges never release an epoch.
- An acknowledgement of the inner `data_seq`, as discussed in [#15](https://github.com/codehubbers/mesh/discussions/15#discussioncomment-20253755), does not have this property on its own: a `data_seq` can be retransmitted in a later epoch, and acknowledgement-only and dummy cells carry none. An epoch echo, where cells going back carry the highest epoch the receiver has authenticated, does ([#15](https://github.com/codehubbers/mesh/discussions/15#discussioncomment-20673324)). `WIRE_FORMAT.md` and ADR 0002 still describe acknowledgements that name a nonce, so they need to agree with the encoding #15 settles on. Whatever the encoding, it needs a value that means "nothing accepted yet": a receiver that echoes its current epoch straight after the handshake confirms epoch 0 before any cell of it arrived, which breaks the one-epoch bound in the Consequences.

### An unacknowledged epoch ends in a re-handshake

A sender that runs out of sequence numbers in an epoch it may not leave starts a full re-handshake at once instead of stalling. A later acknowledgement does not cancel it: by then the initiation may already be on the wire and answered, and cancelling would need rules for a half-finished handshake. The epoch rules alone do not need this clause; the Quint model, which treats the re-handshake as one atomic step, lets a late acknowledgement cancel it without breaking any property (PR #49).

The check runs before the cell with sequence `0xFFFF` is sealed. If E is not acknowledged at that point, the sender seals nothing more in E. If it is, the sender seals `0xFFFF` and then calls `Rekey()`. [PR #41](https://github.com/codehubbers/mesh/pull/41) implements this.

### Every next-epoch cell gets its AEAD check

The receiver derives `next_key` once, on the first cell that claims `current_epoch + 1`, and caches it until commit or re-handshake. Each such cell gets one AEAD check against it, whatever earlier checks returned. There is no failure counter and no rate limit. A failed check changes no epoch, active key or replay window. [PR #40](https://github.com/codehubbers/mesh/pull/40) implements this.

## Alternatives considered

**Re-handshake at or after sequence `0xFFFF`.** The sender always seals and sends `0xFFFF`. At the existing count-trigger point it calls `Rekey()` if E is acknowledged and starts the re-handshake if not.

- It uses all 2^16 nonces. The chosen option leaves `(E << 16) | 0xFFFF` unused, so an unacknowledged epoch carries at most 2^16 − 1 cells.
- The decision point stays where WIRE-106 calls `Rekey()` today, after `0xFFFF` is sealed. Under both options WIRE-106 becomes conditional and test vector 1 needs "in an acknowledged epoch".
- It is as safe as the chosen option. The Quint model (PR #49) checks the chosen option and models this one as `epoch_adr5_ws_sealThenCheck`, with an acknowledgement that arrives between the seal and the check counting; no property fails in either.
- But the `0xFFFF` cell follows 2^16 − 1 cells with no acknowledgement and goes out under a key the peer may never have seen. A late acknowledgement cannot cancel the re-handshake, so the cell buys nothing.

Under the chosen option the acknowledgement check, the seal and `Rekey()` form one step in which everything that can fail runs before the nonce is spent, as PR #41 does (`crates/mesh-epoch/DESIGN.md`, "Reused nonces"). The alternative can also run `Rekey()` first, but the spec would then have to say what an acknowledgement does that arrives between sealing `0xFFFF` and evaluating the trigger. The chosen option costs one nonce per unacknowledged epoch, which is why it was preferred: the `0xFFFF` cell is not worth an extra rule.

**Rate-limit per source, or queue the cell** (FINDINGS.md F4). Both need per-source state or a queue before authentication. A check against the cached key costs about the same as one against the active key, which forged current-epoch cells can already cause. With PR #40's code, rejecting a forged cell took about 1.9 µs against either key, and deriving `next_key` took about 0.5 µs, once per epoch ([measured in review](https://github.com/codehubbers/mesh/pull/47#pullrequestreview-6498308126), release build on one machine, so only the comparison matters).

## Consequences

- A sender is never more than one epoch ahead of the epoch its peer has confirmed, which closes F1, F2, F3 and the no-loss case. The Quint model of the full rule (`epoch_fix_adr5`, PR #49) keeps `propNoStrand`, the one-epoch bound and "no dead stall" in sampled runs (20 000 runs of up to 40 steps, plus 3 × 100 000 of up to 60). Without the re-handshake, the gate alone turns F1 into a stall. These are sampled runs, not an exhaustive check, few of them get past epoch 1, and the model treats the re-handshake as one atomic step.
- A direction whose peer sends nothing back is never acknowledged. It stops rekeying on the timer and re-handshakes after at most 2^16 − 1 cells; today it rekeys on the count trigger. An unacknowledged epoch can last until the hourly re-handshake, as a held timer can today.
- A re-handshake replaces the keys of both directions and rotates the session id, so a stall in one direction also restarts the other.
- A flood of forged next-epoch cells costs one AEAD check each and one derivation per epoch, with no per-source state. A genuine next-epoch cell is never dropped unchecked.
- The spec text changes after acceptance. Under the ID rules in #35, WIRE-106, WIRE-107 and WIRE-110 change meaning, so they are retired and the new rules take the next unused IDs in the rekey block. WIRE-111 loses its reference to the failure count, and WIRE-011 ("whichever comes first") no longer holds for an unacknowledged epoch. Test vectors 1, 4 and 7, the two open questions and the THREAT_MODEL.md drift note change too. The [vectors](../../vectors/README.md) lose `drop_rate_limited`, the rate-limit parameters and `rx-next-key-rate-limit`, and need new cases, extending F8's list: a lost epoch, the resume race, asymmetric loss, a genuine cell after forgeries, and the end-of-epoch re-handshake.
- F5 to F7 are out of scope here: how many previous epochs are kept, when the grace cap starts, and whether a rekey restarts the timer. [Issue #46](https://github.com/codehubbers/mesh/issues/46) proposes rules for them.

---

This document is licensed under [CC BY 4.0](../../LICENSE.docs).
