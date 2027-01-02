# Spec findings from the Quint models

These are ambiguities, gaps and failure modes in `WIRE_FORMAT.md` (WF) and `SUITE_2.md` (S2) that the models in this directory exposed. Line numbers refer to commit `a43b524`, except in the downgrade section (D1 to D4), which uses commit `4bb6dd7`. Each finding names the trace that shows it. Traces are ITF JSON files under `traces/`:

- `test_<name>.itf.json` traces are deterministic and short. They come from `quint test`.
- `finding_*` traces come from random simulation (`quint run`). They are longer and seed-dependent.

Severity is our judgement: **high** means a direction or handshake can stop working, or the spec's stated protection fails; **medium** is a security-relevant ambiguity; **low** is clarity.

None of the spec documents were edited. Proposed wording is a suggestion for whoever owns them.

## Status

The findings below describe the spec at `a43b524`. A separate documentation change (branch `docs/spec-consistency`) has since addressed them as follows:

| Finding | Status |
| --- | --- |
| F1, F2, F3 | Open question "Epoch drift beyond one epoch" in WIRE_FORMAT.md, with the acknowledgement-based hold and the immediate re-handshake at sequence `0xFFFF` as the candidate fix. ADR 0005 (proposed, PR #47) decides it; `epoch_fix_adr5` models it (see "ADR 0005" below) |
| F4, F5, F6, F7, F8 | Open questions in WIRE_FORMAT.md |
| F9 | Fixed: THREAT_MODEL.md describes per-direction epochs |
| C1 | Resolved by ADR 0004, which proposes the strict reading |
| C2 | Fixed: SUITE_2.md step 2 allows at most one cookie cell per initiation cell |
| C3 | Fixed: per-source `bytes_received` tracking now applies only after verification, until the handshake completes |
| C4, C5 | Open questions in SUITE_2.md |
| C6 | Fixed: both documents apply "never more than received" to every responder flight, cookie cells before verification and padded or prompted flights after |
| C7 | Fixed: initiator padding is described as a property of flights after verification |

The models themselves still encode the `a43b524` text, including both cookie readings, so the traces stay reproducible.

## Key epochs and rekey (WIRE_FORMAT.md, "Rekey and key epochs")

The underlying problem in F1 to F3: the receiver accepts at most `current_epoch + 1` (WF:115), and nonces never go back (WF:92). Once the sender is two epochs ahead and every cell of the epoch in between is gone, the receiver drops everything before decryption. This lasts until the next hourly re-handshake (WF:18). The model calls this state `stranded` (property `propNoStrand`), and it is reachable from the spec as written.

### F1. The count trigger bypasses the liveness hold, so one lost epoch strands the direction (high)

WF:108 makes the count trigger unconditional. WF:109 holds only the timer trigger. If every cell of epoch E+1 is lost, the sender still reaches E+2 after 2^16 sends, and the receiver at E can never catch up.

- **Trace:** `traces/test_findingF1CountStrandTest.itf.json`
  1. Epoch 0 goes through.
  2. Both epoch-1 cells are lost.
  3. The count trigger moves the sender to epoch 2.
  4. The epoch-2 cell is dropped as `dropPreDecrypt`, and the receiver stays at 0.
  5. Random simulation finds the same state: `traces/finding_epoch_strand_random.itf.json`.
- **Scale:** one epoch is 2^16 × 1200 B ≈ 78.6 MB. That is 0.63 s at 1 Gbit/s and 6.3 s at 100 Mbit/s. A short outage during a bulk transfer loses a whole epoch, and vector 6 only covers a burst that crosses one boundary.
- The two triggers can also combine. During one outage the timer moves E to E+1 (liveness was seen in E), then the count trigger moves E+1 to E+2. "Bounds timer-driven drift to at most +1 epoch ... while keeping the +1 receiver cap intact" (WF:109) is true for the timer alone, not for the sender as a whole.
- How likely this is depends on the open reliability decision (WF:59-67):
  - Under option (a), or with keepalives or dummy cells, a sender keeps spending sequence numbers into a dead path at full rate.
  - Under option (b), stop-and-wait, the sender stalls on the first unacknowledged cell and spends the epoch much more slowly. It still does so eventually, through retransmissions of handshake cells only (WF:53), so data cells are not retransmitted.

### F2. Vector 7 resume race: the hold releases straight into a second jump (high)

The rekey timer expired during the outage. When connectivity returns, "holds the timer jump until peer liveness resumes" (WF:109) means the jump fires as soon as a peer cell authenticates. If that reverse-direction cell arrives before any new E+1 cell reaches the receiver, the following happens:

1. The sender moves from E+1 to E+2 without sending another E+1 cell.
2. Every E+1 keepalive was lost during the outage.
3. The direction is stranded.

Vector 7 says "the first valid cell from E + 1 authenticates and transitions the receiver immediately". Under this ordering, no such cell is ever sent.

- **Trace:** `traces/test_findingF2ResumeRaceTest.itf.json`
  1. Liveness is seen in E=0.
  2. The outage starts. The timer moves the sender to E=1.
  3. The E=1 keepalive is lost.
  4. Two more intervals pass with the hold engaged.
  5. The outage ends and `peerAuth` arrives first.
  6. `timerRekey` fires immediately and moves the sender to E=2.
  7. `stranded` holds.
- **Contrast:** `traces/test_vector7OutageRecoveryTest.itf.json` is the same prefix with the E+1 cell arriving first, and the receiver recovers. Under WF:109 both orders are legal.
- **Unspecified:** whether a held timer fires on resume, or restarts its 2-minute interval. Restarting narrows the race but does not remove F1 or F3.

### F3. The liveness signal comes from the reverse direction and says nothing about forward delivery (high)

WF:109 uses "received at least one authenticated cell from the peer". That proves the peer is alive and the reverse path works. It does not prove the receiver got any cell of the sender's current epoch. Under asymmetric loss (forward path black-holed, reverse path fine), the hold never engages. The sender then advances every 2 minutes and strands the receiver after the second interval.

- **Trace:** `traces/test_findingF3AsymmetricLossTest.itf.json`. Two timer rekeys, each preceded by an authenticated peer cell, take the sender to epoch 2 while the receiver is at 0.
- `invTimerDrift` still holds here, because drift is measured since the last peer cell. The stated property holds; it just does not protect the receiver cap.
- Asymmetric failures are common with NAT rebinding, one-way firewall state and relay paths. THREAT_MODEL.md L73 already flags relay paths as fragile.

**Proposed fix for F1 to F3 (modelled, partial).** Echo the receive epoch:

- Each reverse-direction cell carries, inside the sealed payload, the highest epoch the peer has authenticated on this direction.
- The sender advances, by timer *or* count, only when the echoed epoch equals its current epoch. The sender is then never more than +1 ahead of what the receiver has confirmed.

| Check | Result |
| --- | --- |
| `epoch_fix_echo` | `propNoStrand` holds together with all guarded invariants (see README for sample counts) |
| `traces/test_fixF2ResumeRaceTest.itf.json` | The F2 scenario recovers |
| F3 | Resolved for the timer: it waits for the echo, which a black-holed forward path never produces, so the sender stays at E+1. If traffic continues, the sender then uses up E+1 and ends in the F1 stall below |

**The fix does not resolve F1. It turns the silent strand into a detectable stall.** When every cell of E+1 is lost and E+1's sequence space is used up, the sender may neither send (`seq == M`) nor rekey (no echo). The direction is dead until a re-handshake, exactly as before, but now the sender *knows* it is stuck.

- Evidence: `traces/test_fixF1BecomesStallTest.itf.json`, and `propNoDeadStall` violated on `epoch_fix_echo` (`traces/finding_fix_echo_stall.itf.json`). On the spec model the property holds trivially.
- A complete fix must therefore also say: a sender stalled at `seq == 0xFFFF` without an echo starts an immediate re-handshake instead of waiting for the hourly one. ADR 0005 says this. The paragraph "ADR 0005" below checks it.
- A one-way direction (WF:110) never receives an echo. It would need dummy cells, or a re-handshake, to progress.

**ADR 0005 (modelled in full).** ADR 0005, proposed in [PR #47](https://github.com/codehubbers/mesh/pull/47), adds the missing piece: before sealing `0xFFFF` in an unacknowledged epoch, the sender seals nothing more and starts a full re-handshake. It also drops the `next_key` rate limit (F4). `epoch_fix_adr5` models the whole rule (README, "ADR 0005 model").

| Check | Result |
| --- | --- |
| `epoch_fix_adr5` | `propNoStrand`, `propOneAhead`, `propNoDeadStall` and all guarded invariants hold (see README for sample counts) |
| `traces/test_adr5F1RehandshakeTest.itf.json` | The F1 scenario ends in a re-handshake, not a stall. The new session works at once |
| `epoch_adr5_w_noRehs` | Without the re-handshake, `propNoDeadStall` fails at steps ≤ 4: the only epoch-0 cell before `0xFFFF` is lost (`traces/epoch_adr5_w_noRehs.itf.json`) |

The weakened variants show which rules of the ADR the properties depend on.

- **Load-bearing.** Each of these rules is needed for `propNoStrand` or for the ADR's stated bound:
  - clearing the acknowledged state on epoch entry (`traces/epoch_adr5_w_ackNotCleared.itf.json`);
  - ignoring confirmations of other epochs (`traces/epoch_adr5_w_ackAnyEpoch.itf.json`). In the trace the peer confirms epoch 0 while the sender is in epoch 1, and the timer then moves the sender to epoch 2;
  - accepting only confirmations of this session, which holds because the re-handshake replaces the reverse keys too. If they survive, a confirmation of epoch 1 from the old session acknowledges epoch 1 of the new one and strands the direction (`traces/test_adr5StaleSessionAckStrandTest.itf.json`). Random simulation finds the shorter break of `propOneAhead` (`traces/epoch_adr5_w_ackAnySession.itf.json`).
- **Not needed in this model.** Removing one of the following rules breaks none of the properties. The ADR should either say why it keeps them or drop them:
  - *"A later acknowledgement does not cancel it."* `epoch_adr5_ws_lateAckCancels` cancels the pending re-handshake on a late acknowledgement and then seals `0xFFFF` and rekeys. Every property still holds. A genuine late acknowledgement makes `Rekey()` as safe as an early one. The rule can matter only once a re-handshake is a two-party exchange that is already under way, which this model does not have (the re-handshake is one atomic step). If that is the reason, the ADR should say so.
  - *The check before sealing `0xFFFF`.* `epoch_adr5_ws_sealThenCheck` models the alternative the ADR considered: seal `0xFFFF`, then check at the count trigger, so an acknowledgement in between counts. Every property still holds. This supports the ADR's own reasoning, which rests on the unused nonce and the extra rule, not on safety.
  - *"Completing the handshake does not acknowledge epoch 0."* `epoch_adr5_w_hsAcksEpoch0` keeps `propNoStrand` and `propNoDeadStall`. The receiver starts in epoch 0, so a sender in epoch 1 is still at most one ahead of it. Only `propOneAhead` fails, within 4 steps: the sender reaches epoch 1 before the receiver has accepted any cell. So the rule is needed for the ADR's sentence "a sender is never more than one epoch ahead of the epoch its peer has confirmed", read literally, not for the strand. The epoch echo of #15 needs a value for "nothing accepted yet" (the model uses −1). Without one, a receiver that echoes its current epoch acknowledges epoch 0 right after the handshake, which is this variant.

### F4. The next_key rate limit becomes an availability lever (medium/high)

WF:116 says the receiver "rate-limits failed verification attempts" against `next_key`. It does not say what happens to a *genuine* next-epoch cell once the limit is hit. The model assumes the natural reading, which is that the cell is dropped without verification. An attacker that can inject but not drop can then suppress the transition by spending the budget with a forgery just before each genuine E+1 cell. That attacker reads the session id from the plaintext header (WF:27), so a shared-medium sniffer qualifies. Once the sender's count trigger fires, F1 strands the direction.

- **Trace:** `traces/test_findingF4RateLimitStrandTest.itf.json` (both genuine epoch-1 cells end as `dropRateLimited`, then `stranded`). Random: `traces/finding_epoch_ratelimit_random.itf.json`.
- **Suggestion:** an AEAD check against a *cached* `next_key` costs about the same as a check against the active key, so the expensive part is the derivation, which is cached anyway. Either drop the rate limit, or specify that it never causes a genuine-looking cell to be discarded unverified (for example, rate-limit per source address, or queue the cell). ADR 0005 drops it. `epoch_fix_adr5` has no limit, and `propNoGenuineRateLimitDrop` holds there.

### F5. One prev_key slot is not enough when an epoch is shorter than the grace cap (low)

When epoch E+1 lasts less than 10 s (above 6554 cells/s, about 63 Mbit/s), the commit to E+2 replaces `prev_key` (E) before E's grace cap expires. WF:121 to 124 only define expiry by time. They do not say how many previous epochs are retained, and they do not say whether a cell from `current_epoch - 2` inside 10 s is "an older epoch" (WF:124).

- **Trace:** `traces/test_findingF5DoubleCommitTest.itf.json`. An epoch-0 cell is dropped 0 ticks after its epoch ended, although `GRACE = 2`.
- Practical impact is small, since the cell must be reordered by more than a full epoch of traffic. The spec should still say "exactly one previous epoch is retained; a commit discards the older one".
- Random: `traces/finding_epoch_prevevict_random.itf.json`.

### F6. The spec does not say the old replay window is updated (medium)

WF:123 says a delayed old-epoch cell is *checked* against the old window before decryption. It never says the cell is *recorded* there after it authenticates. WF:117 lists only the *active* window as state mutated after authentication. A literal implementation can accept the same old-epoch cell again and again for the rest of the grace window.

- **Weakened variant:** `epoch_w_oldWindowFrozen` breaks `invNoReplay` (`traces/epoch_w_oldWindowFrozen.itf.json`).
- **Suggested wording:** "... authenticated against `prev_key` and then recorded in the old epoch's replay window."
- Vector 2 checks only the first arrival. A replay of the same cell inside the grace window should be added (see `traces/test_vector2DelayedInGraceTest.itf.json`, last step).

### F7. Undefined boundaries (low)

| Gap | What the spec says, and what the model assumes |
| --- | --- |
| Grace start | WF:121 does not say when the cap starts. The model starts it when the receiver commits E+1 and checks against that ghost commit time, so the cap cannot be extended (WF:122). |
| Grace end | "Within the grace cap" does not say whether the end is `<` or `≤`. The model uses `<`. |
| Rekey timer reset | WF:109 does not say whether the 2-minute timer restarts on a count-triggered rekey. The model restarts it on every epoch entry. |
| Liveness flag reset | "Since entering `current_epoch`" is the only wording. The model clears the flag on every epoch entry. |

### F8. Gaps in the seven required vectors (medium)

The model's deterministic runs cover all seven vectors (`traces/test_vector[1-7]*.itf.json`). The following cases are not required by WF:126 to 135 and are each shown by a trace here:

- a whole epoch lost (F1);
- the resume race (F2);
- asymmetric loss (F3);
- a rate-limited genuine cell (F4);
- two commits inside one grace window (F5);
- a replay of an old-epoch cell inside the grace window (F6);
- an old-session cell after a re-handshake: nonces restart at 0 and must be separated by session id (`traces/test_witnessRehsOldSessionTest.itf.json`).

### F9. THREAT_MODEL.md still describes lockstep rekey (low, documentation)

THREAT_MODEL.md L36 ("both sides in lockstep") and L51 ("Rekey has to happen in lockstep") describe a design that WIRE_FORMAT.md replaced with per-direction, wire-driven epochs (WF:90, 111). The open question at L72 is partly answered by WF and partly not (F1 to F3).

## Cookie gate and amplification budget (SUITE_2.md section 4)

Both readings of issue #28 were modelled. **The strict reading is selected for the spec.** Under both readings the following hold in the guarded model:

- the cookie gate;
- the byte budget;
- per-state byte and fragment caps;
- the concurrent-state cap;
- the lifetime;
- endpoint binding and expiry of cookies.

The readings differ in the findings below.

### C1. The loose reading lets a spoofed source create handshake state (high for loose; supports strict)

Under the loose reading the responder may send handshake cells before the cookie, within the budget. To produce them it must run its half of the key establishment and hold Noise/KEM state for an unverified, possibly spoofed, source. S2:91 forbids only the *reassembly buffer* before the cookie. The byte budget still holds, but the cookie no longer protects responder memory or CPU.

- **Traces:** `traces/test_findingC1LooseHsStateForVictimTest.itf.json` (spoofed victim, one padding cell, then handshake state allocated) and `traces/finding_cookie_loose_hsstate.itf.json`.
- Under strict, `invNoHsStateBeforeCookie` holds.

### C2. "At most one cell containing a cookie" has no defined scope (medium)

S2:94 does not say whether the limit is per initiation or per source.

- **Per source** (the reading of PR #24, property P4) needs state for each unverified source. It also stalls the handshake when that one cookie reply is lost: the initiator retransmits its initiation (WF:53) and is refused. Trace: `traces/test_findingC2PerSourceStallTest.itf.json`, and `traces/finding_cookie_persource_stall.itf.json` from random simulation.
- **Per initiation** works with a stateless responder and with loss, and keeps the budget at 1:1. The strict model uses this reading, and `propNoCookieStall` holds there.

**Difference from PR #24:** its P4 encodes the per-source reading. Our model shows that reading has a liveness cost.

### C3. A stateless cookie conflicts with per-source `bytes_received` tracking (medium)

S2:102 makes the cookie stateless. S2:98 has the responder track `bytes_received` "per unverified source". That is per-source state created before reachability is proven. A spoofed flood creates entries without bound, and S2:84's caps cover only reassembly state.

- **Trace:** `traces/test_findingC3PerSourceStateTest.itf.json`, `traces/finding_cookie_unverified_state.itf.json`. This is a text-level finding (S2:98 against S2:102). The model tracks `recv` per source because S2:98 says to, so the traces only illustrate the conflict; they do not discover it.
- Under the strict reading the counter is unnecessary. One received initiation cell produces at most one cookie cell, and nothing else is sent before verification, so the budget holds by construction.
  - The twins `cookie_ws_cookieUncounted`, `cookie_ws_ackUncounted` and `cookie_ws_retransUncounted` remove each piece of accounting, and `invBudget` still holds.
  - Under the loose reading the same three weakenings each break `invBudget` within 4 to 6 steps.
- **Suggestion (consistent with #28 resolving strict):** drop the per-source tracking from S2:98, or state that it applies only to a future loose mode.

### C4. A valid cookie can be presented again after its state is gone (low/medium)

S2:146 asks for tests with "replayed cookies" but does not say what a replayed *valid* cookie does. Because the cookie is stateless, a verified endpoint can reopen reassembly state many times within the cookie lifetime:

1. Open a state.
2. Overflow it so it is dropped (S2:85).
3. Reopen it.

Each instant stays bounded, but the churn is not.

- **Trace:** `traces/test_findingC4ReopenAfterDropTest.itf.json`.
- **Suggestion:** after verification the source is reachable, so the responder may keep state for it. Remember initiation digests (S2:102 already binds the cookie to one) for the cookie lifetime, and accept each at most once.

### C5. "Concurrent handshakes" is listed as a per-state limit (low)

S2:84: "Each reassembly state has a versioned limit for total bytes, fragment count, concurrent handshakes, and lifetime." A concurrency limit is not a property of one state. The model uses one global cap, and with it two attacker-owned, verified endpoints lock the honest initiator out until expiry (`traces/test_concurrentCapAndExpiryTest.itf.json`). The spec should name per-source and global caps and say which state "memory pressure" eviction (S2:86) removes.

### C6. WIRE_FORMAT.md L43 is stronger than S2:96 (low, documentation, not modelled)

WF:43 says unconditionally that "a responder never sends more bytes than it received". S2:96 limits the rule to "until the source is verified". Once verified, a strict responder sends its whole post-quantum flight however small the initiator's flight was. The model tracks bytes only before verification, as S2 does, so it does not check the WF:43 sentence. The two documents should use the same qualifier.

### C7. The padding paragraph is inactive under the strict reading (confirms issue #28)

`traces/test_strictHonestCompletesWithoutPaddingTest.itf.json` completes a handshake under strict with no initiator padding cell. The budget ends at verification, and before verification only the cookie is sent. `traces/test_looseHsNeedsPaddingTest.itf.json` shows that under loose the responder cannot send a handshake cell before the cookie without a padding cell. S2:98 is therefore needed only under the loose reading.

## Version downgrade (WIRE_FORMAT.md ground rules, SUITE_2.md section 1)

Line numbers in this section refer to commit `4bb6dd7`. TM is THREAT_MODEL.md. None of D1 to D4 has been raised on the spec yet.

The spec as written holds up in the model. `downgrade_spec` binds the version into the transcript (S2:17), drops unknown versions silently (S2:16, TM:38) and never retries at a lower version (S2:16). Under it, `propNoDowngrade`, `invAgree` and `invUnknownSilent` all hold. The findings are about what the spec leaves to an unmerged proposal, and about which sentence actually binds the version byte.

### D1. Discussion #13's downward retry has nothing to check on a version 1 handshake (medium)

The discussion #13 decision says that without a signed `addr` record, peers "retry downward on timeout, bounded by the local `min_version`, and the result is still bound in the transcript". The same decision keeps version 1 free of negotiation ("v1 stays as it is"), so a version 1 handshake carries no version list. Two documents make a node that supports both versions plausible:

- ADR 0003 L20 runs v0 on version 1;
- S2:14 makes version 2 the first public suite.

Take two nodes that both support {1, 2}, with `min_version` = 1. The attacker drops the version 2 initiation until the initiator gives up. The initiator retries at version 1 and completes a version 1 session. Binding the result into the transcript does not help: nothing in the version 1 handshake was changed. The attacker suppressed one handshake, and the initiator started another.

- **Trace:** `traces/finding_downgrade_lists_v1.itf.json` (`downgrade_lists_v1`, steps ≤ 6: drop, give up, retry at 1, complete at 1).
- **Contrast:**
  - `downgrade_lists`, where both versions carry lists, holds.
  - `downgrade_w_listsUnchecked` shows the highest-common check is what makes it hold.
  - `downgrade_ws_listsActOnHint` shows that, with the check, even an initiator that acts on forged hints is safe.
- **Conflict:** S2:16 forbids any fallback to version 1, so the discussion rule with `min_version` = 1 contradicts it. `downgrade_w_fallback`, the spec with S2:16 removed, behaves the same way.
- **Suggestion:** the "Future version negotiation" section that discussion #13 asks for should say that `min_version` is at least 2 on any node that supports version 2. Equivalently, a node never retries down to a version that carries no list. Version 1 would then be used only by explicit configuration, for example on a test network.
- **Fix checked:** `downgrade_lists_v1_fix`, the same settings with `min_version` = 2, satisfies `propNoDowngrade`, `invAgree` and `invUnknownSilent`.

### D2. Only S2:17 binds the version byte of an initiation, and WIRE_FORMAT.md does not state it for version 1 (medium)

WF:11 says plaintext header fields are associated data of the sealed payload, "and any tampering with the header fails the AEAD at the next hop". That cannot hold for the first cell of an XX handshake: Noise XX message 1 carries no key (`-> e`). The suite 2 initiation is sent before the cookie round trip (S2:93), and its pattern is still open (S2:159), so whether it is sent under a key is not defined. The version byte of an XX initiation is therefore unauthenticated when it arrives. A rewrite is caught only when the next authenticated flight is checked, and only if the version is in the transcript.

S2:17 requires that binding ("bound into the Noise prologue or pattern identity and into the handshake transcript"). WIRE_FORMAT.md defines version 1 and says only "One fixed suite, no negotiation" (WF:21). Whether S2:17 also applies to version 1 is not said. S2:160 still lists the combiner's "anti-downgrade inputs" as open.

- **Trace:** `traces/downgrade_w_unbound.itf.json`, steps ≤ 4. The initiator supports only {2} and the responder only {1}. With the version left out of the transcript, the attacker rewrites the byte in both directions, and the two sides complete one attempt at different versions.
- **Caveat:** this rests on the label abstraction. Real version 1 and version 2 flights differ in structure and key schedule, and WF:11 would cover the header of every flight sent under a key. The trace shows only that the binding is the model's sole defence against the rewrite.
- **Suggestion:**
  - Add a ground rule to WIRE_FORMAT.md: for every version, the version byte, or the whole header, of each handshake cell is mixed into the Noise prologue or handshake hash.
  - Limit WF:11 to cells sent under a key. The open question at WF:151 already doubts "at the next hop" for relays.

### D3. "Weaker" is defined only between version 1 and version 2 (low, not modelled)

S2:13-14 order version 1 (internal test suite) below version 2 (first public suite). The conservative suite gets "a different version number" (S2:15) and "is not automatically more secure in every respect" (S2:51). No order therefore says whether moving from the conservative suite to version 2 is a downgrade. S2:15 says the conservative suite "is not a runtime fallback from version 2". It does not say whether a conservative-suite node may fall back to version 2, and S2:16 only names "fall back to version 1" and removing the post-quantum component. The model uses versions 1 and 2 only.

- **Suggestion:** state that every switch between suites, in either direction, is configuration and never a runtime reaction.

### D4. Rules the model had to assume (low)

- **Which version a node starts with.** When a node supports more than one version, the spec does not say which it starts with for a new peer. The model starts at the highest. Discussion #13 says the same, and also proposes learning the peer's versions from the signed `addr` record (#8).
- **Version 1 nodes are unreachable under the literal reading.** Under S2:16 read literally, a node supporting {1, 2} that starts at 2 never reaches a node supporting only {1}. In the model this follows from the rules: the initiator never attempts version 1, and a rewritten version byte fails the transcript check. No separate property checks it. That is fail-closed and probably intended, but no document says it.
- **No receive rule for an unknown version in WIRE_FORMAT.md.** WIRE_FORMAT.md has no rule for receiving an unknown version byte. The rule comes from S2:16 ("fail closed") and TM:38 ("stay silent"). The discussion #13 decision adds two more rules that are not in WF: only byte 0 is frozen across versions, and over TCP an unknown version closes the connection.

## Agreement with PR #24 (Z3 model)

| PR #24 property | This model | Agrees? |
| --- | --- | --- |
| P1 cookie gate | `invNoAllocBeforeCookie` | Yes, under both readings, with several sources and time. |
| P2 amplification | `invBudget` | Yes, under both readings. Under strict the accounting is not load-bearing (C3). |
| P3 allocation bound | `invReassemblyBounded`, `invConcurrentBounded`, `invLifetime` | Yes. This model adds the fragment count, concurrent states, lifetime and expiry, which PR #24 left out. |
| P4 one cookie reply | `invStrictOneCookie` (per initiation) | The scope differs. The per-source reading of P4 gives a liveness counterexample (C2). Agrees that the budget alone does not enforce this property: `cookie_w_cookieOnAnyCell` breaks it while `invBudget` still holds, as PR #24's `repeated_cookie_reply` shows. |
| P5 no handshake before cookie | `invNoHsBeforeCookie` | Yes. It holds under strict and fails under loose, as PR #24 says. |

PR #24's `padding_unaccounted` variant (charging payload size instead of cell size) is not repeated here: every send in this model costs `CELL`. PR #24 proves its properties by induction. This model only samples (see Limits in README.md), but it covers time, several sources and cookie validity, which the Z3 model leaves out.
