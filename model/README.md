# mesh protocol models (Quint)

This directory holds executable models for two parts of the mesh spec:

- the per-direction key-epoch and rekey state machine in [WIRE_FORMAT.md](../WIRE_FORMAT.md), "Rekey and key epochs";
- the suite 2 cookie gate, anti-amplification budget and bounded reassembly in [SUITE_2.md](../SUITE_2.md), section 4;
- version and suite downgrade during the handshake: the ground rules in [WIRE_FORMAT.md](../WIRE_FORMAT.md) and [SUITE_2.md](../SUITE_2.md) section 1, plus the rule proposed in [discussion #13](https://github.com/codehubbers/mesh/discussions/13).

The models follow the requirements of [issue #20](https://github.com/codehubbers/mesh/issues/20). For every property there is a guarded model (the spec as written) and at least one weakened model, and each weakened model yields a concrete counterexample trace. The trace files are ITF JSON and can be turned into conformance test vectors.

Spec problems the models exposed are listed in [FINDINGS.md](FINDINGS.md), with their current status. The epoch and cookie models, and their `WF:` and `S2:` line references, describe the spec at commit `a43b524`. `downgrade.qnt` and its line references describe the spec at commit `4bb6dd7`.

| File | Contents |
| --- | --- |
| `epoch.qnt` | Epoch/rekey model and its instances (guarded, 9 weakened, 1 proposed fix), and the ADR 0005 model (`epoch_fix_adr5`, 5 weakened variants, 2 twins) |
| `epoch_vectors.qnt` | Deterministic runs: the 7 required vectors (WF:126-135), witnesses, finding scenarios, ADR 0005 scenarios |
| `cookie.qnt` | Cookie/budget/reassembly model and its instances (strict, loose, per-source scope, 12 weakened and 3 strict twins) |
| `cookie_vectors.qnt` | Deterministic runs: both readings, stale/rebound/forged cookies, limits, finding scenarios |
| `downgrade.qnt` | Version downgrade model and its instances (2 guarded, 5 weakened, 1 safe twin, 1 finding run, 1 proposed fix) |
| `check.sh` | Reproduces every result below and exits non-zero on any unexpected outcome |
| `traces/` | ITF traces: every counterexample and every deterministic scenario |
| `FINDINGS.md` | Ambiguities and failures in the spec, each tied to a trace |

## Reproduce

```sh
model/check.sh                      # about 16 minutes; rewrites model/traces/
SAMPLES=100000 STEPS=60 model/check.sh   # deeper
ONLY=epoch model/check.sh           # or ONLY=cookie, ONLY=downgrade
```

Every command `check.sh` runs has this shape. All are pinned to a seed and a backend.

```sh
npx @informalsystems/quint@0.35.0 typecheck model/epoch.qnt
npx @informalsystems/quint@0.35.0 run --main=epoch_guarded \
    --invariants invCapPlusOne invAuthOnlyMutation invNoReplay invGraceCap \
                 invTimerDrift invNextKeyFresh invPrevScoped invAcceptOnlyAuth \
    --max-samples=20000 --max-steps=40 --seed=1 --backend=rust model/epoch.qnt
npx @informalsystems/quint@0.35.0 run --main=epoch_w_noCap --invariants invCapPlusOne \
    --max-samples=20000 --max-steps=4 --seed=1 --backend=rust \
    --out-itf model/traces/epoch_w_noCap.itf.json model/epoch.qnt
npx @informalsystems/quint@0.35.0 test --main=epoch_vectors --backend=rust \
    --out-itf 'model/traces/test_{test}.itf.json' model/epoch_vectors.qnt
```

For a violation, `check.sh` tries `--max-steps` = 4, 6, 8, 10, 12, 15, 20, 25, 30, 40 and keeps the first depth that fails. The saved counterexamples are therefore short, but random search does not guarantee they are minimal.

### Sources

The Quint syntax and CLI flags used here were checked against the official documentation. The pages were fetched from the `quint-co/quint` main branch and confirmed against 0.35.0 by running them:

- language manual: <https://github.com/quint-co/quint/blob/main/docs/content/docs/lang.md>, covering instances with `import M(C = v).*`, the `invariant` and `observation` qualifiers, `.then`, `.expect`, `.fail`, `reps`, and the `{ ...r, f: e }` record update;
- CLI manual: <https://github.com/quint-co/quint/blob/main/docs/content/docs/quint.md>, covering `run --invariants`, `--observation`, `--out-itf`, `--seed` and `--backend`, and `test --out-itf`.

`.fail()` was not used in the end. In 0.35.0 a `.then(A.fail())` step leaves the next state unassigned, so held timers are asserted through the `timerGuard` and `countGuard` predicates instead.

### Versions

| Item | Version |
| --- | --- |
| Quint | 0.35.0 (`npx @informalsystems/quint@0.35.0`) |
| Rust evaluator | v0.8.0 (Quint downloads it into `~/.quint/` on first use) |
| Node | v25.9.0 |
| Source commit | `a43b524` (main, "Merge pull request #31") for the epoch and cookie models; `4bb6dd7` (main, "Merge pull request #47") for `downgrade.qnt` |

Java is not installed, so `quint verify` (Apalache) was not used. All results come from `quint typecheck`, `quint run` (random simulation) and `quint test`.

## What is modelled

### `epoch.qnt`

The model covers one direction in full: a sender `tx` and that direction's receiver `rx`.

- **Reverse direction.** It is reduced to one event, `peerAuth`: "the sender's node authenticated a cell from the peer". That event is the input to the liveness hold (WF:109). The `revUp` flag models an outage of the reverse path.
- **Forward channel.**
  - `inflight` is the honest network: cells can be lost (`lose`), duplicated (`deliver` with `dup = true`) and delivered in any order.
  - `advKnown` holds every genuine cell ever sent. The adversary can replay any of them at any time (`advReplay`).
  - The adversary can also inject forged cells with any session generation, epoch and sequence number (`advForge`). These never authenticate.
- **Clock.** `tick` advances `now`. It drives the sender's rekey timer, the receiver's grace cap and the per-tick rate limit. The receiver never changes epoch on a tick (WF:111).
- **Re-handshake.** `reHandshake` rotates the session generation (the session id) and resets both ends (WF:92, 96-98).

### `epoch_adr5` (ADR 0005, proposed)

`epoch_adr5` models the full rule of ADR 0005, `docs/adr/0005-ack-gated-epoch-advance.md`, proposed in [PR #47](https://github.com/codehubbers/mesh/pull/47). It imports `epoch` with the spec guards and keeps its receive pipeline, forward network, adversary and clock. It replaces the sender's two triggers and the reverse direction:

- **Reverse direction.** `rev` is a set of reverse cells in flight. They can be lost, delayed and reordered. Each carries its session and the highest epoch the receiver had accepted a cell of in that session when it was sent, or −1 if none. This is the epoch echo of #15, with −1 for "nothing accepted yet".
- **Acknowledgement.** Epoch E is acknowledged once the sender has sent a cell in E and then receives a reverse cell of its own session that confirms E. Confirmations of other epochs are ignored. The acknowledged state is cleared on every epoch entry. The handshake does not acknowledge epoch 0.
- **End of epoch.** The check runs before seq M−1 (`0xFFFF`) is sealed. If E is acknowledged, `endRekey` seals M−1 and calls `Rekey()` in one step. If not, `endStall` seals nothing more and a re-handshake is pending. A later acknowledgement does not cancel it.
- **Timer.** `timerRekey` advances only if E is acknowledged. There is no liveness hold.
- **Re-handshake.** `stallRehs` and the hourly `reHandshake` are one atomic step: new session id, both directions reset. Reverse cells of the old session stay in flight and no longer authenticate.
- **Receiver.** No `next_key` rate limit: `RL` is 1000, above the step bound, so the counter never reaches it. `next_key` is cached once per epoch, as in `epoch`.

Each rule is a flag. `epoch_fix_adr5` sets all of them. Each weakened variant clears one.

### `cookie.qnt`

One responder faces four sources:

| Source | Role |
| --- | --- |
| 0, 1 | Endpoints the attacker owns: it receives the cookies sent to them |
| 2 | A victim whose address the attacker spoofs: the attacker never sees cells sent there |
| 3 | An honest initiator, whose cookie replies can be lost |

**Inputs to the responder:** initiations, padding cells, fragments that declare a length, and returned cookies (genuine, forged, expired, or issued to another endpoint).

**Outputs:** cookie replies, handshake cells, acks and retransmissions.

**Ghost counters:** `wireSent` and `wireRecv` record the true bytes on the wire before verification, independently of the responder's own accounting (`acct`). A missing charge therefore shows up as a violation.

**Instances:**

| Instance | Reading of issue #28 | Cookie scope |
| --- | --- | --- |
| `cookie_strict` | Strict: at most one cookie cell per initiation before verification, nothing else. **This is the reading selected for the spec.** | per initiation |
| `cookie_loose` | Loose: handshake cells, acks and retransmissions are also allowed before verification, within the byte budget | per initiation |
| `cookie_strict_perSource` | Strict, with "at most one cookie" read per source, as PR #24's P4 does | per source |

The model complements the Z3 model in [PR #24](https://github.com/codehubbers/mesh/pull/24) rather than repeating it. It adds several sources, time, cookie lifetime and endpoint binding, forged and replayed cookies, the fragment-count, concurrent-state and lifetime caps, and loss on the cookie return path. [FINDINGS.md](FINDINGS.md) says where the two models agree and where they differ.

### `downgrade.qnt`

One honest initiator and one honest responder run a three-flight handshake in the shape of Noise XX: init, resp, fin. Each side supports a set of versions, chosen at the start of a run from {1}, {2} and {1, 2}. Version 3 stands for any version neither side supports.

**Attacker.** The attacker controls the network. It can:

- drop any cell;
- rewrite the version byte of any cell it delivers (the header is plaintext, WF:27);
- inject a version hint ("use one of these versions") to the initiator.

Loss and timeouts are the `giveUp` step: the initiator gives up after N tries (WF:56) and may start a new attempt.

**What "weaker" means.** The spec orders only versions 1 and 2: version 1 is the internal test suite and version 2 the first public suite (S2:13-14). The conservative suite is not modelled (FINDINGS D3).

**Rules and where they come from.** TM is [THREAT_MODEL.md](../THREAT_MODEL.md).


| Rule | Source | Guard |
| --- | --- | --- |
| The version each side runs is bound into its transcript | S2:17 | `BIND` |
| A cell with an unsupported version is dropped before any state, with no reply | S2:16, TM:38 | `DROP_UNKNOWN` |
| No new attempt at a lower version | S2:16, ADR 0003 L29 | `RETRY_LOWER = false` |
| Version hints are ignored (the spec defines none) | TM:38; discussion #13 dropped hints | `ACT_ON_HINT = false` |
| Both supported-version lists are bound, and each side checks that the version in use is the highest common one | discussion #13 only, not in a spec document | `LISTS`, `LIST_CHECK` |
| Retry downward on timeout, not below the local `min_version` | discussion #13 only | `RETRY_LOWER`, `MIN_V` |
| A node that supports several versions starts at its highest | not in the spec (FINDINGS D4) | always on |

**Instances:**

| Instance | Reading |
| --- | --- |
| `downgrade_spec` | The spec as written: binding, silent drop, no lower retry, hints ignored, no lists (wire version 1 has none, WF:21) |
| `downgrade_lists` | Discussion #13 for versions after 1: bound lists, the highest-common check, and a downward retry bounded by `MIN_V`. Both versions carry lists, so 1 < 2 reads as any two later versions |
| `downgrade_lists_v1` | The discussion #13 rule applied to wire versions 1 and 2 as they are: version 1 carries no list (FINDINGS D1) |
| `downgrade_lists_v1_fix` | The same, with `min_version` = 2: the fix proposed in D1 |

### Abstractions

- **Crypto is a label check.**
  - In `epoch.qnt` a key is the pair (session generation, epoch). A cell authenticates iff it is genuine and its (gen, epoch) equals the key label, so `auth_ok` is computed, not chosen freely. A stale `next_key` from an old session really does fail.
  - In `cookie.qnt` a cookie is (endpoint, issue time, genuine). It is valid iff it is genuine, issued to this endpoint, and not expired.
  - In `downgrade.qnt` a flight is accepted only if the version the sender put into its transcript equals the version the receiver runs. A rewritten version byte therefore makes the next authenticated flight fail. The attacker cannot change the transcript or the bound lists.
  - No cryptographic property is modelled beyond this.
- **Nonces.** A nonce is the pair (epoch, seq); on the wire it is `(epoch << 16) | seq`. Ordering the pairs lexicographically gives the same order as the numbers.
- **Byte counts.** Every cell costs 1200 bytes (WF:9), so the cookie budget is exact when counted in cells. Bytes are kept only for readability.
- **Sizes.** The numbers are small, so random simulation reaches boundaries quickly. No rule depends on the real values.

| Constant | Model | Spec | Why small is enough |
| --- | --- | --- | --- |
| `M` (cells per epoch) | 2 | 2^16 (WF:17) | The count trigger depends only on "seq reached M" |
| `REKEY_T` | 3 ticks | 2 min (WF:17) | Only its order relative to other events matters |
| `GRACE` | 2 ticks | 10 s (WF:20) | Same |
| `W` (replay window) | 2 | not fixed | Covers a whole epoch at M = 2 |
| `RL` (next_key fails per tick) | 1 (1000 in ADR 0005) | not fixed (WF:116) | ADR 0005 has no limit: 1000 is above the step bound, so it is never reached |
| `MAX_EPOCH`, `MAX_TIME`, `MAX_GEN` | 4, 12, 1 (`MAX_GEN` = 2 in ADR 0005) | none | Bounds the exploration only. In ADR 0005 `MAX_GEN` bounds only the hourly re-handshake; the one started at an unacknowledged epoch end is not bounded |
| `MAX_BYTES`, `MAX_FRAGS`, `MAX_STATES` | 3×1172, 3, 2 | open (S2:160) | Placeholders, as in PR #24 |
| `LIFETIME`, `COOKIE_LIFE` | 3, 2 ticks | open (S2:104) | |

- **Unspecified behaviour.** Where the spec is silent, the model makes an assumption and labels it in the source:
  - the grace cap starts at the receiver's commit;
  - the rekey timer restarts on every epoch entry;
  - a rate-limited cell is dropped;
  - the concurrent-state cap is global.

  [FINDINGS.md](FINDINGS.md) F4, F7 and C5 discuss them.

## Invariants and results

Results below are from `check.sh` with 20 000 samples per run, plus the deeper runs listed under "Deeper runs". "steps ≤ n" is the search depth at which the saved counterexample was found.

### Epoch model

| Invariant | Spec | Guarded | Weakened variant (guard removed) | Counterexample |
| --- | --- | --- | --- | --- |
| `invCapPlusOne`: receiver moves at most +1 epoch per cell, and no AEAD check runs for an epoch beyond current+1 | WF:115 | holds | `epoch_w_noCap`: decrypt and commit any forward jump | yes, steps ≤ 4 |
| `invAuthOnlyMutation`: current_epoch, active key and window, prev_key, old window and grace timer change only on an authenticated cell | WF:117 | holds | `epoch_w_mutateBeforeAuth` | yes, steps ≤ 4 |
| `invNoReplay`: no (session, nonce) accepted twice, including across the epoch boundary and in the grace window | WF:33, 121-124 | holds | `epoch_w_noOldWindow`: old window dropped at commit | yes, steps ≤ 10 |
| (same) | | | `epoch_w_oldWindowFrozen`: old window never updated (FINDINGS F6) | yes, steps ≤ 12 |
| `invGraceCap`: an old-epoch cell is accepted only for epoch−1 and only before commit time + GRACE | WF:121-124 | holds | `epoch_w_graceReset`: grace timer reset by old-epoch cells | yes, steps ≤ 20 |
| `invTimerDrift`: at most +1 timer-driven epoch while no peer cell is authenticated | WF:109 | holds | `epoch_w_noHold`: no liveness hold | yes, steps ≤ 10 |
| `invNextKeyFresh`: a cached next_key is always the key for current_epoch+1 of the current session | WF:97-98, vector 5 | holds | `epoch_w_keepNextOnCommit` | yes, steps ≤ 6 |
| (same) | | | `epoch_w_keepNextOnRehs` | yes, steps ≤ 4 |
| `invPrevScoped`: prev_key belongs to the current session and epoch−1 | WF:97 | holds | `epoch_w_keepPrevOnRehs` | yes, steps ≤ 8 |
| `invAcceptOnlyAuth`: sanity, nothing is accepted without authentication | WF:117 | holds | (implied by the above) | |

**Spec-level properties.** These are not stated in the spec, but vectors 6 and 7 need them:

| Property | Guarded model | Echo-hold fix (`epoch_fix_echo`) |
| --- | --- | --- |
| `propNoStrand` | **violated**, steps ≤ 12 (FINDINGS F1-F3) | holds |
| `propNoDeadStall` | holds (trivially) | **violated**, steps ≤ 12: the fix turns the F1 strand into a stall (FINDINGS, proposed fix) |
| `propNoGenuineRateLimitDrop` | **violated**, steps ≤ 8 (F4) | |
| `propNoEarlyPrevEviction` | **violated**, steps ≤ 15 (F5) | |

**Non-vacuity.** Every guarded epoch run also counts 12 `observation`s, and every one is reached, so the guarded passes are not vacuous:

- rx epoch ≥ 2, a commit, and an old-epoch accept inside the grace cap;
- a forged next-epoch cell checked, a far-future cell dropped, and an old cell dropped after grace;
- grace expiry, a replay blocked, and a re-handshake while next_key is cached;
- a timer rekey, a count rekey, and the hold engaged.

**Liveness, as reachability.** Liveness itself needs Apalache or TLC, so it is checked as reachability witnesses in `epoch_vectors.qnt`:

- `vector7OutageRecoveryTest`: after a multi-interval outage, the receiver reaches E+1 on the first E+1 cell.
- `vector6BurstLossTest`: recovery after a burst across the epoch boundary.

**Required vectors.** `vector1` to `vector7` in `epoch_vectors.qnt` encode WF:129-135 one by one, using the guarded parameters. All pass: 13 epoch scenarios, 2 fix scenarios, 3 ADR 0005 scenarios and 12 cookie scenarios, 30 in total.

### ADR 0005 model

`epoch_fix_adr5` checks two properties besides the base ones:

- `propOneAhead`: the sender's epoch is at most one above the highest epoch the receiver has accepted a cell of in this session (−1 if none). This is the consequence ADR 0005 states. It is measured from the ghost set of accepted nonces, not from the sender's own acknowledged state.
- `propNoDeadStall`, redefined for this model: the sender is at the end of its epoch, no sender step is enabled (send, `Rekey()`, timer, start of a re-handshake), no re-handshake is pending, and no acknowledgement can still arrive over the honest network. The base definition cannot be reused: it tests the base count trigger at seq M, which this model never reaches. On `epoch_fix_adr5` this property holds by construction: at the end of an epoch either `endRekey` or `endStall` is enabled, and a pending re-handshake can always run. The evidence that the rule closes the stall is therefore the violation on `epoch_adr5_w_noRehs` and the scenario `adr5F1RehandshakeTest`, not the sampled pass.

| Instance | Rule removed | `propNoStrand` | `propOneAhead` | `propNoDeadStall` |
| --- | --- | --- | --- | --- |
| `epoch_fix_adr5` | none (ADR 0005 as written) | holds | holds | holds |
| `epoch_adr5_w_noRehs` | re-handshake at an unacknowledged epoch end: the gate alone, as in `epoch_fix_echo` | | | **violated**, steps ≤ 4 |
| `epoch_adr5_w_ackNotCleared` | acknowledged state cleared on epoch entry | **violated**, steps ≤ 15 | | |
| `epoch_adr5_w_ackAnyEpoch` | confirmations of other epochs ignored | **violated**, steps ≤ 20 | | |
| `epoch_adr5_w_ackAnySession` | re-handshake replaces the reverse keys, so only confirmations of this session count | reached by `test_adr5StaleSessionAckStrandTest` | **violated**, steps ≤ 8 | |
| `epoch_adr5_w_hsAcksEpoch0` | the handshake does not acknowledge epoch 0 | holds | **violated**, steps ≤ 4 | holds |
| `epoch_adr5_ws_lateAckCancels` | a later acknowledgement does not cancel the re-handshake | holds | holds | holds |
| `epoch_adr5_ws_sealThenCheck` | the check before seq M−1 is sealed. This is the alternative in the ADR: M−1 is sealed first, the check runs at seq M, and an acknowledgement in between counts | holds | holds | holds |

All eight `inv*` hold on `epoch_fix_adr5` and on the two `ws` twins. `propNoGenuineRateLimitDrop` holds on `epoch_fix_adr5`, by the choice of `RL`. The two `ws` twins keep every property, and `epoch_adr5_w_hsAcksEpoch0` keeps `propNoStrand`. So those three rules are not needed against the strand in this model. FINDINGS.md, "ADR 0005", says what that means for the ADR.

**Non-vacuity.** The `epoch_fix_adr5` run reaches all 10 of its observations. Trace counts out of 20 000:

| Observation | Traces |
| --- | --- |
| `obsEndStall`: an unacknowledged epoch end starts a re-handshake | 18 557 |
| `obsStallRehs`: that re-handshake runs | 14 694 |
| `obsStaleRevDropped`: a reverse cell of an old session is ignored | 6 413 |
| `obsLateAck`: a confirmation arrives after the re-handshake started | 4 353 |
| `obsForgedNextChecked`: a forged next-epoch cell gets its AEAD check | 3 131 |
| `obsEndRekey`: an acknowledged epoch end seals M−1 and rekeys | 2 290 |
| `obsTimerRekey`: the timer advances an acknowledged epoch | 1 140 |
| `obsNewSessionCommit`: the receiver commits an epoch in a later session | 1 033 |
| `obsTxEpoch2`: the sender reaches epoch 2 | 49 |
| `obsRxEpoch2`: the receiver reaches epoch 2 | 9 |

Coverage of epoch 2 and above is thin. Each epoch needs a full round trip before the sender may leave it, and in most traces the end-of-epoch check comes first and starts a re-handshake. The deeper runs below sample five times as many traces of 60 steps.

**Scenarios** (`epoch_vectors.qnt`):

- `adr5F1RehandshakeTest`: every epoch-1 cell is lost. The sender seals nothing more in epoch 1, starts a re-handshake, and the new session works at once. It is the counterpart of `fixF1BecomesStallTest`.
- `adr5LateAckKeepsRehsTest`: the epoch-1 cell was only delayed. Its confirmation arrives after the re-handshake started and does not cancel it.
- `adr5StaleSessionAckStrandTest` (in `epoch_adr5_w_vectors`): with the reverse keys kept across a re-handshake, a confirmation of epoch 1 from the old session acknowledges epoch 1 of the new one, and the direction is stranded.

### Cookie model

| Invariant | Spec | Strict | Loose | Weakened variant | Counterexample |
| --- | --- | --- | --- | --- | --- |
| `invNoAllocBeforeCookie`: no reassembly state without a valid cookie | S2:91, 95 | holds | holds | `cookie_w_allocBeforeCookie` | yes, steps ≤ 4 |
| `invBudget`: until verified, bytes on the wire ≤ bytes received; cookie replies, acks, retransmissions and handshake cells all count | S2:96, WF:43 | holds | holds | `cookie_w_retransUncounted` (loose) | yes, steps ≤ 6 |
| (same) | | | | `cookie_w_ackUncounted` (loose) | yes, steps ≤ 4 |
| (same) | | | | `cookie_w_cookieUncounted` (loose) | yes, steps ≤ 4 |
| (same) | | | | `cookie_w_hsUncounted` (loose) | yes, steps ≤ 4 |
| (same) | | | | `cookie_ws_*` strict twins of the three above | **no**: under strict the budget holds by construction (FINDINGS C3) |
| `invReassemblyBounded`: per-state bytes and fragment count | S2:84-85 | holds | holds | `cookie_w_noDeclaredCheck` | yes, steps ≤ 4 |
| (same) | | | | `cookie_w_noFragCap` | yes, steps ≤ 12 |
| `invConcurrentBounded` | S2:84 | holds | holds | `cookie_w_noConcurrentCap` | yes, steps ≤ 30 |
| `invLifetime`: incomplete states expire | S2:84, 86 | holds | holds | `cookie_w_noExpiry` | yes, steps ≤ 15 |
| `invVerifiedOnlyByReachability`: verified only by a genuine, unexpired cookie issued to that endpoint | S2:102 | holds | holds | `cookie_w_cookieUnbound` | yes, steps ≤ 4 |
| (same) | | | | `cookie_w_expiredCookieOk` | yes, steps ≤ 6 |
| `invStrictOneCookie`: at most one cookie cell per initiation | S2:94 | holds | holds | `cookie_w_cookieOnAnyCell`: non-initiation cells are also answered with a cookie | yes, steps ≤ 4; `invBudget` still holds, so the budget alone does not enforce S2:94 (agrees with PR #24) |
| `invNoHsBeforeCookie`: no handshake cell before the cookie (strict reading) | S2:95 | holds | **violated** (by design) | | |
| `invNoHsStateBeforeCookie` | (FINDINGS C1) | holds | **violated** | | |
| `invNoPerSourceStateBeforeCookie` | (FINDINGS C3) | **violated** (S2:98 tracking) | | | |
| `propNoCookieStall` | (FINDINGS C2) | holds | | `cookie_strict_perSource` | yes, steps ≤ 4 |

**Non-vacuity.** The guarded cookie runs reach every observation:

- the honest initiator verified, given a reassembly state, and with its handshake flight complete;
- both attacker endpoints verified;
- the global state cap reached;
- a fragment dropped before the cookie, and a cookie rejected;
- the victim probed, and the budget exhausted;
- a retransmission.

`obsLooseHsBeforeCookie` is reached only under loose, as expected. Under strict, Quint prints a warning that it was never reached.

**Witnesses.**

- `strictHonestCompletesWithoutPaddingTest`: an honest handshake completes under strict with no padding cell.
- `looseHsNeedsPaddingTest`: under loose, a handshake cell before the cookie needs a padding cell.

### Downgrade model

| Property | Spec | `downgrade_spec` | `downgrade_lists` | Weakened variant | Counterexample |
| --- | --- | --- | --- | --- | --- |
| `propNoDowngrade`: every session either side completes runs at the highest version both support; with no common version, no session | S2:16, S2:145 | holds | holds | `downgrade_w_fallback`: retry at a lower version after giving up | yes, steps ≤ 6 |
| (same) | | | | `downgrade_w_actOnHint`: restart at a version named by an injected hint | yes, steps ≤ 4 |
| (same) | | | | `downgrade_w_listsUnchecked` (lists): lists bound, highest-common check skipped | yes, steps ≤ 6 |
| (same) | | | | `downgrade_ws_listsActOnHint` (lists): act on hints, with the check | **no**: the check catches the forged hint, as discussion #13 says |
| (same) | | | | `downgrade_lists_v1`: discussion #13 rule on wire versions 1 and 2 | **yes, steps ≤ 6** (FINDINGS D1) |
| (same) | | | | `downgrade_lists_v1_fix`: the same with `min_version` = 2 | **no**: the proposed fix holds |
| `invAgree`: both ends of one attempt complete at the same version | S2:17 | holds | holds | `downgrade_w_unbound`: version not in the transcript | yes, steps ≤ 4 |
| `invUnknownSilent`: an unsupported version creates no state and gets no reply | S2:16, TM:38 | holds | holds | `downgrade_w_unknownAnswered`: answer with the supported list | yes, steps ≤ 4 |

`invUnknownSilent` has two parts: no reply and no state. `downgrade_w_unknownAnswered` breaks only the reply part. The no-state part holds by construction, because the responder creates state only for a version it supports, so no variant breaks it.

`downgrade_w_unbound` is meaningful only under the label abstraction. Real version 1 and version 2 flights differ in structure and key schedule, and WF:11 would authenticate the header of every flight sent under a key, so either would also stop the rewrite. The run shows that, in this model, the binding is what stops it. Its trace completes a session although the two sides share no version: the initiator at 2, the responder at 1 (FINDINGS D2).

**Non-vacuity.** The guarded runs reach these observations:

- a version 2 session completed at both ends, and a version 1 session;
- a session completed when both sides support {1, 2};
- an unsupported version dropped, a resp or fin dropped after a rewrite, and a hint ignored;
- a retry.

`downgrade_lists` also reaches a lower retry and a highest-common abort. Under `downgrade_spec` and `downgrade_lists_v1_fix` Quint warns that `obsRetryLower` and `obsListAbort` were never reached. That is expected. `downgrade_spec` has no lower retry and no lists. Under the fix, `min_version` = 2 leaves no lower version to retry. A version 2 handshake then runs only when both sides support 2, so the check never fires.

### Deeper runs

The guarded models were also run with `--max-samples=100000 --max-steps=60`:

- one run with `--seed=1`;
- two runs without `--seed`, so each explores a different random sequence. The table gives the seed Quint printed for each unseeded run; pass it with `--seed` and `--backend=rust` to reproduce that run.

That is 300 000 sampled traces of up to 60 steps per instance, with no violation in any of them.

| Instance | Invariants | `--seed=1` | Unseeded run 1 | Unseeded run 2 |
| --- | --- | --- | --- | --- |
| `epoch_guarded` | all `inv*` of the epoch model | no violation | no violation (`0x7bc645e9a37b9f82`) | no violation (`0x1061cf4a940d5155`) |
| `epoch_fix_echo` | `propNoStrand` + all `inv*` | no violation | no violation (`0x86794a0634d13290`) | no violation (`0x389d1fc4accca5`) |
| `epoch_fix_adr5` | `propNoStrand`, `propOneAhead`, `propNoDeadStall`, `propNoGenuineRateLimitDrop` + all `inv*` | no violation (†) | no violation (†) (`0x4c79b7ed905e8e2e`) | no violation (†) (`0x335ac00a3dbd1ceb`) |
| `cookie_strict` | the cookie `inv*` except `invNoPerSourceStateBeforeCookie` (C3), plus `invNoHsStateBeforeCookie` and `propNoCookieStall` | no violation (\*) | no violation (\*) (`0xfa9e2debca7be976`) | no violation (\*) (`0xdc4259d1bfe37ad8`) |
| `cookie_loose` | `invNoAllocBeforeCookie`, `invBudget`, `invReassemblyBounded`, `invConcurrentBounded`, `invLifetime`, `invVerifiedOnlyByReachability`, `invStrictOneCookie` | no violation | no violation (`0x7b377443eba3ce84`) | no violation (`0xb8e8933d88ea5364`) |
| `downgrade_spec` | `propNoDowngrade`, `invAgree`, `invUnknownSilent` | no violation (‡) | no violation (‡) (`0x964f8e84cde4e836`) | no violation (‡) (`0x3785dd4d353c4e83`) |
| `downgrade_lists` | `propNoDowngrade`, `invAgree`, `invUnknownSilent` | no violation | no violation (`0x3e8238135cdc1f92`) | no violation (`0xda43aad64bb2d237`) |

(\*) Under strict, Quint warns that `obsLooseHsBeforeCookie` was never reached. That is expected: the observation is only reachable under the loose reading.

(†) In each of the three runs the sender reached epoch 2 in about 1 740 of the 100 000 traces, and the receiver in about 680.

(‡) Quint warns that `obsRetryLower` and `obsListAbort` were never reached. That is expected: `downgrade_spec` has no lower retry and no lists.

## Traces

`traces/<instance>.itf.json` is the counterexample for a weakened instance. `traces/finding_*.itf.json` comes from a random run of a spec-level property on the guarded model. `traces/test_<name>.itf.json` is one deterministic scenario: a required vector, a witness, or a finding.

Variable names in the ITF files carry the module path, for example `epoch_guarded::epoch::rx`. In the ADR 0005 traces the base state is under `epoch_adr5::B::`, for example `epoch_adr5::B::tx`, and the ADR state under `<instance>::epoch_adr5::`, for example `epoch_adr5_w_noRehs::epoch_adr5::ack`.

The traces are reproducible. Two runs with the same flags produce identical `states`; only the `#meta` timestamp differs. This was checked on `epoch_w_noOldWindow` with the default 12 rust threads and with `--n-threads=1`.

To read a trace:

- `lastAction` names the step that was taken.
  In the ADR 0005 traces it also names `endRekey`, `endStall`, `stallRehs`, `peerSend`, and, for a received reverse cell, `ack`, `lateAck`, `peerRecv` (no confirmation of the current epoch) or `peerRecvStale` (old session).
- `lastRx` (epoch model) records the receiver's view of the last cell:
  - `kind`: accept, commit, which drop;
  - `decryptEpoch`: which key, if any, an AEAD check used;
  - `epochBefore` / `epochAfter`, `stateChanged`, `authOk`.
- In the cookie model, the per-source record `src` has the ghost counters `wireSent` and `wireRecv`.

## Limits

- **Random simulation is not exhaustive.** A guarded "holds" means no violation was found in the sampled traces, up to the step bound, for these parameters. It is not a proof. `quint verify` (Apalache) would give bounded proofs but needs Java, which was not available. PR #24's Z3 model proves its narrower property set by induction.
- **`--seed` did not vary the exploration (Quint 0.35.0).** The `--seed` values tried (1, 2, 7 and 0x2a) gave identical traces on both backends. Seeded runs are therefore reproducible but explore one fixed sequence. For coverage, the deeper runs add unseeded runs, which do differ from each other.
- **No liveness checking.** Liveness is shown only as reachability, through witnesses and deterministic runs. "Eventually recovers" is not proved; F1 to F3 show it is false for the spec as written.
- **No cryptography.** This is not a cryptographic proof. AEAD, key derivation and cookie MACs are idealised as label checks. Nonce reuse, key-usage limits, timing and side channels are out of scope.
- **Small parameters.** The model uses small values (see Abstractions). Wraparound of the 48-bit epoch and 64-bit nonce, and overflow in general, are not modelled.
- **Not an implementation proof.** Nothing here shows the Rust code in `crates/` matches the spec.
- **Reduced reverse direction (epoch).** The reverse direction is the single event `peerAuth`, and both ends re-handshake atomically. The re-handshake itself (Noise, suite 2) is not modelled.
- **ADR 0005 model.**
  - The re-handshake is one atomic step that resets both directions and rotates the session id. A re-handshake that is under way, lost or raced by the peer is not modelled. This is why the model cannot judge the "a later acknowledgement does not cancel it" rule (FINDINGS.md, "ADR 0005").
  - Only one direction carries data. The reverse direction only carries confirmations, and identical confirmations in flight merge into one (`rev` is a set).
  - The confirmation is the epoch echo of #15. The ADR 0002 encoding is still open, and the model assumes only what the ADR asks of it: the receiver confirms every epoch it accepts.
  - M = 2, so an unacknowledged epoch carries one cell before the check, and acknowledged epochs carry two.
  - "No rate limit" is `RL` above the step bound.
  - `propNoDeadStall` counts only acknowledgements that can still arrive over the honest network. A replay by the adversary could also deliver one, as in the base model.
  - `MAX_GEN` bounds only the hourly re-handshake. The re-handshake started at an unacknowledged epoch end is not bounded, so a pending one can always run. Forged cells still use sessions 0 to `MAX_GEN` only.
- **Simplified cookies.** Secret rotation and address changes (S2:104) are not modelled, and cookie validity is an abstract predicate.
- **Simplified reassembly.** Reassembly is one state per source. Fragment contents, overlap and duplicate rules (S2:85) are not modelled; only the fragment count is. Memory-pressure eviction is not modelled.
- **Downgrade model scope.** Only the Noise XX shape is modelled. IK, whose first message has a key, and the suite 2 cookie round trip are left out. Lists are modelled as sets of versions with their encoding (sorted, no duplicates, bounded) assumed. The attacker cannot complete a handshake as either party. The conservative suite, PSK profiles (S2:113) and TCP (close on unknown version) are not modelled.
- **Unspecified behaviour.** Where the spec is silent, the model picks one reading and says so in the source and in [FINDINGS.md](FINDINGS.md). A different reading can change a result.

## Author

d3vn0mi
