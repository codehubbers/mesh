# mesh handshake models (Z3)

Executable models for the handshake invariants in [issue #20](https://github.com/codehubbers/mesh/issues/20). They check the cookie gate, the responder's byte accounting and the reassembly allocation bound **together** in one transition system, and they need only stock Z3 (`z3-solver` from PyPI). No proprietary or evaluation-only tooling.

Code is licensed under [Apache License 2.0](../LICENSE); documentation under [CC BY 4.0](../LICENSE.docs).

## Run it

```sh
python3 -m venv verification/.venv && . verification/.venv/bin/activate
pip install -r verification/requirements.txt

python verification/handshake_model.py          # human-readable report
python verification/handshake_model.py --json   # evidence with solver version
pytest verification                             # asserts every verdict below
```

The script exits non-zero if any verdict differs from the expected one.

## What is modelled

One responder and one unverified source. The responder receives fixed-size cells (1200 bytes, [WIRE_FORMAT.md](../WIRE_FORMAT.md)), cookie cells (valid or not) and fragments that declare a reassembly length. It sends cookie replies, acks, retransmissions and handshake cells. Each cell it sends costs its full padded size on the wire, and the responder keeps its own counter of what it thinks it sent.

| Property | Statement |
| --- | --- |
| P1 cookie gate | No reassembly allocation unless a valid cookie was presented. |
| P2 amplification | Until a valid cookie is seen, bytes on the wire never exceed bytes received. Cookie replies, acks, retransmissions and handshake cells all count. |
| P3 allocation bound | Allocated reassembly bytes never exceed the per-source limit. |
| P4 one cookie reply | Until a valid cookie is seen, the responder sends at most one cookie reply (step 2). |
| P5 handshake gate | No handshake cell goes out before a valid cookie (step 3, strict reading). |

This follows the "Cookie and amplification budget" and "Fragmentation and reassembly" parts of [SUITE_2.md](../SUITE_2.md).

## What it shows

| Model | Result |
| --- | --- |
| `guarded` | P1-P3 proved for every step by induction (unsat), for the concrete 1200-byte cell and for any positive cell size and limit. No violation in a bounded search either. |
| `no_cookie_gate` | Counterexample: a fragment allocates before any cookie. |
| `cookie_not_validated` | Counterexample: an invalid cookie verifies the source, then a handshake cell goes out (P5) or a fragment allocates (P1). |
| `no_alloc_bound` | Counterexample: allocation above the limit after a valid cookie. |
| `loose_alloc_bound` | Same, with the bound loosened by one cell. |
| `ack_unaccounted` | Counterexample: acks leave without byte credit, so the wire exceeds the bytes received. |
| `retransmit_unaccounted` | Same for retransmissions. |
| `padding_unaccounted` | Counterexample when responder cells are counted at the real payload size (1172 bytes, from WIRE_FORMAT.md: 1200-byte cell minus 28-byte header) instead of the padded cell size. The counter under-counts by only 28 bytes per cell, so the trace is long: 42 cells received, 43 sent, 85 steps (see below). |
| `padding_unaccounted_synthetic_96` | Synthetic stress test, not a protocol value: cells counted at 96 bytes. Breaks in 3 steps. |
| `repeated_cookie_reply` | Counterexample: two cookie replies before verification. The budget alone allows it, so P2 does not catch it. |
| `handshake_before_cookie` | Counterexample: a handshake cell before any valid cookie, inside the budget. |

The guarded case is proved with an inductive invariant (the base case and the inductive step are both unsat). Each weakened case is searched with bounded model checking, one step deeper at a time, so the printed trace is a shortest one.

The cell constants come from [WIRE_FORMAT.md](../WIRE_FORMAT.md): `CELL_SIZE = 1200`, a header of `1 + 1 + 2 + 16 + 8 = 28` bytes (version, type, reserved, routing context, nonce), so `PAYLOAD_BYTES = 1200 - 28 = 1172`. The wire cost of a cell stays 1200 whatever the responder's counter charges.

### Why the padding variant needs depth 85

If the counter charges `c` per sent cell (the wire carries 1200), the responder may send its n-th cell after k received ones iff `n * c <= k * 1200`, and the budget is broken iff `n > k`. The shortest break is n = k + 1, which needs `(k + 1) * c <= k * 1200`, so `k >= c / (1200 - c)`, and the trace is k receives plus k + 1 sends, `2k + 1` steps.

| Charge `c` | k | Steps |
| --- | --- | --- |
| 1172 (real payload) | ceil(1172 / 28) = 42 | 85 |
| 96 (synthetic) | ceil(96 / 1104) = 1 | 3 |

The default search depth (6) is far too shallow for the real case, so `padding_unaccounted` carries its own depth (`bmc_depth = 85`) and is searched at that depth. Z3 cannot refute the shorter traces one step at a time (those queries time out past roughly 35 steps), so shorter traces are excluded in closed form instead: the report prints a lemma, checked by Z3, that no `(k, n)` with fewer steps satisfies the two conditions above. All other variants are still searched from depth 0, one step at a time.

The lemma works on a simplified count of received and sent cells rather than the full step function. Skipping the depths below 85 therefore only affects the claim that 85 is the *shortest* trace; the counterexample found at depth 85 is real either way.

## Limits

A pass covers only the stated assumptions. It is not a cryptographic proof, an implementation equivalence proof or a security certification.

- Integers do not overflow, and one reassembly state is modelled per source.
- The numeric cap (`ALLOC_LIMIT = 4 * 1172`) is a placeholder: SUITE_2.md section 8 leaves the real value open. The symbolic run holds for any limit.
- Step 3 of SUITE_2.md is read strictly: "continue the handshake" means no handshake cell before a valid cookie (P5). Step 4 still lists handshake messages in the budget, so P2 charges them anyway, and the test suite also proves P1-P4 under the looser reading (handshake cells allowed before the cookie, limited by the budget).
- Reassembly accounting is conservative: every fragment adds its declared length again, and a rejected fragment leaves the allocation in place instead of dropping the state. Both only make the allocation larger than the spec's accounting, so the bound still holds for the spec.
- "Valid cookie" is an abstract input. The cookie format, lifetime and rotation are not modelled.
- Lifetimes, fragment counts, concurrent states, replays and downgrade attempts are not covered yet. Those are the natural next models.
