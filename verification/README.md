# mesh handshake models (Z3)

Executable models for the handshake invariants in [issue #20](https://github.com/codehubbers/mesh/issues/20). They check the cookie gate, the responder's byte accounting and the reassembly allocation bound **together** in one transition system, and they need only stock Z3 (`z3-solver` from PyPI). No proprietary or evaluation-only tooling.

Licensed under the repository's [MIT license](../LICENSE).

## Run it

```sh
python3 -m venv .venv && . .venv/bin/activate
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

This follows the "Cookie and amplification budget" and "Fragmentation and reassembly" parts of [SUITE_2.md](../SUITE_2.md).

## What it shows

| Model | Result |
| --- | --- |
| `guarded` | P1-P3 proved for every step by induction (unsat), for the concrete 1200-byte cell and for any positive cell size and limit. No violation in a bounded search either. |
| `no_cookie_gate` | Counterexample: a fragment allocates before any cookie. |
| `cookie_not_validated` | Counterexample: an invalid cookie verifies the source, then a fragment allocates. |
| `no_alloc_bound` | Counterexample: allocation above the limit after a valid cookie. |
| `loose_alloc_bound` | Same, with the bound loosened by one cell. |
| `ack_unaccounted` | Counterexample: acks leave without byte credit, so the wire exceeds the bytes received. |
| `retransmit_unaccounted` | Same for retransmissions. |
| `padding_unaccounted` | Same when cookie replies are counted at payload size instead of padded cell size. |

The guarded case is proved with an inductive invariant (the base case and the inductive step are both unsat). Each weakened case is searched with bounded model checking, one step deeper at a time, so the printed trace is a shortest one.

## Limits

A pass covers only the stated assumptions. It is not a cryptographic proof, an implementation equivalence proof or a security certification.

- Integers do not overflow, and one reassembly state is modelled per source.
- The numeric cap (`ALLOC_LIMIT = 4 * 1172`) is a placeholder: SUITE_2.md section 8 leaves the real value open. The symbolic run holds for any limit.
- "Valid cookie" is an abstract input. The cookie format, lifetime and rotation are not modelled.
- Lifetimes, fragment counts, concurrent states, replays and downgrade attempts are not covered yet. Those are the natural next models.
