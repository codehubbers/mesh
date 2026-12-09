# SPDX-License-Identifier: MIT
"""Tests for handshake_model.py: the protected model is proved, weakened ones fail."""

import dataclasses
import os
import sys

import pytest
import z3

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import handshake_model as hm  # noqa: E402

WEAKENED = [c for c in hm.VARIANTS if not c.expect_safe]

# Which property each weakening is expected to break.
EXPECTED_VIOLATION = {
    "no_cookie_gate": "P1_cookie_gate",
    # The shortest trace is an invalid cookie followed by a handshake cell (P5);
    # a fragment that allocates (P1) is one step behind it.
    "cookie_not_validated": ("P1_cookie_gate", "P5_handshake_gate"),
    "no_alloc_bound": "P3_alloc_bound",
    "loose_alloc_bound": "P3_alloc_bound",
    "ack_unaccounted": "P2_amplification",
    "retransmit_unaccounted": "P2_amplification",
    "padding_unaccounted": "P2_amplification",
    "repeated_cookie_reply": "P4_one_cookie_reply",
    "handshake_before_cookie": "P5_handshake_gate",
}


def test_every_weakened_variant_has_an_expected_violation():
    assert {c.name for c in WEAKENED} == set(EXPECTED_VIOLATION)


@pytest.mark.parametrize("concrete", [True, False], ids=["cell=1200", "any-cell-size"])
def test_guarded_model_is_proved_by_induction(concrete):
    r = hm.prove_by_induction(hm.GUARDED, concrete=concrete)
    assert r.base_case == "unsat"
    assert r.inductive_step == "unsat"
    assert r.proved


def test_guarded_model_is_proved_without_causal_preconditions():
    # Let the environment trigger any send at any time: still safe.
    cfg = dataclasses.replace(hm.GUARDED, require_cause=False)
    assert hm.prove_by_induction(cfg, concrete=False).proved


def test_guarded_model_has_no_violation_within_bound():
    r = hm.bounded_check(hm.GUARDED, max_depth=8)
    assert r.status == "unsat"
    assert r.counterexample is None


@pytest.mark.parametrize("cfg", WEAKENED, ids=lambda c: c.name)
def test_weakened_model_gives_a_counterexample(cfg):
    r = hm.bounded_check(cfg, max_depth=6)
    assert r.status == "sat"
    cex = r.counterexample
    expected = EXPECTED_VIOLATION[cfg.name]
    expected = (expected,) if isinstance(expected, str) else expected
    assert set(expected) & set(cex.violated)
    assert cex.depth == len(cex.trace) - 1 >= 1


@pytest.mark.parametrize("cfg", WEAKENED, ids=lambda c: c.name)
def test_weakened_model_is_not_proved_by_induction(cfg):
    assert not hm.prove_by_induction(cfg, concrete=True).proved


def test_counterexample_values_are_concrete_and_replayable():
    # Cookie gate removed: the very first fragment allocates for an unverified source.
    cex = hm.bounded_check(hm.variant("no_cookie_gate"), 3).counterexample
    last = cex.trace[-1]
    assert last["event"] == "recv_fragment"
    assert last["state"]["A"] > 0 and last["state"]["VT"] is False

    # Allocation bound removed: allocation exceeds the limit after a valid cookie.
    cex = hm.bounded_check(hm.variant("no_alloc_bound"), 3).counterexample
    last = cex.trace[-1]
    assert last["state"]["VT"] is True
    assert last["state"]["A"] > hm.ALLOC_LIMIT

    # Ack accounting missing: more bytes on the wire than were received, no cookie.
    cex = hm.bounded_check(hm.variant("ack_unaccounted"), 4).counterexample
    last = cex.trace[-1]
    assert last["state"]["VT"] is False
    assert last["state"]["S_wire"] > last["state"]["R"]


def test_guarded_model_is_not_vacuous():
    """The protected model still lets the protocol make progress."""
    p = hm.Params(True)
    depth = 4
    states = [hm.State(str(k)) for k in range(depth + 1)]
    inputs = [hm.Inputs(str(k)) for k in range(depth)]

    def reach(extra):
        s = z3.Solver()
        s.add(hm.init(states[0]))
        for k in range(depth):
            s.add(hm.step(hm.GUARDED, p, states[k], states[k + 1], inputs[k]))
        s.add(extra)
        return s.check()

    last = states[depth]
    # A valid cookie followed by an allocation is reachable.
    assert reach(z3.And(last.A > 0, last.VT)) == z3.sat
    # An unverified source can still receive one cell back per cell sent.
    assert reach(z3.And(last.S_wire > 0, z3.Not(last.VT))) == z3.sat
    # Once verified, the responder may send more than it received.
    assert reach(z3.And(last.VT, last.S_wire > last.R)) == z3.sat
    # An unverified source can be driven right up to the budget, but not past it.
    assert reach(z3.And(z3.Not(last.VT), last.S_wire == last.R, last.R > 0)) == z3.sat
    assert reach(z3.And(z3.Not(last.VT), last.S_wire > last.R)) == z3.unsat


def test_run_all_reports_expected_verdicts():
    report = hm.run_all(max_depth=6)
    assert report["all_as_expected"] is True
    names = [m["name"] for m in report["models"]]
    assert names[0] == "guarded"
    assert len(names) == len(hm.VARIANTS)


def test_two_cookie_replies_need_the_weakened_model():
    # Budget alone allows a second cookie reply after two received cells.
    cex = hm.bounded_check(hm.variant("repeated_cookie_reply"), 6).counterexample
    last = cex.trace[-1]
    assert [e.get("event") for e in cex.trace[1:]].count("send_cookie_reply") >= 2
    assert last["state"]["VT"] is False and last["state"]["K"] == 2
    assert last["state"]["S_wire"] <= last["state"]["R"]  # P2 alone does not catch it


def test_handshake_before_cookie_needs_the_weakened_model():
    cex = hm.bounded_check(hm.variant("handshake_before_cookie"), 6).counterexample
    last = cex.trace[-1]
    assert cex.trace[-1]["event"] == "send_handshake"
    assert last["state"]["VT"] is False and last["state"]["H"] == 1
    assert cex.violated == ["P5_handshake_gate"]


@pytest.mark.parametrize("concrete", [True, False], ids=["cell=1200", "any-cell-size"])
def test_budget_holds_under_the_loose_reading_of_step_3(concrete):
    # Handshake cells before the cookie, limited only by the budget: P1-P4 still hold.
    cfg = dataclasses.replace(hm.GUARDED, handshake_gate=False)
    assert hm.prove_by_induction(cfg, concrete=concrete, props=hm.LOOSE_READING_PROPERTIES).proved
