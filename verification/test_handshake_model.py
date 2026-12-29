# SPDX-License-Identifier: Apache-2.0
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
    "padding_unaccounted_synthetic_96": "P2_amplification",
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
    r = hm.run_bmc(cfg, 6)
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


def test_payload_is_derived_from_the_wire_format_constants():
    # WIRE_FORMAT.md "Cell layout": version 1, type 1, reserved 2, routing
    # context 16, nonce 8, then the sealed payload to the end of the cell.
    assert hm.HEADER_BYTES == 1 + 1 + 2 + 16 + 8 == 28
    assert hm.PAYLOAD_BYTES == hm.CELL_SIZE - hm.HEADER_BYTES == 1172
    assert hm.ALLOC_LIMIT == 4 * hm.PAYLOAD_BYTES
    assert hm.SYNTHETIC_PAYLOAD_BYTES == 96


def test_padding_variants_charge_the_real_and_the_synthetic_payload():
    real = hm.variant("padding_unaccounted")
    synthetic = hm.variant("padding_unaccounted_synthetic_96")
    p = hm.Params(True)
    for kind in hm.SEND_KINDS:
        assert z3.simplify(hm.accounted_cost(real, p, kind)).as_long() == 1172
        assert z3.simplify(hm.accounted_cost(synthetic, p, kind)).as_long() == 96
        # The guarded configuration still charges the full cell.
        assert z3.simplify(hm.accounted_cost(hm.GUARDED, p, kind)).as_long() == 1200


def test_padding_attack_depth_arithmetic():
    # k received cells and k + 1 sent ones, k >= charged / (cell - charged).
    assert hm.padding_attack_depth(1200, 1172) == 2 * 42 + 1 == 85  # ceil(1172 / 28) = 42
    assert hm.padding_attack_depth(1200, 96) == 2 * 1 + 1 == 3  # ceil(96 / 1104) = 1
    for charged in (96, 600, 1172, 1199):
        d = hm.padding_attack_depth(1200, charged)
        assert hm.padding_depth_lemma(1200, charged) == {"below": "unsat", "at": "sat"}
        k = (d - 1) // 2
        assert (k + 1) * charged <= k * 1200  # k receives are enough
        assert k == 1 or k * charged > (k - 1) * 1200  # k - 1 are not


def test_real_padding_variant_needs_85_steps_and_the_wire_stays_1200_per_cell():
    cfg = hm.variant("padding_unaccounted")
    assert cfg.bmc_depth == 85
    cex = hm.run_bmc(cfg, 6).counterexample
    assert cex.depth == 85 and cex.violated == ["P2_amplification"]
    events = [e["event"] for e in cex.trace[1:]]
    sends = sum(e.startswith("send_") for e in events)
    recvs = len(events) - sends
    last = cex.trace[-1]["state"]
    assert (recvs, sends) == (42, 43)
    assert last["R"] == 42 * 1200 and last["S_wire"] == 43 * 1200  # full cells on the wire
    assert last["S_acct"] == 43 * 1172  # the counter charged payload only
    assert last["S_acct"] <= last["R"] < last["S_wire"]


def test_synthetic_padding_variant_breaks_in_three_steps():
    cex = hm.run_bmc(hm.variant("padding_unaccounted_synthetic_96"), 6).counterexample
    assert cex.depth == 3
    last = cex.trace[-1]["state"]
    assert (last["R"], last["S_wire"], last["S_acct"]) == (1200, 2400, 192)


def test_default_depth_is_too_shallow_for_the_real_padding_variant():
    # Searching only to the default depth finds nothing: the shortfall is 28
    # bytes per cell, so the trace is long. This is why bmc_depth exists.
    cfg = hm.variant("padding_unaccounted")
    assert hm.bounded_check(cfg, max_depth=6).status == "unsat"
