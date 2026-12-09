#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Z3 model of the mesh handshake: cookie gating, byte accounting, bounded allocation.

Tracks issue #20 and the "Cookie and amplification budget" and "Fragmentation
and reassembly" sections of SUITE_2.md. It needs only stock Z3 (``z3-solver``
from PyPI) and has no other dependency.

What is modelled
----------------
One responder, one *unverified source*. The responder sees a stream of events:

* ``recv_cell``      a fixed-size cell from the source (padding included)
* ``recv_cookie``    a cell that carries a cookie, valid or not
* ``recv_fragment``  a cell that declares a reassembly length ``d``
* ``send_<kind>``    the responder emits one cell: ``cookie_reply``, ``ack``,
                     ``retransmit`` or ``handshake``. By default an ack needs
                     a received cell and a retransmission needs an earlier send.

State, per source::

    R        bytes received from the source
    S_wire   bytes the responder has really put on the wire (ground truth)
    S_acct   bytes the responder's own counter says it has sent
    V        responder believes the source is verified (cookie accepted)
    VT       ground truth: a *valid* cookie really was presented
    A        bytes of reassembly state allocated for the source
    K        cookie replies sent while no valid cookie had been presented
    H        handshake cells sent while no valid cookie had been presented

Properties (all must hold together):

* P1 cookie gate   A > 0 implies VT. No valid cookie, no reassembly allocation.
* P2 amplification until a valid cookie is seen, S_wire <= R. Cookie replies,
                   acks, retransmissions and handshake cells all count, and
                   every cell costs its full padded size.
* P3 bound         A <= L, the per-source reassembly limit.
* P4 one cookie    until a valid cookie is seen, at most one cookie reply
                   (SUITE_2.md, cookie step 2).
* P5 handshake gate no handshake cell before a valid cookie (step 3, read
                   strictly: "continue the handshake" only after the cookie).
                   P2 still charges handshake cells, so the budget also holds
                   under the looser reading; see ``LOOSE_READING_PROPERTIES``.

The guarded configuration is proved for all steps by induction (an inductive
invariant that implies P1-P3). Every weakened configuration is run through
bounded model checking and yields the shortest concrete trace that breaks a
property.

Assumptions (a pass covers only these, as the issue says): integers do not
overflow, the cell size C and limit L are fixed per run, there is one
reassembly state per source, time and lifetimes are not modelled, and
"valid cookie" is an abstract input. This is not a cryptographic proof and not
a proof about any implementation.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Tuple

import z3

# WIRE_FORMAT.md: every cell on the wire is exactly 1200 bytes.
CELL_SIZE = 1200
# SUITE_2.md leaves the numeric caps open (section 8). This is a placeholder
# of four sealed payloads (4 * 1172 bytes), not a proposed value.
ALLOC_LIMIT = 4 * 1172
# Payload-only size used by the "padding not counted" weakening.
PAYLOAD_BYTES = 96

SEND_KINDS: Tuple[str, ...] = ("cookie_reply", "ack", "retransmit", "handshake")
EVENTS: Tuple[str, ...] = (
    "recv_cell",
    "recv_cookie",
    "recv_fragment",
) + tuple("send_" + k for k in SEND_KINDS)


@dataclass(frozen=True)
class Config:
    """One model variant. The defaults are the protected configuration."""

    name: str = "guarded"
    description: str = "cookie gate, full byte accounting, bounded allocation"
    # Reject allocation unless the cookie was accepted.
    cookie_gate: bool = True
    # Accept a cookie only if it is valid (False: any cookie verifies).
    validate_cookie: bool = True
    # "bound": allocate only if A + d <= L. "loose": allow up to one extra cell.
    # "none": no bound at all.
    alloc_bound: str = "bound"
    # Kinds the responder does not count against the budget at all.
    unaccounted: FrozenSet[str] = frozenset()
    # Kinds counted at payload size instead of padded cell size.
    unpadded: FrozenSet[str] = frozenset()
    # An ack needs a received cell and a retransmission needs an earlier send.
    # False lets the environment trigger any send at any time, which is a
    # larger (more conservative) set of behaviours.
    require_cause: bool = True
    # At most one cookie reply before verification (SUITE_2.md step 2).
    one_cookie_reply: bool = True
    # No handshake cell before verification (SUITE_2.md step 3, strict reading).
    handshake_gate: bool = True
    # Whether the proof is expected to hold.
    expect_safe: bool = True


GUARDED = Config()

VARIANTS: Tuple[Config, ...] = (
    GUARDED,
    Config(
        name="no_cookie_gate",
        description="allocation does not check the cookie",
        cookie_gate=False,
        expect_safe=False,
    ),
    Config(
        name="cookie_not_validated",
        description="any cookie, valid or not, marks the source verified",
        validate_cookie=False,
        expect_safe=False,
    ),
    Config(
        name="no_alloc_bound",
        description="allocation bound removed",
        alloc_bound="none",
        expect_safe=False,
    ),
    Config(
        name="loose_alloc_bound",
        description="allocation bound loosened by one cell",
        alloc_bound="loose",
        expect_safe=False,
    ),
    Config(
        name="ack_unaccounted",
        description="acknowledgements are not counted in the budget",
        unaccounted=frozenset({"ack"}),
        expect_safe=False,
    ),
    Config(
        name="retransmit_unaccounted",
        description="retransmissions are not counted in the budget",
        unaccounted=frozenset({"retransmit"}),
        expect_safe=False,
    ),
    Config(
        name="padding_unaccounted",
        description="responder cells are counted at payload size, not padded cell size",
        unpadded=frozenset(SEND_KINDS),
        expect_safe=False,
    ),
    Config(
        name="repeated_cookie_reply",
        description="more than one cookie reply allowed before verification",
        one_cookie_reply=False,
        expect_safe=False,
    ),
    Config(
        name="handshake_before_cookie",
        description="handshake cells allowed before a valid cookie (budget only)",
        handshake_gate=False,
        expect_safe=False,
    ),
)


def variant(name: str) -> Config:
    for cfg in VARIANTS:
        if cfg.name == name:
            return cfg
    raise KeyError(name)


# --------------------------------------------------------------------------
# Transition system
# --------------------------------------------------------------------------


class State:
    """One copy of the state variables, with a suffix to tell copies apart."""

    def __init__(self, tag: str):
        self.R = z3.Int(f"R_{tag}")
        self.S_wire = z3.Int(f"S_wire_{tag}")
        self.S_acct = z3.Int(f"S_acct_{tag}")
        self.V = z3.Bool(f"V_{tag}")
        self.VT = z3.Bool(f"VT_{tag}")
        self.A = z3.Int(f"A_{tag}")
        self.K = z3.Int(f"K_{tag}")
        self.H = z3.Int(f"H_{tag}")

    def as_dict(self, model: z3.ModelRef) -> Dict[str, object]:
        def val(x):
            v = model.eval(x, model_completion=True)
            return z3.is_true(v) if z3.is_bool(x) else v.as_long()

        return {
            "R": val(self.R),
            "S_wire": val(self.S_wire),
            "S_acct": val(self.S_acct),
            "V": val(self.V),
            "VT": val(self.VT),
            "A": val(self.A),
            "K": val(self.K),
            "H": val(self.H),
        }


class Inputs:
    """Free choices the environment makes at one step."""

    def __init__(self, tag: str):
        self.ev = z3.Int(f"ev_{tag}")
        self.cookie_valid = z3.Bool(f"cookie_valid_{tag}")
        self.d = z3.Int(f"d_{tag}")  # declared reassembly length


class Params:
    """Cell size, allocation limit, payload size: concrete or symbolic."""

    def __init__(self, concrete: bool):
        if concrete:
            self.C: z3.ArithRef = z3.IntVal(CELL_SIZE)
            self.L: z3.ArithRef = z3.IntVal(ALLOC_LIMIT)
            self.P: z3.ArithRef = z3.IntVal(PAYLOAD_BYTES)
            self.constraints: List[z3.BoolRef] = []
        else:
            self.C = z3.Int("C")
            self.L = z3.Int("L")
            self.P = z3.Int("P")
            # Any positive cell size and limit; payload strictly smaller than a cell.
            self.constraints = [self.C > 0, self.L >= 0, self.P >= 0, self.P < self.C]


def init(s: State) -> z3.BoolRef:
    return z3.And(
        s.R == 0,
        s.S_wire == 0,
        s.S_acct == 0,
        z3.Not(s.V),
        z3.Not(s.VT),
        s.A == 0,
        s.K == 0,
        s.H == 0,
    )


def accounted_cost(cfg: Config, p: Params, kind: str) -> z3.ArithRef:
    """What the responder's own counter charges for one cell of this kind."""
    if kind in cfg.unaccounted:
        return z3.IntVal(0)
    if kind in cfg.unpadded:
        return p.P
    return p.C


def step(cfg: Config, p: Params, s: State, t: State, i: Inputs) -> z3.BoolRef:
    """Transition relation s -> t for the inputs i."""
    same_V = t.V == s.V
    same_VT = t.VT == s.VT
    same_A = t.A == s.A
    same_S = z3.And(t.S_wire == s.S_wire, t.S_acct == s.S_acct)
    same_R = t.R == s.R
    same_KH = z3.And(t.K == s.K, t.H == s.H)
    recv = t.R == s.R + p.C  # every received cell is a full cell, padding included

    cases: List[z3.BoolRef] = []

    # recv_cell: plain initiator cell (padding, anything without a cookie).
    cases.append(z3.And(i.ev == 0, recv, same_S, same_V, same_VT, same_A, same_KH))

    # recv_cookie: the cookie is only really valid if the environment says so.
    accepted = i.cookie_valid if cfg.validate_cookie else z3.BoolVal(True)
    cases.append(
        z3.And(
            i.ev == 1,
            recv,
            same_S,
            t.V == z3.Or(s.V, accepted),
            t.VT == z3.Or(s.VT, i.cookie_valid),
            same_A,
            same_KH,
        )
    )

    # recv_fragment: declared length d. Allocate only when every guard passes,
    # otherwise reject and leave the allocation alone (fail closed).
    #
    # Deliberately conservative, compared with SUITE_2.md: each fragment adds
    # its declared length to A again, where the spec counts the declared length
    # once per reassembly state, and a rejected fragment leaves A unchanged
    # where the spec drops the state. Both choices only make A larger, so a
    # bound proved here also holds for the spec's accounting.
    gate = s.V if cfg.cookie_gate else z3.BoolVal(True)
    if cfg.alloc_bound == "bound":
        bound = s.A + i.d <= p.L
    elif cfg.alloc_bound == "loose":
        bound = s.A + i.d <= p.L + p.C
    else:
        bound = z3.BoolVal(True)
    allow = z3.And(i.d >= 0, gate, bound)
    cases.append(
        z3.And(
            i.ev == 2,
            recv,
            same_S,
            same_V,
            same_VT,
            t.A == z3.If(allow, s.A + i.d, s.A),
            same_KH,
        )
    )

    # send_<kind>: the budget guard applies until the source is verified.
    # The wire always carries a full cell, whatever the counter charges.
    for n, kind in enumerate(SEND_KINDS):
        cost = accounted_cost(cfg, p, kind)
        guard = z3.Or(s.V, s.S_acct + cost <= s.R)
        cause = z3.BoolVal(True)
        if cfg.require_cause and kind == "ack":
            cause = s.R > 0
        if cfg.require_cause and kind == "retransmit":
            cause = s.S_wire > 0
        # Spec gates, judged by the responder's own view V (it cannot see VT).
        if cfg.one_cookie_reply and kind == "cookie_reply":
            guard = z3.And(guard, z3.Or(s.V, s.K < 1))
        if cfg.handshake_gate and kind == "handshake":
            guard = z3.And(guard, s.V)
        unverified = z3.Not(s.VT)
        t_K = t.K == (z3.If(unverified, s.K + 1, s.K) if kind == "cookie_reply" else s.K)
        t_H = t.H == (z3.If(unverified, s.H + 1, s.H) if kind == "handshake" else s.H)
        cases.append(
            z3.And(
                i.ev == 3 + n,
                guard,
                cause,
                same_R,
                same_V,
                same_VT,
                same_A,
                t.S_wire == s.S_wire + p.C,
                t.S_acct == s.S_acct + cost,
                t_K,
                t_H,
            )
        )

    return z3.Or(*cases)


# --------------------------------------------------------------------------
# Properties
# --------------------------------------------------------------------------

PROPERTIES = {
    "P1_cookie_gate": lambda s, p: z3.Implies(s.A > 0, s.VT),
    "P2_amplification": lambda s, p: z3.Implies(z3.Not(s.VT), s.S_wire <= s.R),
    "P3_alloc_bound": lambda s, p: z3.And(s.A >= 0, s.A <= p.L),
    "P4_one_cookie_reply": lambda s, p: z3.Implies(z3.Not(s.VT), s.K <= 1),
    "P5_handshake_gate": lambda s, p: s.H == 0,
}

ALL_PROPERTIES: Tuple[str, ...] = tuple(PROPERTIES)
# Step 3 of SUITE_2.md read loosely: handshake cells may go out before the
# cookie as long as the budget covers them. Everything except P5 must hold.
LOOSE_READING_PROPERTIES: Tuple[str, ...] = tuple(n for n in PROPERTIES if n != "P5_handshake_gate")


def safe(s: State, p: Params, props: Tuple[str, ...] = ALL_PROPERTIES) -> z3.BoolRef:
    return z3.And(*[PROPERTIES[n](s, p) for n in props])


def invariant(s: State, p: Params, props: Tuple[str, ...] = ALL_PROPERTIES) -> z3.BoolRef:
    """Inductive invariant for the guarded configuration.

    P1-P3 alone are not inductive: the budget check uses the responder's own
    counter, so the proof also needs the counter to match the wire, and the
    verified flag to match the ground truth.
    """
    return z3.And(
        safe(s, p, props),
        s.R >= 0,
        s.S_wire >= 0,
        s.S_acct == s.S_wire,
        z3.Implies(s.V, s.VT),
        s.K >= 0,
        s.H >= 0,
    )


def property_values(model: z3.ModelRef, s: State, p: Params) -> Dict[str, bool]:
    return {
        name: z3.is_true(model.eval(f(s, p), model_completion=True))
        for name, f in PROPERTIES.items()
    }


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------


@dataclass
class ProofResult:
    config: str
    mode: str  # "concrete" or "symbolic"
    base_case: str  # "unsat" when init implies the invariant
    inductive_step: str  # "unsat" when the invariant is preserved
    proved: bool


@dataclass
class Counterexample:
    config: str
    depth: int
    violated: List[str]
    trace: List[Dict[str, object]] = field(default_factory=list)


@dataclass
class BmcResult:
    config: str
    max_depth: int
    status: str  # "unsat" (no violation up to max_depth) or "sat"
    counterexample: Optional[Counterexample] = None


def _solver() -> z3.Solver:
    s = z3.Solver()
    s.set("timeout", 60000)
    return s


def prove_by_induction(
    cfg: Config, concrete: bool = True, props: Tuple[str, ...] = ALL_PROPERTIES
) -> ProofResult:
    """Prove the properties for every step: init => Inv and Inv & step => Inv'."""
    p = Params(concrete)
    s0, s1 = State("s"), State("t")
    i = Inputs("i")

    base = _solver()
    base.add(*p.constraints, init(s0), z3.Not(invariant(s0, p, props)))
    base_res = base.check()

    ind = _solver()
    ind.add(
        *p.constraints,
        invariant(s0, p, props),
        step(cfg, p, s0, s1, i),
        z3.Not(invariant(s1, p, props)),
    )
    ind_res = ind.check()

    return ProofResult(
        config=cfg.name,
        mode="concrete" if concrete else "symbolic",
        base_case=str(base_res),
        inductive_step=str(ind_res),
        proved=(base_res == z3.unsat and ind_res == z3.unsat),
    )


def bounded_check(cfg: Config, max_depth: int = 6) -> BmcResult:
    """Search for a property violation reachable from init within max_depth steps.

    Depth is increased one step at a time, so a counterexample is a shortest one.
    """
    p = Params(True)
    states = [State(f"{k}") for k in range(max_depth + 1)]
    inputs = [Inputs(f"{k}") for k in range(max_depth)]

    solver = _solver()
    solver.add(init(states[0]))
    for k in range(max_depth):
        solver.add(step(cfg, p, states[k], states[k + 1], inputs[k]))

    for depth in range(max_depth + 1):
        solver.push()
        solver.add(z3.Not(safe(states[depth], p)))
        res = solver.check()
        if res == z3.sat:
            m = solver.model()
            trace = []
            for k in range(depth + 1):
                entry: Dict[str, object] = {"step": k, "state": states[k].as_dict(m)}
                if k > 0:
                    ev = m.eval(inputs[k - 1].ev, model_completion=True).as_long()
                    entry["event"] = EVENTS[ev]
                    if EVENTS[ev] == "recv_cookie":
                        entry["cookie_valid"] = z3.is_true(
                            m.eval(inputs[k - 1].cookie_valid, model_completion=True)
                        )
                    if EVENTS[ev] == "recv_fragment":
                        entry["declared_length"] = m.eval(
                            inputs[k - 1].d, model_completion=True
                        ).as_long()
                trace.append(entry)
            violated = [
                n for n, ok in property_values(m, states[depth], p).items() if not ok
            ]
            solver.pop()
            return BmcResult(
                cfg.name, max_depth, "sat", Counterexample(cfg.name, depth, violated, trace)
            )
        solver.pop()
        if res != z3.unsat:
            return BmcResult(cfg.name, max_depth, str(res))
    return BmcResult(cfg.name, max_depth, "unsat")


def format_counterexample(cex: Counterexample) -> str:
    lines = [f"  violates {', '.join(cex.violated)} after {cex.depth} step(s):"]
    for e in cex.trace:
        st = e["state"]
        what = e.get("event", "init")
        extra = ""
        if "cookie_valid" in e:
            extra = f" (cookie_valid={e['cookie_valid']})"
        if "declared_length" in e:
            extra = f" (declared_length={e['declared_length']})"
        label = f"{what}{extra}"
        lines.append(
            f"    {e['step']}: {label:<40} R={st['R']:<5} S_wire={st['S_wire']:<5} "
            f"S_acct={st['S_acct']:<5} V={st['V']!s:<5} VT={st['VT']!s:<5} A={st['A']:<5}"
            f" K={st['K']} H={st['H']}"
        )
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------


def run_all(max_depth: int) -> Dict[str, object]:
    report: Dict[str, object] = {
        "solver": f"z3 {z3.get_version_string()}",
        "cell_size": CELL_SIZE,
        "alloc_limit": ALLOC_LIMIT,
        "payload_bytes": PAYLOAD_BYTES,
        "bmc_depth": max_depth,
        "models": [],
    }
    ok = True
    for cfg in VARIANTS:
        entry: Dict[str, object] = {"name": cfg.name, "description": cfg.description}
        bmc = bounded_check(cfg, max_depth)
        entry["bmc"] = {
            "status": bmc.status,
            "counterexample": bmc.counterexample.__dict__ if bmc.counterexample else None,
        }
        if cfg.expect_safe:
            entry["induction"] = {
                m: prove_by_induction(cfg, concrete=(m == "concrete")).__dict__
                for m in ("concrete", "symbolic")
            }
            verdict = (
                bmc.status == "unsat"
                and all(r["proved"] for r in entry["induction"].values())  # type: ignore[union-attr]
            )
        else:
            verdict = bmc.status == "sat"
        entry["as_expected"] = verdict
        ok = ok and verdict
        report["models"].append(entry)  # type: ignore[union-attr]
    report["all_as_expected"] = ok
    return report


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--depth", type=int, default=6, help="BMC depth (default 6)")
    ap.add_argument("--json", action="store_true", help="print machine-readable evidence")
    args = ap.parse_args(argv)

    report = run_all(args.depth)
    if args.json:
        json.dump(report, sys.stdout, indent=2)
        print()
        return 0 if report["all_as_expected"] else 1

    print(f"solver: {report['solver']}   cell={CELL_SIZE}  alloc_limit={ALLOC_LIMIT}")
    for entry in report["models"]:  # type: ignore[union-attr]
        print(f"\n[{entry['name']}] {entry['description']}")
        if "induction" in entry:
            for mode, r in entry["induction"].items():
                print(
                    f"  induction ({mode}): base={r['base_case']} step={r['inductive_step']}"
                    f" -> {'PROVED' if r['proved'] else 'NOT PROVED'}"
                )
            print(f"  bounded search to depth {args.depth}: {entry['bmc']['status']} (no violation)")
        else:
            cex = entry["bmc"]["counterexample"]
            if cex is None:
                print(f"  bounded search to depth {args.depth}: {entry['bmc']['status']} -> NO COUNTEREXAMPLE")
            else:
                print("  COUNTEREXAMPLE")
                print(format_counterexample(Counterexample(**cex)))
    print(f"\nall verdicts as expected: {report['all_as_expected']}")
    return 0 if report["all_as_expected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
