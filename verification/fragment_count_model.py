#!/usr/bin/env python3
"""Candidate follow-up to Mesh PR #24: fragment count only.
Place beside the original verification/handshake_model.py. Uses stock z3-solver.
The original A is a conservative byte-accounting upper bound, not live memory.
The abstract fragment_valid flag does not prove index/duplicate validation.
"""
from __future__ import annotations
from types import SimpleNamespace
import hashlib
import json
from pathlib import Path
import z3
import handshake_model as hm

UPSTREAM_HEAD = 'eb99c807976ebb70aa426786df7512f993b9e771'
UPSTREAM_BLOB = '926c3f55ec4808df519981d94b3e35cb220c839b'

class State(hm.State):
    def __init__(self, tag):
        super().__init__(tag)
        self.F = z3.Int(f'F_{tag}')  # accepted count for current state
        self.D = z3.Int(f'D_{tag}')  # declared count; zero means inactive

class Inputs(hm.Inputs):
    def __init__(self, tag):
        super().__init__(tag)
        self.n = z3.Int(f'n_{tag}')
        self.fragment_valid = z3.Bool(f'fragment_valid_{tag}')

class Params(hm.Params):
    def __init__(self, concrete=False):
        super().__init__(concrete)
        self.M = z3.Int('M')  # fixed positive cap, not a protocol proposal
        self.constraints += [self.M > 0]

def fragment_bound(s, p):
    return z3.And(s.F >= 0, s.F <= s.D, s.D <= p.M,
                  z3.Implies(s.D > 0, z3.And(s.F > 0, s.VT)))

def invariant(s, p):
    return z3.And(hm.invariant(s, p), fragment_bound(s, p))

def init(s):
    return z3.And(hm.init(s), s.F == 0, s.D == 0)

def step(p, s, t, i, mutation='guarded'):
    """Reuse PR #24's actual guarded step; only add fragment count handling.
    A rejected fragment projects to recv_cell, retaining full wire accounting
    and no new allocation. Reset count state on rejection. Keep upstream A's
    conservative upper bound (even on rejection); no memory-release proof.
    """
    if mutation not in ('guarded','no_decl_cap','no_count_guard','off_by_one'):
        raise ValueError(mutation)
    first = s.D == 0
    declared_ok = z3.And(i.n > 0, i.n <= p.M) if mutation != 'no_decl_cap' else i.n > 0
    room = (s.F < s.D) if mutation == 'guarded' or mutation == 'no_decl_cap' else (
        s.F <= s.D if mutation == 'off_by_one' else z3.BoolVal(True))
    count_ok = z3.If(first, declared_ok, z3.And(i.n == s.D, room))
    # Match the existing guarded recv_fragment byte/cookie checks exactly.
    allowed = z3.And(i.fragment_valid, s.V, i.d >= 0, s.A + i.d <= p.L, count_ok)
    is_fragment = i.ev == 2
    rejected = z3.And(is_fragment, z3.Not(allowed))
    upstream_input = SimpleNamespace(ev=z3.If(rejected, z3.IntVal(0), i.ev),
                                     cookie_valid=i.cookie_valid, d=i.d)
    return z3.And(hm.step(hm.GUARDED, p, s, t, upstream_input),
                  t.F == z3.If(is_fragment, z3.If(allowed, s.F + 1, z3.IntVal(0)), s.F),
                  t.D == z3.If(is_fragment, z3.If(allowed, z3.If(first, i.n, s.D), z3.IntVal(0)), s.D))

def run():
    results=[]
    def check(name, constraints, expected):
        solver=z3.Solver();solver.set('timeout',10000);solver.add(*constraints)
        actual=str(solver.check());results.append(dict(name=name,expected=expected,actual=actual,passed=actual==expected))
    for concrete in (False, True):
        mode='concrete_cells' if concrete else 'symbolic_cells'
        p=Params(concrete);s=State('s');t=State('t');i=Inputs('i')
        T=step(p,s,t,i);base=p.constraints
        check(mode+'_base',base+[init(s),z3.Not(invariant(s,p))],'unsat')
        check(mode+'_step',base+[invariant(s,p),T,z3.Not(invariant(t,p))],'unsat')
    p=Params();s=State('a');t=State('b');i=Inputs('a')
    T=step(p,s,t,i);pre=p.constraints+[invariant(s,p),T];frag=[i.ev==2,i.fragment_valid,s.V,i.d==1,s.A+1<=p.L]
    reset=z3.And(t.F==0,t.D==0,t.A==s.A)
    check('valid_first_at_cap',pre+frag+[s.D==0,i.n==p.M,t.F==1,t.D==p.M],'sat')
    check('over_cap_rejected_no_new_allocation',pre+frag+[s.D==0,i.n>p.M,z3.Not(reset)],'unsat')
    check('nonpositive_count_rejected',pre+frag+[s.D==0,i.n<=0,z3.Not(reset)],'unsat')
    check('last_fragment_accepted',pre+frag+[s.D>1,s.F==s.D-1,i.n==s.D,t.F==s.D,t.D==s.D],'sat')
    check('extra_fragment_rejected',pre+frag+[s.D>0,s.F==s.D,i.n==s.D,z3.Not(reset)],'unsat')
    check('changed_declaration_rejected',pre+frag+[s.D>0,i.n!=s.D,z3.Not(reset)],'unsat')
    check('invalid_fragment_rejected',pre+[i.ev==2,z3.Not(i.fragment_valid),z3.Not(reset)],'unsat')
    check('unverified_rejected',pre+[i.ev==2,z3.Not(s.V),z3.Not(reset)],'unsat')
    check('byte_bound_rejection_preserves_accounting',pre+[i.ev==2,s.A+i.d>p.L,z3.Not(reset)],'unsat')
    check('non_fragment_preserves_counts',pre+[i.ev!=2,z3.Or(t.F!=s.F,t.D!=s.D)],'unsat')
    # Reachable tests, not only arbitrary inductive states. Valid cookie first;
    # then one or two abstract valid fragments. M=1 and d=1 are synthetic
    # test values, not proposed protocol constants.
    for variant,expected in [('guarded','unsat'),('no_decl_cap','sat'),('no_count_guard','sat'),('off_by_one','sat')]:
        p=Params(True);ss=[State(f'r{k}') for k in range(4)];ii=[Inputs(f'r{k}') for k in range(3)]
        path=p.constraints+[p.M==1,init(ss[0]),ii[0].ev==1,ii[0].cookie_valid]
        path += [step(p,ss[k],ss[k+1],ii[k],variant) for k in range(3)]
        for k in (1,2):path += [ii[k].ev==2,ii[k].fragment_valid,ii[k].d==1,ii[k].n==(2 if variant=='no_decl_cap' else 1)]
        check('reachable_'+variant,path+[z3.Not(fragment_bound(ss[-1],p))],expected)
    # A complete guarded trace is reachable; the proof is not vacuous.
    p=Params(True);ss=[State(f'v{k}') for k in range(3)];ii=[Inputs(f'v{k}') for k in range(2)]
    path=p.constraints+[p.M==1,init(ss[0]),ii[0].ev==1,ii[0].cookie_valid,ii[1].ev==2,ii[1].fragment_valid,ii[1].n==1,ii[1].d==1]
    path += [step(p,ss[k],ss[k+1],ii[k]) for k in range(2)]
    check('reachable_guarded_completion',path+[ss[-1].F==1,ss[-1].D==1,ss[-1].A==1],'sat')
    native_bridge=getattr(z3, 'LOCAL_SMTLIB_BRIDGE', False)
    report=dict(solver_interface='local_native_smtlib_bridge' if native_bridge else 'stock_z3py', upstream_runtime_scope='verified core excerpts (lines 136-178 and 266-475), constants reconstructed from source' if native_bridge else 'imported upstream module; compare its file hash independently', original_full_regression='NOT_RUN', upstream_head=UPSTREAM_HEAD,upstream_blob=UPSTREAM_BLOB,solver=z3.get_version_string(),source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),upstream_runtime_sha256=hashlib.sha256(Path(hm.__file__).read_bytes()).hexdigest(),checks=results,passed=sum(x['passed'] for x in results),total=len(results))
    print(json.dumps(report,indent=2));return 0 if all(x['passed'] for x in results) else 1

if __name__=='__main__':raise SystemExit(run())
