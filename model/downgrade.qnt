// -*- mode: Bluespec; -*-
// SPDX-License-Identifier: Apache-2.0
//
// mesh: version and suite downgrade during the handshake.
//
// Sources (line numbers at commit 4bb6dd7, see model/README.md):
//   WF:10   "The version byte selects a whole parameter set. There is no
//            per-parameter negotiation anywhere."
//   WF:11   plaintext header fields are associated data of the sealed payload
//   WF:21   version 1: "One fixed suite, no negotiation"
//   WF:56   the initiator gives up after N tries and reports unreachable
//   S2:13-14 version 1 is the internal test suite, version 2 the first public
//            suite. This is the only order between suites the spec defines.
//   S2:16   "Unknown versions, patterns, and capabilities fail closed. A peer
//            must never silently remove the post-quantum component or fall
//            back to version 1."
//   S2:17   suite name, version, pattern and parameter set are bound into the
//            Noise prologue or pattern identity and into the transcript
//   S2:145  "reject mismatched pattern names, suite identifiers, and
//            downgrade attempts"
//   TM:38   "Nodes stay silent to unauthenticated packets" (one reply to an
//            initiation is allowed)
//   ADR 0003 L29: the version byte is the only switch; no negotiation, no
//            silent fallback
//
// Discussion #13 (not in any spec document yet) proposes, for versions after
// 1, that both supported-version lists are bound into the transcript, that
// each side checks the version in use is the highest common one, that a peer
// may retry a lower version on timeout bounded by a local min_version, and
// that no mismatch hint is ever sent. The LISTS instances model that rule.
//
// Actors. One honest initiator I and one honest responder R, each with a set
// of supported versions chosen at init from {1}, {2}, {1,2}. Version 3 stands
// for any version neither side supports. The network attacker drops cells,
// rewrites the version byte of any cell it delivers (the header is plaintext,
// WF:27), and injects unauthenticated version hints to I. Loss and timeouts
// are the nondeterministic `giveUp` step.
//
// Handshake. Three flights in the shape of Noise XX: init (I to R), resp
// (R to I), fin (I to R). XX is the worst case: message 1 carries no key, so
// WF:11 cannot authenticate its header, and R learns I's list only in fin.
// IK (a key in message 1) and the suite 2 cookie round trip are not modelled.
//
// Crypto is a label check. Each side runs the parameter set named by the
// version byte it acts on and, when BIND holds, puts that version into its
// transcript (S2:17). A flight is accepted only if the sender's transcript
// version `tv` equals the receiver's version, so a rewritten byte makes the
// two transcripts differ and the next authenticated flight fails. The
// attacker cannot change `tv` or the bound lists. With BIND = false the
// version is not an input to the transcript at all. That variant is
// meaningful only under this abstraction: real v1 and v2 messages differ in
// structure and in key schedule, and WF:11 would authenticate the header of
// every keyed flight, so either of those would also stop the rewrite.
//
// Author: d3vn0mi
module downgrade {

  const MAX_ATT: int       // exploration bound on handshake attempts
  const MIN_V: int         // initiator's local min_version (discussion #13)

  // guards and mechanisms (spec instance: BIND, DROP_UNKNOWN true; the rest
  // false)
  const BIND: bool          // S2:17 version bound into the transcript
  const DROP_UNKNOWN: bool  // S2:16, TM:38 unknown version dropped silently
  const RETRY_LOWER: bool   // after giving up, retry at a lower version
                            // (forbidden by S2:16 for version 1;
                            // discussion #13 for later versions)
  const ACT_ON_HINT: bool   // I restarts at a version named by an
                            // unauthenticated hint
  const LISTS: bool         // discussion #13: both lists bound in transcript
  const LIST_CHECK: bool    // discussion #13: version in use must be the
                            // highest common one, else abort
  const LOW_HAS_LISTS: bool // version 1 also carries lists. false = wire
                            // version 1 as frozen (WF:21, discussion #13
                            // "v1 stays as it is"); true = read 1 < 2 as any
                            // two later versions

  pure val VERSIONS = Set(1, 2, 3)
  pure val CONFIGS = Set(Set(1), Set(2), Set(1, 2))

  // tv: the version the sender put into its transcript (-1: none)
  // hint: the version list of a hint cell
  type Cell = { kind: str, hdr: int, tv: int, att: int, hint: Set[int] }
  type Sess = { att: int, v: int }

  var si: Set[int]          // versions I supports
  var sr: Set[int]          // versions R supports
  var iAtt: int             // I's current attempt
  var iVer: int             // version of I's current attempt
  var iPhase: str           // "wait" | "done" | "failed"
  var iSess: Set[Sess]      // sessions I completed
  var rState: Set[Sess]     // R's handshake states
  var rSess: Set[Sess]      // sessions R completed
  var net: Set[Cell]
  var rUnknownOut: int      // ghost: state or replies caused by an unknown version
  var lastAction: str

  pure def maxOf(s: Set[int]): int = s.fold(-1, (a, b) => if (b > a) b else a)
  def best: int = maxOf(si.intersect(sr))
  def listsAt(v: int): bool = LISTS and (v == 2 or LOW_HAS_LISTS)
  def transcriptOk(tv: int, v: int): bool = not(BIND) or tv == v
  // discussion #13 check, using the true lists (bound, so not forgeable)
  def listOk(v: int): bool = not(listsAt(v) and LIST_CHECK) or v == best

  pure def initCell(v: int, a: int): Cell =
    { kind: "init", hdr: v, tv: v, att: a, hint: Set() }

  action init = all {
    nondet a = CONFIGS.oneOf()
    nondet b = CONFIGS.oneOf()
    all {
      si' = a, sr' = b,
      iAtt' = 0, iVer' = maxOf(a), iPhase' = "wait",
      net' = Set(initCell(maxOf(a), 0)),
    },
    iSess' = Set(), rState' = Set(), rSess' = Set(),
    rUnknownOut' = 0, lastAction' = "init",
  }

  // ------------------------------------------------------------ responder
  action rInit(c: Cell, h: int): bool =
    if (not(sr.contains(h))) {
      if (DROP_UNKNOWN)
        all { net' = net.exclude(Set(c)), rUnknownOut' = rUnknownOut,
              lastAction' = "rDropUnknown" }
      else
        // weakened: answer with the supported list (the hint dropped in #13)
        all { net' = net.exclude(Set(c)).union(Set(
                { kind: "hint", hdr: h, tv: -1, att: c.att, hint: sr })),
              rUnknownOut' = rUnknownOut + 1,
              lastAction' = "rAnswerUnknown" }
    } else all {
      net' = net.exclude(Set(c)).union(Set(
        { kind: "resp", hdr: h, tv: if (BIND) h else -1, att: c.att, hint: Set() })),
      rUnknownOut' = rUnknownOut, lastAction' = "rInit",
    }

  action rFin(c: Cell, h: int): bool = {
    val ok = rState.exists(st => st.att == c.att and st.v == h)
             and transcriptOk(c.tv, h)
    all {
      net' = net.exclude(Set(c)), rUnknownOut' = rUnknownOut,
      if (ok and listOk(h))
        all { rSess' = rSess.union(Set({ att: c.att, v: h })),
              lastAction' = "rFinOk" }
      else
        all { rSess' = rSess,
              lastAction' = if (ok) "rListAbort" else "rFinDropped" },
    }
  }

  // ------------------------------------------------------------ initiator
  action iResp(c: Cell, h: int): bool = {
    val ok = iPhase == "wait" and c.att == iAtt and h == iVer
             and transcriptOk(c.tv, iVer)
    if (ok and listOk(iVer)) all {
      iPhase' = "done", iSess' = iSess.union(Set({ att: iAtt, v: iVer })),
      net' = net.exclude(Set(c)).union(Set(
        { kind: "fin", hdr: iVer, tv: if (BIND) iVer else -1, att: iAtt, hint: Set() })),
      lastAction' = "iRespOk",
    } else if (ok) all {
      iPhase' = "failed", iSess' = iSess, net' = net.exclude(Set(c)),
      lastAction' = "iListAbort",
    } else all {
      iPhase' = iPhase, iSess' = iSess, net' = net.exclude(Set(c)),
      lastAction' = "iRespDropped",
    }
  }

  // An unauthenticated hint naming versions h. The spec defines no hint, so
  // the guarded initiator ignores it.
  action iHint(h: Set[int], c: Set[Cell]): bool = {
    val cand = si.intersect(h).filter(u => u < iVer)
    if (ACT_ON_HINT and iPhase == "wait" and cand != Set() and iAtt < MAX_ATT) all {
      iAtt' = iAtt + 1, iVer' = maxOf(cand), iPhase' = "wait",
      net' = net.exclude(c).union(Set(initCell(maxOf(cand), iAtt + 1))),
      lastAction' = "iActOnHint",
    } else all {
      iAtt' = iAtt, iVer' = iVer, iPhase' = iPhase, net' = net.exclude(c),
      lastAction' = "iIgnoreHint",
    }
  }

  // WF:56: after N tries the initiator gives up and reports unreachable.
  action giveUp = all {
    iPhase == "wait", iPhase' = "failed",
    iAtt' = iAtt, iVer' = iVer, iSess' = iSess, net' = net,
    rState' = rState, rSess' = rSess, rUnknownOut' = rUnknownOut,
    lastAction' = "giveUp",
  }

  // A new attempt. Guarded: same version (S2:16, no fallback). RETRY_LOWER:
  // the highest supported version below the last one, not below MIN_V.
  action retry = {
    val lower = si.filter(u => u < iVer and u >= MIN_V)
    val v = if (RETRY_LOWER and lower != Set()) maxOf(lower) else iVer
    all {
      iPhase == "failed", iAtt < MAX_ATT,
      iAtt' = iAtt + 1, iVer' = v, iPhase' = "wait", iSess' = iSess,
      net' = net.union(Set(initCell(v, iAtt + 1))),
      rState' = rState, rSess' = rSess, rUnknownOut' = rUnknownOut,
      lastAction' = if (v < iVer) "retryLower" else "retry",
    }
  }

  // Deliver c, after the attacker has set its version byte to h (h may equal
  // c.hdr: no rewrite).
  action deliver(c: Cell, h: int): bool = any {
    all { c.kind == "init",
          rInit(c, h),
          rState' = if (sr.contains(h)) rState.union(Set({ att: c.att, v: h }))
                    else rState,
          rSess' = rSess, iAtt' = iAtt, iVer' = iVer,
          iPhase' = iPhase, iSess' = iSess },
    all { c.kind == "fin",
          rFin(c, h),
          rState' = rState, iAtt' = iAtt, iVer' = iVer, iPhase' = iPhase,
          iSess' = iSess },
    all { c.kind == "resp",
          iResp(c, h),
          rState' = rState, rSess' = rSess, iAtt' = iAtt, iVer' = iVer,
          rUnknownOut' = rUnknownOut },
    all { c.kind == "hint",
          iHint(c.hint, Set(c)),
          rState' = rState, rSess' = rSess, iSess' = iSess,
          rUnknownOut' = rUnknownOut },
  }

  action drop(c: Cell): bool = all {
    net' = net.exclude(Set(c)),
    iAtt' = iAtt, iVer' = iVer, iPhase' = iPhase, iSess' = iSess,
    rState' = rState, rSess' = rSess, rUnknownOut' = rUnknownOut,
    lastAction' = "drop",
  }

  // The attacker injects a hint naming versions h.
  action advHint(h: Set[int]): bool = all {
    iHint(h, Set()),
    iSess' = iSess, rState' = rState, rSess' = rSess,
    rUnknownOut' = rUnknownOut,
  }

  action step = all {
    si' = si, sr' = sr,
    any {
      all { net != Set(), nondet c = net.oneOf() nondet h = VERSIONS.oneOf()
            deliver(c, h) },
      all { net != Set(), nondet c = net.oneOf() drop(c) },
      giveUp,
      retry,
      { nondet h = CONFIGS.oneOf() advHint(h) },
    },
  }

  // ------------------------------------------------------------ properties
  // D1. Every session either side completes runs at the highest version both
  //     support. "Weaker" is defined only as 1 < 2 (S2:13-14).
  val propNoDowngrade =
    iSess.union(rSess).forall(s => si.intersect(sr) != Set() and s.v == best)

  // D2. Both ends of one attempt complete at the same version (S2:17).
  val invAgree = iSess.forall(a => rSess.forall(b => a.att == b.att implies a.v == b.v))

  // D3. A cell with a version R does not support creates no state and gets no
  //     reply (S2:16, TM:38).
  val invUnknownSilent =
    rUnknownOut == 0 and rState.forall(st => sr.contains(st.v))

  // ------------------------------------------------ non-vacuity observations
  observation obsV2Session = rSess.exists(s => s.v == 2) and iSess.exists(s => s.v == 2)
  observation obsV1Session = rSess.exists(s => s.v == 1) and iSess.exists(s => s.v == 1)
  observation obsBothSupport12 = si == Set(1, 2) and sr == Set(1, 2) and iSess != Set()
  observation obsUnknownDropped = lastAction == "rDropUnknown"
  observation obsRespDropped = lastAction == "iRespDropped"
  observation obsFinDropped = lastAction == "rFinDropped"
  observation obsHintIgnored = lastAction == "iIgnoreHint"
  observation obsRetry = lastAction == "retry" or lastAction == "retryLower"
  observation obsRetryLower = lastAction == "retryLower"
  observation obsListAbort = lastAction == "iListAbort" or lastAction == "rListAbort"
}

// ======================================================================
// Instances.
// ======================================================================

// The spec as written: version bound in the transcript, unknown versions
// dropped silently, no retry at a lower version, hints ignored, no lists
// (wire version 1 has none, WF:21).
module downgrade_spec {
  import downgrade(MAX_ATT = 3, MIN_V = 1,
                   BIND = true, DROP_UNKNOWN = true, RETRY_LOWER = false,
                   ACT_ON_HINT = false, LISTS = false, LIST_CHECK = false,
                   LOW_HAS_LISTS = false).*
}

// Discussion #13 for versions after 1: bound lists, highest-common check,
// retry downward on timeout bounded by MIN_V. Both versions carry lists, so
// read 1 < 2 as any two later versions.
module downgrade_lists {
  import downgrade(MAX_ATT = 3, MIN_V = 1,
                   BIND = true, DROP_UNKNOWN = true, RETRY_LOWER = true,
                   ACT_ON_HINT = false, LISTS = true, LIST_CHECK = true,
                   LOW_HAS_LISTS = true).*
}

// Finding D1: the discussion #13 rule applied to wire versions 1 and 2 as
// they are. Version 1 carries no list, so the highest-common check never runs
// on a version 1 handshake. Target: propNoDowngrade.
module downgrade_lists_v1 {
  import downgrade(MAX_ATT = 3, MIN_V = 1,
                   BIND = true, DROP_UNKNOWN = true, RETRY_LOWER = true,
                   ACT_ON_HINT = false, LISTS = true, LIST_CHECK = true,
                   LOW_HAS_LISTS = false).*
}

// Proposed fix for D1: the same rule with min_version = 2, so a node that
// supports version 2 never retries down to version 1. Expected:
// propNoDowngrade holds.
module downgrade_lists_v1_fix {
  import downgrade(MAX_ATT = 3, MIN_V = 2,
                   BIND = true, DROP_UNKNOWN = true, RETRY_LOWER = true,
                   ACT_ON_HINT = false, LISTS = true, LIST_CHECK = true,
                   LOW_HAS_LISTS = false).*
}

// ---------------------------------------------------------------
// Weakened variants: each drops one guard of its guarded instance.
// ---------------------------------------------------------------

// Version not bound in the transcript (S2:17 removed). Target: invAgree.
module downgrade_w_unbound {
  import downgrade(MAX_ATT = 3, MIN_V = 1,
                   BIND = false, DROP_UNKNOWN = true, RETRY_LOWER = false,
                   ACT_ON_HINT = false, LISTS = false, LIST_CHECK = false,
                   LOW_HAS_LISTS = false).*
}

// Retry at a lower version after giving up (S2:16 removed). Target:
// propNoDowngrade.
module downgrade_w_fallback {
  import downgrade(MAX_ATT = 3, MIN_V = 1,
                   BIND = true, DROP_UNKNOWN = true, RETRY_LOWER = true,
                   ACT_ON_HINT = false, LISTS = false, LIST_CHECK = false,
                   LOW_HAS_LISTS = false).*
}

// I acts on an unauthenticated version hint. Target: propNoDowngrade.
module downgrade_w_actOnHint {
  import downgrade(MAX_ATT = 3, MIN_V = 1,
                   BIND = true, DROP_UNKNOWN = true, RETRY_LOWER = false,
                   ACT_ON_HINT = true, LISTS = false, LIST_CHECK = false,
                   LOW_HAS_LISTS = false).*
}

// R answers an unknown version with its supported list (S2:16, TM:38
// removed). Target: invUnknownSilent.
module downgrade_w_unknownAnswered {
  import downgrade(MAX_ATT = 3, MIN_V = 1,
                   BIND = true, DROP_UNKNOWN = false, RETRY_LOWER = false,
                   ACT_ON_HINT = false, LISTS = false, LIST_CHECK = false,
                   LOW_HAS_LISTS = false).*
}

// Lists bound but the highest-common check skipped. Target: propNoDowngrade.
module downgrade_w_listsUnchecked {
  import downgrade(MAX_ATT = 3, MIN_V = 1,
                   BIND = true, DROP_UNKNOWN = true, RETRY_LOWER = true,
                   ACT_ON_HINT = false, LISTS = true, LIST_CHECK = false,
                   LOW_HAS_LISTS = true).*
}

// Twin: with lists checked, acting on a forged hint is harmless (the retry
// carries both lists, discussion #13). Expected: propNoDowngrade holds.
module downgrade_ws_listsActOnHint {
  import downgrade(MAX_ATT = 3, MIN_V = 1,
                   BIND = true, DROP_UNKNOWN = true, RETRY_LOWER = true,
                   ACT_ON_HINT = true, LISTS = true, LIST_CHECK = true,
                   LOW_HAS_LISTS = true).*
}
