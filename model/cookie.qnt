// -*- mode: Bluespec; -*-
// SPDX-License-Identifier: Apache-2.0
//
// mesh suite 2: cookie gate, anti-amplification budget and bounded
// reassembly for the multi-cell handshake.
//
// Source: SUITE_2.md section 4, "Fragmentation and reassembly" (S2:81-87)
// and "Cookie and amplification budget" (S2:89-104), plus WIRE_FORMAT.md
// L9 and L43 (every cell is 1200 bytes; a responder never sends more bytes
// than it received). Line numbers refer to the commit named in
// model/README.md.
//
// Both readings of issue #28 are covered by the STRICT constant:
//   STRICT = true : before a valid cookie the responder sends at most one
//                   cookie cell per initiation and nothing else (S2:94-95).
//                   This is the reading selected for the spec.
//   STRICT = false: before a valid cookie the responder may also send
//                   handshake cells, acks and retransmissions, limited only
//                   by the byte budget (S2:96, 98).
//
// Complements the Z3 model of PR #24 (one source, no time). This model adds
// several sources (attacker-owned, spoofed victim, honest initiator), time,
// cookie lifetime and endpoint binding, replayed and forged cookies, the
// fragment-count, concurrent-state and lifetime caps, a lossy return path
// for cookies, and the per-source state that S2:98 implies.
//
// Every cell costs CELL = 1200 bytes on the wire whatever it carries, so the
// byte budget is exact when counted in cells; bytes are kept for readability.
//
// Author: d3vn0mi
module cookie {

  const CELL: int         // 1200, WIRE_FORMAT.md L9
  const FRAG: int         // 1172 bytes of sealed payload per cell, S2:79
  const MAX_BYTES: int    // per-state reassembly cap (open, S2:160)
  const MAX_FRAGS: int    // per-state fragment-count cap (open, S2:160)
  const MAX_STATES: int   // concurrent reassembly states, global (open, S2:160)
  const LIFETIME: int     // reassembly state lifetime in ticks (open)
  const COOKIE_LIFE: int  // cookie lifetime in ticks (open, S2:104)
  const RESP_FLIGHT: int  // cells in the responder's handshake flight
  const MAX_TIME: int     // exploration bound
  const MAX_IN: int       // exploration bound on cells received per source

  // reading of issue #28 and scope of "at most one cookie cell" (S2:94)
  const STRICT: bool
  const PER_SOURCE_COOKIE: bool   // true: one cookie per source (PR #24 P4)
                                  // false: one cookie per initiation

  // guards (true = as spec)
  const ALLOC_AFTER_COOKIE: bool  // S2:91, 95
  const COUNT_COOKIE: bool        // S2:96 cookie replies count
  const COUNT_ACK: bool           // S2:96 acknowledgements count
  const COUNT_RETRANS: bool       // S2:96 retransmissions count
  const CHECK_DECLARED: bool      // S2:84 declared length checked before allocation
  const FRAG_CAP: bool            // S2:84-85 fragment-count limit
  const CONC_CAP: bool            // S2:84 concurrent-state limit
  const EXPIRE: bool              // S2:84, 86 lifetime / expiry
  const COOKIE_BOUND: bool        // S2:102 cookie MAC covers the source endpoint
  const COOKIE_EXPIRY: bool       // S2:102 cookie carries an expiry
  const ONLY_INIT_GETS_COOKIE: bool  // S2:93-94 only an initiation is answered with a cookie
  const COUNT_HS: bool            // S2:96 handshake cells count

  // Sources. 0 and 1 are endpoints the attacker owns (it receives what is
  // sent to them). 2 is a victim whose address the attacker spoofs (the
  // attacker never sees cells sent to 2). 3 is an honest initiator.
  pure val ATTACKER_OWN = Set(0, 1)
  pure val VICTIM = 2
  pure val HONEST = 3
  pure val SRCS = 0.to(3)
  pure val DECLS = Set(FRAG, 2 * FRAG, 3 * FRAG, 4 * FRAG, 6 * FRAG)

  type Cookie = { src: int, issued: int, genuine: bool }
  type Reasm = { active: bool, bytes: int, frags: int, born: int }
  type Src = {
    inits: int,          // initiations received
    recv: int,           // responder's bytes_received while unverified (S2:98)
    acct: int,           // responder's own count of bytes it sent while unverified
    wireRecv: int,       // ghost: true bytes received while unverified
    wireSent: int,       // ghost: true bytes put on the wire while unverified
    verified: bool,
    verifiedBy: Cookie, verifiedAt: int,   // ghost
    cookieReplies: int,  // cookie cells sent while unverified
    hsState: bool,       // responder holds handshake (Noise/KEM) state
    hsSent: int,         // handshake cells of the flight sent so far
    hsUnverified: int,   // ghost: handshake cells sent while unverified
    acksPending: int,
    reasm: Reasm,
    stalled: bool,       // ghost: initiation refused although no cookie is held
  }

  pure val NO_COOKIE: Cookie = { src: -1, issued: -1, genuine: false }
  pure val NO_REASM: Reasm = { active: false, bytes: 0, frags: 0, born: 0 }
  pure val SRC0: Src = {
    inits: 0, recv: 0, acct: 0, wireRecv: 0, wireSent: 0, verified: false,
    verifiedBy: NO_COOKIE, verifiedAt: -1, cookieReplies: 0, hsState: false,
    hsSent: 0, hsUnverified: 0, acksPending: 0, reasm: NO_REASM, stalled: false,
  }

  var src: int -> Src
  var now: int
  var advCookies: Set[Cookie]      // cookies the attacker has received
  var honestInbox: Set[Cookie]     // cookies in flight to the honest initiator
  var honestCookies: Set[Cookie]   // cookies the honest initiator holds
  var lastAction: str

  pure def max(a: int, b: int): int = if (a > b) a else b

  // ------------------------------------------------------------ helpers
  def activeStates: int = SRCS.filter(s => src.get(s).reasm.active).size()
  def budgetOk(r: Src): bool = r.acct + CELL <= r.recv

  // A cell of any kind arrives from s. Bytes count only while unverified.
  pure def onRecv(r: Src): Src =
    if (r.verified) r
    else { ...r, recv: r.recv + CELL, wireRecv: r.wireRecv + CELL }

  // The responder puts one cell on the wire towards s. `counted` says whether
  // the responder's own accounting charges it.
  pure def onSend(r: Src, counted: bool): Src =
    if (r.verified) r
    else { ...r, wireSent: r.wireSent + CELL,
                 acct: if (counted) r.acct + CELL else r.acct }

  def cookieValid(ck: Cookie, s: int): bool = and {
    ck.genuine,
    not(COOKIE_BOUND) or ck.src == s,
    not(COOKIE_EXPIRY) or now - ck.issued <= COOKIE_LIFE,
  }

  action unchangedExcept(name: str): bool = all {
    now' = now, advCookies' = advCookies, honestInbox' = honestInbox,
    honestCookies' = honestCookies, lastAction' = name,
  }

  // ------------------------------------------------------------ init
  action init = all {
    src' = SRCS.mapBy(_ => SRC0), now' = 0,
    advCookies' = Set(), honestInbox' = Set(), honestCookies' = Set(),
    lastAction' = "init",
  }

  // ------------------------------------------------------------ responder
  // Single-cell initiation from s (S2:93), answered statelessly with at most
  // one cookie cell (S2:94) if the budget allows (S2:96).
  action inInit(s: int): bool =
    val r0 = onRecv(src.get(s))
    val r1 = { ...r0, inits: r0.inits + 1 }
    val scopeOk = not(PER_SOURCE_COOKIE) or r1.cookieReplies == 0
    val reply = not(r1.verified) and scopeOk and budgetOk(r1)
    val ck = { src: s, issued: now, genuine: true }
    val r2 = if (reply) { ...onSend(r1, COUNT_COOKIE), cookieReplies: r1.cookieReplies + 1 }
             else r1
    val holdsCookie = honestCookies.exists(c => cookieValid(c, s))
                      or honestInbox.exists(c => cookieValid(c, s))
    val r3 = if (s == HONEST and not(reply) and not(r1.verified) and not(holdsCookie))
               { ...r2, stalled: true } else r2
    all {
      r1.inits <= MAX_IN,
      src' = src.set(s, r3),
      advCookies' = if (reply and ATTACKER_OWN.contains(s)) advCookies.union(Set(ck))
                    else advCookies,
      honestInbox' = if (reply and s == HONEST) honestInbox.union(Set(ck)) else honestInbox,
      now' = now, honestCookies' = honestCookies, lastAction' = "inInit",
    }

  // Padding / dummy handshake cell (S2:98) or any other non-fragment cell.
  // Under the loose reading it also asks for an ack.
  // Weakened (ONLY_INIT_GETS_COOKIE = false): the responder also answers a
  // non-initiation cell from an unverified source with a cookie cell.
  action inPad(s: int): bool =
    val r0 = onRecv(src.get(s))
    val extraCookie = not(ONLY_INIT_GETS_COOKIE) and not(r0.verified) and budgetOk(r0)
    val r1 = if (extraCookie)
               { ...onSend(r0, COUNT_COOKIE), cookieReplies: r0.cookieReplies + 1 }
             else r0
    all {
      src.get(s).inits >= 1, r0.recv <= MAX_IN * CELL,
      src' = src.set(s, { ...r1, acksPending: r1.acksPending + 1 }),
      unchangedExcept("inPad"),
    }

  // Returned cookie (S2:95). The cell itself counts as received bytes.
  action inCookie(s: int, ck: Cookie): bool =
    val r0 = onRecv(src.get(s))
    val ok = not(r0.verified) and cookieValid(ck, s)
    val r1 = if (ok) { ...r0, verified: true, verifiedBy: ck, verifiedAt: now } else r0
    all {
      src' = src.set(s, r1),
      unchangedExcept(if (ok) "inCookieValid" else "inCookieRejected"),
    }

  // Handshake fragment declaring a total length d (S2:83-85).
  action inFrag(s: int, d: int): bool =
    val r0 = onRecv(src.get(s))
    val allowed = r0.verified or not(ALLOC_AFTER_COOKIE)
    val ra = r0.reasm
    val openOk = and {
      not(CHECK_DECLARED) or d <= MAX_BYTES,
      not(CONC_CAP) or activeStates < MAX_STATES,
    }
    val ra2 =
      if (not(allowed)) ra
      else if (not(ra.active))
        (if (openOk) { active: true, bytes: d, frags: 1, born: now } else ra)
      else if (FRAG_CAP and ra.frags + 1 > MAX_FRAGS) NO_REASM   // invalid: drop state
      else { ...ra, frags: ra.frags + 1 }
    all {
      r0.recv <= MAX_IN * CELL,
      src' = src.set(s, { ...r0, reasm: ra2, acksPending: r0.acksPending + 1 }),
      unchangedExcept(if (not(allowed)) "inFragDropped" else "inFrag"),
    }

  // Reassembly finished: the state is released and handshake state created.
  action completeReasm(s: int): bool = all {
    val r = src.get(s)
    all {
      r.reasm.active, r.reasm.frags * FRAG >= r.reasm.bytes,
      src' = src.set(s, { ...r, reasm: NO_REASM, hsState: true }),
      unchangedExcept("completeReasm"),
    }
  }

  // Responder handshake cell. Strict: only after a valid cookie. Loose: also
  // before, if the budget allows (S2:96, 98); that needs handshake state.
  action sendHs(s: int): bool = all {
    val r = src.get(s)
    all {
      r.hsSent < RESP_FLIGHT,
      r.verified or (not(STRICT) and budgetOk(r)),
      val r1 = onSend(r, COUNT_HS)
      src' = src.set(s, { ...r1, hsState: true, hsSent: r.hsSent + 1,
                          hsUnverified: if (r.verified) r.hsUnverified
                                        else r.hsUnverified + 1 }),
      unchangedExcept("sendHs"),
    }
  }

  // Retransmission of the last handshake cell (WF:53, S2:87).
  action retrans(s: int): bool = all {
    val r = src.get(s)
    all {
      r.hsSent > 0,
      r.verified or (not(STRICT) and budgetOk(r)),
      src' = src.set(s, onSend(r, COUNT_RETRANS)),
      unchangedExcept("retrans"),
    }
  }

  // Acknowledgement of a received handshake-layer cell.
  action sendAck(s: int): bool = all {
    val r = src.get(s)
    all {
      r.acksPending > 0,
      r.verified or (not(STRICT) and budgetOk(r)),
      src' = src.set(s, { ...onSend(r, COUNT_ACK), acksPending: r.acksPending - 1 }),
      unchangedExcept("sendAck"),
    }
  }

  // Clock; expired reassembly states are released (S2:86).
  action tick = all {
    now < MAX_TIME,
    val t = now + 1
    all {
      now' = t,
      src' = SRCS.mapBy(s =>
        val r = src.get(s)
        if (EXPIRE and r.reasm.active and t - r.reasm.born > LIFETIME)
          { ...r, reasm: NO_REASM } else r),
      advCookies' = advCookies, honestInbox' = honestInbox,
      honestCookies' = honestCookies, lastAction' = "tick",
    }
  }

  // ------------------------------------------------------------ network
  action deliverHonestCookie(ck: Cookie): bool = all {
    honestInbox.contains(ck),
    honestInbox' = honestInbox.exclude(Set(ck)),
    honestCookies' = honestCookies.union(Set(ck)),
    src' = src, now' = now, advCookies' = advCookies,
    lastAction' = "deliverHonestCookie",
  }
  action loseHonestCookie(ck: Cookie): bool = all {
    honestInbox.contains(ck),
    honestInbox' = honestInbox.exclude(Set(ck)),
    src' = src, now' = now, advCookies' = advCookies,
    honestCookies' = honestCookies, lastAction' = "loseHonestCookie",
  }

  action step = any {
    // honest initiator
    all { not(src.get(HONEST).verified), inInit(HONEST) },
    all { honestCookies != Set(), nondet ck = honestCookies.oneOf() inCookie(HONEST, ck) },
    all { honestInbox != Set(), nondet ck = honestInbox.oneOf() deliverHonestCookie(ck) },
    all { honestInbox != Set(), nondet ck = honestInbox.oneOf() loseHonestCookie(ck) },
    all { src.get(HONEST).verified, nondet d = DECLS.oneOf() inFrag(HONEST, d) },
    inPad(HONEST),
    // attacker: own endpoints and the spoofed victim
    { nondet s = Set(0, 1, VICTIM).oneOf() inInit(s) },
    { nondet s = Set(0, 1, VICTIM).oneOf() inPad(s) },
    { nondet s = Set(0, 1, VICTIM).oneOf() nondet d = DECLS.oneOf() inFrag(s, d) },
    { nondet s = Set(0, 1, VICTIM).oneOf() nondet d = DECLS.oneOf() inFrag(s, d) },
    all { advCookies != Set(),
          nondet s = Set(0, 1, VICTIM).oneOf() nondet ck = advCookies.oneOf()
          inCookie(s, ck) },
    { nondet s = Set(0, 1, VICTIM).oneOf()
      nondet t = 0.to(now).oneOf()
      nondet cs = SRCS.oneOf()
      inCookie(s, { src: cs, issued: t, genuine: false }) },
    // responder
    { nondet s = SRCS.oneOf() sendHs(s) },
    { nondet s = SRCS.oneOf() retrans(s) },
    { nondet s = SRCS.oneOf() sendAck(s) },
    { nondet s = SRCS.oneOf() completeReasm(s) },
    tick,
  }

  // ------------------------------------------------------------ invariants
  // C1 (S2:91, 95) no reassembly allocation without a valid cookie.
  val invNoAllocBeforeCookie =
    SRCS.forall(s => src.get(s).reasm.active implies src.get(s).verified)

  // C2 (S2:96, WF:43) until verified, bytes on the wire to s never exceed
  //    bytes received from s; every cell counts at its padded 1200 bytes.
  val invBudget = SRCS.forall(s => src.get(s).wireSent <= src.get(s).wireRecv)

  // C3 (S2:84-85) per-state bytes and fragment count bounded.
  val invReassemblyBounded = SRCS.forall(s =>
    val ra = src.get(s).reasm
    ra.active implies (ra.bytes <= MAX_BYTES and ra.frags <= MAX_FRAGS))

  // C4 (S2:84) concurrent reassembly states bounded.
  val invConcurrentBounded = activeStates <= MAX_STATES

  // C5 (S2:84, 86) no reassembly state outlives LIFETIME.
  val invLifetime = SRCS.forall(s =>
    val ra = src.get(s).reasm
    ra.active implies now - ra.born <= LIFETIME)

  // C6 (S2:102) a source is verified only by a genuine, unexpired cookie
  //    issued to that same endpoint (return reachability).
  val invVerifiedOnlyByReachability = SRCS.forall(s =>
    val r = src.get(s)
    r.verified implies and {
      r.verifiedBy.genuine, r.verifiedBy.src == s,
      r.verifiedAt - r.verifiedBy.issued <= COOKIE_LIFE,
    })

  // C7 (S2:94) at most one cookie cell per initiation (per source if
  //    PER_SOURCE_COOKIE).
  val invStrictOneCookie = SRCS.forall(s =>
    val r = src.get(s)
    r.cookieReplies <= (if (PER_SOURCE_COOKIE) 1 else r.inits))

  // C8 (S2:95, strict reading) no handshake cell before a valid cookie.
  val invNoHsBeforeCookie = SRCS.forall(s => src.get(s).hsUnverified == 0)

  // Reading-dependent properties (FINDINGS):
  // no handshake (Noise/KEM) state for an unverified source.
  val invNoHsStateBeforeCookie =
    SRCS.forall(s => src.get(s).hsState implies src.get(s).verified)
  // no per-source record at all for an unverified source (stateless cookie,
  // S2:102), contrasted with bytes_received tracking (S2:98).
  val invNoPerSourceStateBeforeCookie =
    SRCS.forall(s => not(src.get(s).verified) implies src.get(s).recv == 0)
  // the honest initiator is never refused a cookie while it holds none.
  val propNoCookieStall = SRCS.forall(s => not(src.get(s).stalled))

  // ------------------------------------------------ non-vacuity observations
  observation obsHonestVerified = src.get(HONEST).verified
  observation obsHonestReasm = src.get(HONEST).reasm.active
  observation obsHonestHsDone = src.get(HONEST).hsSent == RESP_FLIGHT
  observation obsAttackerVerified = src.get(0).verified and src.get(1).verified
  observation obsTwoStates = activeStates == MAX_STATES
  observation obsFragDroppedUnverified = lastAction == "inFragDropped"
  observation obsCookieRejected = lastAction == "inCookieRejected"
  observation obsVictimProbed = src.get(VICTIM).cookieReplies >= 1
  observation obsBudgetExhausted =
    SRCS.exists(s => not(src.get(s).verified) and src.get(s).recv > 0
                     and not(budgetOk(src.get(s))))
  observation obsLooseHsBeforeCookie = SRCS.exists(s => src.get(s).hsUnverified > 0)
  observation obsRetrans = lastAction == "retrans"
}

// ======================================================================
// Instances. Caps are placeholders (S2:160 leaves them open).
// ======================================================================
module cookie_strict {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true, COUNT_COOKIE = true, COUNT_ACK = true,
                COUNT_RETRANS = true, CHECK_DECLARED = true, FRAG_CAP = true,
                CONC_CAP = true, EXPIRE = true, COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}
module cookie_loose {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = false, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true, COUNT_COOKIE = true, COUNT_ACK = true,
                COUNT_RETRANS = true, CHECK_DECLARED = true, FRAG_CAP = true,
                CONC_CAP = true, EXPIRE = true, COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// ---------------------------------------------------------------
// Scope of S2:94 "at most one cookie cell": per source (PR #24 P4).
// ---------------------------------------------------------------

// Strict reading, one cookie per source until verified.
module cookie_strict_perSource {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = true,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = true,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// ---------------------------------------------------------------
// Weakened variants. Budget-accounting weakenings use the loose reading,
// where they matter; *_s twins use the strict reading (expected to pass).
// ---------------------------------------------------------------

// Fragments from an unverified source allocate. Target: invNoAllocBeforeCookie.
module cookie_w_allocBeforeCookie {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = false,
                COUNT_COOKIE = true,
                COUNT_ACK = true,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// Retransmissions not charged. Target: invBudget.
module cookie_w_retransUncounted {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = false, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = true,
                COUNT_RETRANS = false,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// Acks not charged. Target: invBudget.
module cookie_w_ackUncounted {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = false, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = false,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// Cookie replies not charged. Target: invBudget.
module cookie_w_cookieUncounted {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = false, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = false,
                COUNT_ACK = true,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// Handshake cells not charged. Target: invBudget.
module cookie_w_hsUncounted {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = false, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = true,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = false).*
}

// A cookie cell also answers non-initiation cells (cf. PR #24 repeated_cookie_reply). Target: invStrictOneCookie; invBudget still holds.
module cookie_w_cookieOnAnyCell {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = true,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = false, COUNT_HS = true).*
}

// Strict twin of cookie_w_retransUncounted.
module cookie_ws_retransUncounted {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = true,
                COUNT_RETRANS = false,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// Strict twin of cookie_w_ackUncounted.
module cookie_ws_ackUncounted {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = false,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// Strict twin of cookie_w_cookieUncounted.
module cookie_ws_cookieUncounted {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = false,
                COUNT_ACK = true,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// Declared length not checked before allocation. Target: invReassemblyBounded.
module cookie_w_noDeclaredCheck {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = true,
                COUNT_RETRANS = true,
                CHECK_DECLARED = false,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// No fragment-count limit. Target: invReassemblyBounded.
module cookie_w_noFragCap {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = true,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = false,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// No concurrent-state limit. Target: invConcurrentBounded.
module cookie_w_noConcurrentCap {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = true,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = false,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// Incomplete states never expire. Target: invLifetime.
module cookie_w_noExpiry {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = true,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = false,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// Cookie MAC does not cover the source endpoint. Target: invVerifiedOnlyByReachability.
module cookie_w_cookieUnbound {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = true,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = false,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}

// Cookie expiry not checked. Target: invVerifiedOnlyByReachability.
module cookie_w_expiredCookieOk {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true,
                COUNT_COOKIE = true,
                COUNT_ACK = true,
                COUNT_RETRANS = true,
                CHECK_DECLARED = true,
                FRAG_CAP = true,
                CONC_CAP = true,
                EXPIRE = true,
                COOKIE_BOUND = true,
                COOKIE_EXPIRY = false,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).*
}
