// -*- mode: Bluespec; -*-
// SPDX-License-Identifier: Apache-2.0
//
// Deterministic scenarios over cookie.qnt (guarded, spec as written):
//   - strict*/loose* tests: witnesses for each reading of issue #28
//   - cookie*Test: stale, replayed, forged and rebound cookies (S2:146)
//   - finding*Test: concrete traces for model/FINDINGS.md
//
// Run: quint test --main=cookie_vectors --out-itf 'traces/test_{test}.itf.json' cookie_vectors.qnt
//      (and the same for cookie_loose_vectors, cookie_persource_vectors)
//
// Author: d3vn0mi

// Strict reading (selected for the spec).
module cookie_vectors {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true, COUNT_COOKIE = true, COUNT_ACK = true,
                COUNT_RETRANS = true, CHECK_DECLARED = true, FRAG_CAP = true,
                CONC_CAP = true, EXPIRE = true, COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).* from "./cookie"

  pure def ck(s: int, t: int): Cookie = { src: s, issued: t, genuine: true }

  // Liveness witness, strict: the honest initiator completes with no padding
  // cell at all. Before the cookie the responder sends exactly one cell (the
  // cookie) for one received; after it the budget no longer applies (S2:96
  // "until the source is verified"), so S2:98 padding is never needed.
  run strictHonestCompletesWithoutPaddingTest =
    init
      .then(inInit(HONEST))
      .expect(src.get(HONEST).wireSent == 1200 and src.get(HONEST).wireRecv == 1200)
      .then(deliverHonestCookie(ck(HONEST, 0)))
      .then(inCookie(HONEST, ck(HONEST, 0)))
      .expect(src.get(HONEST).verified)
      .then(inFrag(HONEST, 2 * 1172)).then(inFrag(HONEST, 2 * 1172))
      .then(completeReasm(HONEST))
      .then(sendHs(HONEST)).then(sendHs(HONEST)).then(sendHs(HONEST))
      .expect(src.get(HONEST).hsSent == 3 and src.get(HONEST).hsUnverified == 0
              and src.get(HONEST).wireSent <= src.get(HONEST).wireRecv)

  // A fragment before the cookie is dropped without allocation (S2:91).
  run strictFragBeforeCookieDroppedTest =
    init
      .then(inInit(0)).then(inFrag(0, 3 * 1172))
      .expect(lastAction == "inFragDropped" and not(src.get(0).reasm.active))

  // Stale cookie: older than COOKIE_LIFE is rejected.
  run cookieStaleRejectedTest =
    init
      .then(inInit(0)).then(tick).then(tick).then(tick)
      .then(inCookie(0, ck(0, 0)))
      .expect(lastAction == "inCookieRejected" and not(src.get(0).verified))

  // Cookie issued to endpoint 0 replayed from endpoint 1, or from the
  // spoofed victim: rejected (MAC covers the source endpoint, S2:102).
  run cookieReboundRejectedTest =
    init
      .then(inInit(0))
      .then(inCookie(1, ck(0, 0)))
      .expect(lastAction == "inCookieRejected" and not(src.get(1).verified))
      .then(inCookie(VICTIM, ck(0, 0)))
      .expect(lastAction == "inCookieRejected" and not(src.get(VICTIM).verified))

  // Forged cookie: rejected.
  run cookieForgedRejectedTest =
    init
      .then(inInit(0))
      .then(inCookie(0, { src: 0, issued: 0, genuine: false }))
      .expect(lastAction == "inCookieRejected")

  // Oversized declared length is rejected before allocation (S2:84); a
  // fragment beyond MAX_FRAGS drops the state (S2:85).
  run reassemblyLimitsTest =
    init
      .then(inInit(0)).then(inCookie(0, ck(0, 0)))
      .then(inFrag(0, 4 * 1172))
      .expect(not(src.get(0).reasm.active))
      .then(inFrag(0, 3 * 1172)).then(inFrag(0, 3 * 1172)).then(inFrag(0, 3 * 1172))
      .expect(src.get(0).reasm.frags == 3)
      .then(inFrag(0, 3 * 1172))
      .expect(not(src.get(0).reasm.active))

  // Concurrent-state cap: two attacker endpoints fill MAX_STATES = 2; the
  // honest initiator is then refused a state until one expires (S2:86).
  run concurrentCapAndExpiryTest =
    init
      .then(inInit(0)).then(inCookie(0, ck(0, 0))).then(inFrag(0, 3 * 1172))
      .then(inInit(1)).then(inCookie(1, ck(1, 0))).then(inFrag(1, 3 * 1172))
      .then(inInit(HONEST)).then(deliverHonestCookie(ck(HONEST, 0)))
      .then(inCookie(HONEST, ck(HONEST, 0))).then(inFrag(HONEST, 1172))
      .expect(activeStates == 2 and not(src.get(HONEST).reasm.active))
      .then(tick).then(tick).then(tick).then(tick)
      .expect(activeStates == 0)
      .then(inFrag(HONEST, 1172))
      .expect(src.get(HONEST).reasm.active)

  // Finding C3: under the strict reading the responder still keeps a
  // per-source bytes_received record (S2:98) for an endpoint that never
  // proves reachability: here the spoofed victim.
  run findingC3PerSourceStateTest =
    init
      .then(inInit(VICTIM)).then(inInit(VICTIM))
      .expect(not(src.get(VICTIM).verified) and src.get(VICTIM).recv == 2400
              and src.get(VICTIM).cookieReplies == 2)

  // Finding C4 (still open under strict): a valid cookie can be presented
  // again after its state was dropped, so one verified endpoint can reopen
  // reassembly state for the whole cookie lifetime. Each instant is bounded,
  // the churn is not limited by anything in S2.
  run findingC4ReopenAfterDropTest =
    init
      .then(inInit(0)).then(inCookie(0, ck(0, 0)))
      .then(inFrag(0, 3 * 1172)).then(inFrag(0, 3 * 1172))
      .then(inFrag(0, 3 * 1172)).then(inFrag(0, 3 * 1172))   // overflow: dropped
      .expect(not(src.get(0).reasm.active))
      .then(inFrag(0, 3 * 1172))                              // reopened
      .expect(src.get(0).reasm.active)
}

// Loose reading.
module cookie_loose_vectors {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = false, PER_SOURCE_COOKIE = false,
                ALLOC_AFTER_COOKIE = true, COUNT_COOKIE = true, COUNT_ACK = true,
                COUNT_RETRANS = true, CHECK_DECLARED = true, FRAG_CAP = true,
                CONC_CAP = true, EXPIRE = true, COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).* from "./cookie"

  // Loose witness: a handshake cell before the cookie needs one initiator
  // padding cell per responder cell (S2:98); without it the responder waits.
  run looseHsNeedsPaddingTest =
    init
      .then(inInit(HONEST))
      .expect(not(budgetOk(src.get(HONEST))))
      .then(inPad(HONEST)).then(sendHs(HONEST))
      .expect(src.get(HONEST).hsUnverified == 1
              and src.get(HONEST).wireSent == src.get(HONEST).wireRecv)

  // Finding C1: under the loose reading a spoofed source makes the responder
  // build handshake (Noise/KEM) state and spend its key-establishment work
  // before any return reachability is shown. The byte budget holds; the
  // cookie's DoS purpose does not.
  run findingC1LooseHsStateForVictimTest =
    init
      .then(inInit(VICTIM)).then(inPad(VICTIM)).then(sendHs(VICTIM))
      .expect(src.get(VICTIM).hsState and not(src.get(VICTIM).verified)
              and src.get(VICTIM).wireSent <= src.get(VICTIM).wireRecv)
}

// Scope of S2:94 read per source (PR #24, property P4).
module cookie_persource_vectors {
  import cookie(CELL = 1200, FRAG = 1172, MAX_BYTES = 3 * 1172, MAX_FRAGS = 3,
                MAX_STATES = 2, LIFETIME = 3, COOKIE_LIFE = 2, RESP_FLIGHT = 3,
                MAX_TIME = 10, MAX_IN = 8,
                STRICT = true, PER_SOURCE_COOKIE = true,
                ALLOC_AFTER_COOKIE = true, COUNT_COOKIE = true, COUNT_ACK = true,
                COUNT_RETRANS = true, CHECK_DECLARED = true, FRAG_CAP = true,
                CONC_CAP = true, EXPIRE = true, COOKIE_BOUND = true,
                COOKIE_EXPIRY = true,
                ONLY_INIT_GETS_COOKIE = true, COUNT_HS = true).* from "./cookie"

  // Finding C2: the single cookie reply is lost; the honest initiator
  // retransmits its initiation (WF:53) and is refused forever (or until the
  // per-source record is evicted, which S2 does not define).
  run findingC2PerSourceStallTest =
    init
      .then(inInit(HONEST))
      .then(loseHonestCookie({ src: HONEST, issued: 0, genuine: true }))
      .then(inInit(HONEST))
      .expect(src.get(HONEST).stalled and src.get(HONEST).cookieReplies == 1)
      .then(tick).then(inInit(HONEST))
      .expect(src.get(HONEST).cookieReplies == 1 and not(src.get(HONEST).verified))
}
