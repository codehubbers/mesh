// -*- mode: Bluespec; -*-
// SPDX-License-Identifier: Apache-2.0
//
// mesh: per-direction key-epoch / rekey state machine.
//
// Source: WIRE_FORMAT.md, section "Rekey and key epochs" (lines 88-135 at the
// commit named in model/README.md). Line references below use the form
// WF:<line>.
//
// One direction is modelled in full: a sender (tx) and the receiver (rx) of
// that direction. The reverse direction is abstracted to a single event,
// PeerAuth, which stands for "the sender's node authenticated a cell from the
// peer" (WF:109, the liveness hold input). The forward channel is lossy,
// reordering and duplicating; an adversary can replay any genuine cell at any
// time and inject forged cells (AEAD fails) with arbitrary nonces.
//
// Crypto is abstracted: a key is a label (session generation, epoch). A cell
// authenticates under a key iff it is genuine (built by the honest sender) and
// its (gen, epoch) equals the key label. Forged cells never authenticate.
//
// Scaling: M stands for 2^16 messages per epoch, REKEY_T for the 2-minute
// timer, GRACE for the 10-second grace cap, one tick of `now` for an abstract
// time unit. A nonce is the pair (epoch, seq); the real on-wire value is
// (epoch << 16) | seq, so lexicographic order on the pair equals numeric order
// on the wire. Nothing in the rules below depends on M being 2^16.
//
// Author: d3vn0mi
module epoch {

  // ---------------------------------------------------------------- sizes
  const M: int          // messages per epoch (2^16 in v1)
  const REKEY_T: int    // rekey timer, in ticks (2 minutes in v1)
  const GRACE: int      // previous-key grace cap, in ticks (10 s in v1)
  const W: int          // replay window width, in sequence numbers
  const RL: int         // failed next_key verifications allowed per tick
  const MAX_EPOCH: int  // exploration bound on the sender epoch
  const MAX_TIME: int   // exploration bound on the clock
  const MAX_GEN: int    // exploration bound on re-handshakes

  // ----------------------------------------------- guards (true = as spec)
  const CAP_PLUS_ONE: bool          // WF:115 forward jumps capped at +1
  const AUTH_BEFORE_MUTATE: bool    // WF:117 mutate only after AEAD success
  const OLD_WINDOW: bool            // WF:121 keep the old replay window with prev_key
  const OLD_WINDOW_UPDATE: bool     // (implied, not stated) record old-epoch accepts
  const GRACE_NONEXTEND: bool       // WF:122 grace timer never reset
  const LIVENESS_HOLD: bool         // WF:109 timer jump needs peer liveness
  const CLEAR_NEXT_ON_COMMIT: bool  // WF:98 clear next_key on epoch commit
  const CLEAR_NEXT_ON_REHS: bool    // WF:97-98 clear next_key on re-handshake
  const CLEAR_PREV_ON_REHS: bool    // WF:97 discard prev_key on re-handshake
  // Not in the spec: proposed fix for FINDINGS F1/F2. The sender advances an
  // epoch (timer or count) only once the peer has echoed that the receiver
  // reached the sender's current epoch. Off in the spec models.
  const ECHO_HOLD: bool

  // ---------------------------------------------------------------- types
  type Cell = { gen: int, epoch: int, seq: int, genuine: bool }
  type KeyLabel = { valid: bool, gen: int, epoch: int }
  type Prev = { valid: bool, gen: int, epoch: int, win: Set[int], hi: int }
  type RState = {
    gen: int, epoch: int, win: Set[int], hi: int,
    prev: Prev, graceStart: int, next: KeyLabel, fails: int,
    commitTime: int   // ghost: when the current epoch was committed
  }
  type TState = {
    gen: int, epoch: int, seq: int, epochStart: int,
    peerSeen: bool,   // authenticated a peer cell since entering `epoch`
    echo: int,        // highest rx epoch echoed by the peer (ECHO_HOLD only)
    timerJumps: int   // ghost: timer-driven advances since the last PeerAuth
  }
  type RxEvent = {
    kind: str, genuine: bool, cellEpoch: int, cellSeq: int,
    epochBefore: int, epochAfter: int,
    decryptEpoch: int,   // epoch of the key an AEAD check was run with, -1 = none
    authOk: bool, stateChanged: bool, accepted: bool, oldAccept: bool,
    time: int, graceDeadline: int,   // commitTime + GRACE, ghost, non-resettable
    rlDropGenuine: bool, prevEvicted: bool, replay: bool
  }

  pure val NO_KEY: KeyLabel = { valid: false, gen: -1, epoch: -1 }
  pure val NO_PREV: Prev = { valid: false, gen: -1, epoch: -1, win: Set(), hi: -1 }

  // ------------------------------------------------------------- state
  var tx: TState
  var rx: RState
  var now: int
  var revUp: bool              // reverse path up (PeerAuth possible)
  var inflight: Set[Cell]      // honest network: loss = removal, dup = keep
  var advKnown: Set[Cell]      // every genuine cell, for adversary replay
  // ghosts
  var acceptedEver: Set[(int, int, int)]
  var lastRx: RxEvent
  var everReplay: bool
  var everRLDropGenuine: bool
  var everPrevEvicted: bool
  var lastAction: str

  pure def windowOk(win: Set[int], hi: int, seq: int): bool =
    seq > hi - W and not(win.contains(seq))

  pure def authOk(c: Cell, k: KeyLabel): bool =
    k.valid and c.genuine and c.gen == k.gen and c.epoch == k.epoch

  pure def max(a: int, b: int): int = if (a > b) a else b

  // Fill in epochAfter / stateChanged by comparing before and after.
  // stateChanged covers current_epoch, the active window (= active key, which
  // is a function of (gen, epoch)), prev_key, the old window and the grace
  // timer. It excludes the speculative next_key cache and the rate-limit
  // counter, which WF:116-117 allow to change on a failed check.
  pure def finish(r: RState, r2: RState, ev: RxEvent): { r: RState, ev: RxEvent } =
    val changed = r2.epoch != r.epoch or r2.win != r.win or r2.hi != r.hi
                  or r2.prev != r.prev or r2.graceStart != r.graceStart
    { r: r2, ev: { ...ev, epochAfter: r2.epoch, stateChanged: changed } }

  // Commit the epoch of cell c (used on success, or before auth if weakened).
  pure def commit(r: RState, c: Cell, t: int, nextAfter: KeyLabel): RState =
    {
      ...r,
      epoch: c.epoch,
      win: Set(c.seq), hi: c.seq,
      prev: { valid: true, gen: r.gen, epoch: r.epoch,
              win: if (OLD_WINDOW) r.win else Set(),
              hi: if (OLD_WINDOW) r.hi else -1 },
      graceStart: t, commitTime: t,
      next: if (CLEAR_NEXT_ON_COMMIT) NO_KEY else nextAfter,
    }

  // The receive pipeline of WF:113-124.
  pure def receive(r: RState, c: Cell, t: int): { r: RState, ev: RxEvent } =
    val e = c.epoch
    val ev0: RxEvent = {
      kind: "drop", genuine: c.genuine, cellEpoch: e, cellSeq: c.seq,
      epochBefore: r.epoch, epochAfter: r.epoch, decryptEpoch: -1,
      authOk: false, stateChanged: false, accepted: false, oldAccept: false,
      time: t, graceDeadline: r.commitTime + GRACE,
      rlDropGenuine: false, prevEvicted: false, replay: false
    }
    if (c.gen != r.gen)
      // different session id: demultiplexed away, never decrypted
      finish(r, r, { ...ev0, kind: "otherSession" })
    else if (e == r.epoch) {
      // current epoch: replay window first, then AEAD with the active key
      if (not(windowOk(r.win, r.hi, c.seq)))
        finish(r, r, { ...ev0, kind: "dropReplayWindow" })
      else
        val k = { valid: true, gen: r.gen, epoch: r.epoch }
        val ok = authOk(c, k)
        val r2 = { ...r, win: r.win.union(Set(c.seq)), hi: max(r.hi, c.seq) }
        if (ok)
          finish(r, r2, { ...ev0, kind: "acceptCurrent", decryptEpoch: e,
                          authOk: true, accepted: true })
        else if (not(AUTH_BEFORE_MUTATE))
          finish(r, r2, { ...ev0, kind: "mutatedUnauth", decryptEpoch: e })
        else
          finish(r, r, { ...ev0, kind: "authFail", decryptEpoch: e })
    }
    else if (e == r.epoch + 1 or (not(CAP_PLUS_ONE) and e > r.epoch + 1)) {
      // future epoch, speculative next_key (WF:115-117)
      if (r.fails >= RL)
        // rate limit hit: what happens to the cell is unspecified; modelled
        // as dropped before decryption (FINDINGS F4)
        finish(r, r, { ...ev0, kind: "dropRateLimited", rlDropGenuine: c.genuine })
      else
        val derived = { valid: true, gen: r.gen, epoch: e }
        // the cache holds the key for epoch+1; other epochs (weakened model
        // only) are derived on the spot
        val k = if (e == r.epoch + 1 and r.next.valid) r.next else derived
        val cached = if (e == r.epoch + 1) k else r.next
        val ok = authOk(c, k)
        if (ok)
          val r2 = commit(r, c, t, cached)
          val ev1 = { ...ev0, kind: "commit", decryptEpoch: e, authOk: true,
                      accepted: true, prevEvicted: r.prev.valid }
          finish(r, r2, ev1)
        else if (not(AUTH_BEFORE_MUTATE))
          finish(r, commit(r, c, t, cached),
                 { ...ev0, kind: "mutatedUnauth", decryptEpoch: e })
        else
          finish(r, { ...r, next: cached, fails: r.fails + 1 },
                 { ...ev0, kind: "authFailNext", decryptEpoch: e })
    }
    else if (e == r.epoch - 1 and r.prev.valid and r.prev.epoch == e
             and t < r.graceStart + GRACE) {
      // previous epoch inside the grace cap (WF:119-124): old window first
      if (not(windowOk(r.prev.win, r.prev.hi, c.seq)))
        finish(r, r, { ...ev0, kind: "dropOldWindow" })
      else
        val k = { valid: true, gen: r.prev.gen, epoch: r.prev.epoch }
        if (authOk(c, k))
          val p2 = if (OLD_WINDOW_UPDATE)
                     { ...r.prev, win: r.prev.win.union(Set(c.seq)),
                       hi: max(r.prev.hi, c.seq) }
                   else r.prev
          val r2 = { ...r, prev: p2,
                     graceStart: if (GRACE_NONEXTEND) r.graceStart else t }
          finish(r, r2, { ...ev0, kind: "acceptOld", decryptEpoch: e,
                          authOk: true, accepted: true, oldAccept: true })
        else
          finish(r, r, { ...ev0, kind: "authFailOld", decryptEpoch: e })
    }
    else
      // too far ahead, older than epoch-1, or grace over: fail closed
      finish(r, r, { ...ev0, kind: "dropPreDecrypt" })

  // ------------------------------------------------------------- init
  pure val RX0: RState = {
    gen: 0, epoch: 0, win: Set(), hi: -1, prev: NO_PREV, graceStart: 0,
    next: NO_KEY, fails: 0, commitTime: 0
  }
  pure val TX0: TState = {
    gen: 0, epoch: 0, seq: 0, epochStart: 0, peerSeen: false, echo: 0,
    timerJumps: 0
  }
  pure val EV0: RxEvent = {
    kind: "init", genuine: false, cellEpoch: -1, cellSeq: -1,
    epochBefore: 0, epochAfter: 0, decryptEpoch: -1, authOk: false,
    stateChanged: false, accepted: false, oldAccept: false, time: 0,
    graceDeadline: GRACE, rlDropGenuine: false, prevEvicted: false,
    replay: false
  }

  action init = all {
    tx' = TX0, rx' = RX0, now' = 0, revUp' = true,
    inflight' = Set(), advKnown' = Set(),
    acceptedEver' = Set(), lastRx' = EV0, everReplay' = false,
    everRLDropGenuine' = false, everPrevEvicted' = false, lastAction' = "init",
  }

  // ------------------------------------------------------------ actions
  action keepGhosts(name: str): bool = all {
    acceptedEver' = acceptedEver, lastRx' = { ...EV0, kind: "none", time: now },
    everReplay' = everReplay, everRLDropGenuine' = everRLDropGenuine,
    everPrevEvicted' = everPrevEvicted, lastAction' = name,
  }

  // Sender emits the next cell of the current epoch.
  action send = all {
    tx.seq < M,
    val c = { gen: tx.gen, epoch: tx.epoch, seq: tx.seq, genuine: true }
    all {
      tx' = { ...tx, seq: tx.seq + 1 },
      inflight' = inflight.union(Set(c)), advKnown' = advKnown.union(Set(c)),
      rx' = rx, now' = now, revUp' = revUp, keepGhosts("send"),
    }
  }

  // WF:108 count trigger: after seq M-1 the sender rekeys unconditionally.
  val countGuard = and {
    tx.seq == M, tx.epoch < MAX_EPOCH,
    not(ECHO_HOLD) or tx.echo >= tx.epoch,
  }
  action countRekey = all {
    countGuard,
    tx' = { ...tx, epoch: tx.epoch + 1, seq: 0, epochStart: now, peerSeen: false },
    rx' = rx, now' = now, revUp' = revUp, inflight' = inflight,
    advKnown' = advKnown, keepGhosts("countRekey"),
  }

  // WF:109 timer trigger with liveness hold.
  val timerExpired = tx.seq < M and tx.epoch < MAX_EPOCH and now - tx.epochStart >= REKEY_T
  val timerGuard = and {
    timerExpired,
    not(LIVENESS_HOLD) or tx.peerSeen,
    not(ECHO_HOLD) or tx.echo >= tx.epoch,
  }
  action timerRekey = all {
    timerGuard,
    tx' = { ...tx, epoch: tx.epoch + 1, seq: 0, epochStart: now,
            peerSeen: false, timerJumps: tx.timerJumps + 1 },
    rx' = rx, now' = now, revUp' = revUp, inflight' = inflight,
    advKnown' = advKnown, keepGhosts("timerRekey"),
  }

  // The sender's node authenticates a reverse-direction cell. Under
  // ECHO_HOLD that cell also carries the receiver's current epoch.
  action peerAuth = all {
    revUp, tx.gen == rx.gen,
    tx' = { ...tx, peerSeen: true, echo: max(tx.echo, rx.epoch), timerJumps: 0 },
    rx' = rx, now' = now, revUp' = revUp, inflight' = inflight,
    advKnown' = advKnown, keepGhosts("peerAuth"),
  }

  action toggleRev = all {
    revUp' = not(revUp),
    tx' = tx, rx' = rx, now' = now, inflight' = inflight, advKnown' = advKnown,
    keepGhosts("toggleRev"),
  }

  // The receiver processes cell c.
  action rxCell(c: Cell, newInflight: Set[Cell], name: str): bool =
    val res = receive(rx, c, now)
    val key = (c.gen, c.epoch, c.seq)
    val isReplay = res.ev.accepted and acceptedEver.contains(key)
    all {
      rx' = res.r,
      lastRx' = { ...res.ev, replay: isReplay },
      acceptedEver' = if (res.ev.accepted) acceptedEver.union(Set(key)) else acceptedEver,
      everReplay' = (everReplay or isReplay),
      everRLDropGenuine' = (everRLDropGenuine or res.ev.rlDropGenuine),
      everPrevEvicted' = (everPrevEvicted or res.ev.prevEvicted),
      lastAction' = name,
      inflight' = newInflight,
      tx' = tx, now' = now, revUp' = revUp, advKnown' = advKnown,
    }

  // Honest network delivers a cell, optionally keeping a duplicate in flight.
  action deliver(c: Cell, dup: bool): bool = all {
    inflight.contains(c),
    rxCell(c, if (dup) inflight else inflight.exclude(Set(c)), "deliver"),
  }

  action lose(c: Cell): bool = all {
    inflight.contains(c),
    inflight' = inflight.exclude(Set(c)),
    tx' = tx, rx' = rx, now' = now, revUp' = revUp, advKnown' = advKnown,
    keepGhosts("lose"),
  }

  // Adversary replays any genuine cell it has seen, at any time.
  action advReplay(c: Cell): bool = all {
    advKnown.contains(c), rxCell(c, inflight, "advReplay"),
  }

  // Adversary injects a forged cell with an arbitrary nonce (auth fails).
  action advForge(g: int, e: int, s: int): bool =
    rxCell({ gen: g, epoch: e, seq: s, genuine: false }, inflight, "advForge")

  // Clock tick. The receiver never rekeys on its own clock (WF:111); the only
  // receiver effects are grace expiry (WF:121, 124) and the rate-limit reset.
  action tick = all {
    now < MAX_TIME,
    val t = now + 1
    val expire = rx.prev.valid and t >= rx.graceStart + GRACE
    all {
      now' = t,
      rx' = { ...rx, fails: 0, prev: if (expire) NO_PREV else rx.prev },
      tx' = tx, revUp' = revUp, inflight' = inflight, advKnown' = advKnown,
      acceptedEver' = acceptedEver,
      lastRx' = { ...EV0, kind: if (expire) "graceExpired" else "tick", time: t },
      everReplay' = everReplay, everRLDropGenuine' = everRLDropGenuine,
      everPrevEvicted' = everPrevEvicted, lastAction' = "tick",
    }
  }

  // Full re-handshake: new session id, nonces restart at 0 (WF:92, 96-98).
  action reHandshake = all {
    tx.gen < MAX_GEN,
    val g = tx.gen + 1
    all {
      tx' = { ...TX0, gen: g, epochStart: now },
      rx' = { ...RX0, gen: g, graceStart: now, commitTime: now,
              next: if (CLEAR_NEXT_ON_REHS) NO_KEY else rx.next,
              prev: if (CLEAR_PREV_ON_REHS) NO_PREV else rx.prev },
      now' = now, revUp' = revUp, inflight' = inflight, advKnown' = advKnown,
      acceptedEver' = acceptedEver,
      lastRx' = { ...EV0, kind: if (rx.next.valid) "rehsWithNext" else "rehs", time: now },
      everReplay' = everReplay, everRLDropGenuine' = everRLDropGenuine,
      everPrevEvicted' = everPrevEvicted, lastAction' = "reHandshake",
    }
  }

  action step = any {
    send, send,
    countRekey, timerRekey, peerAuth, toggleRev, tick, tick, reHandshake,
    all { inflight != Set(), nondet c = inflight.oneOf()
          nondet d = Set(true, false).oneOf()
          deliver(c, d) },
    all { inflight != Set(), nondet c = inflight.oneOf()
          deliver(c, false) },
    all { inflight != Set(), nondet c = inflight.oneOf() lose(c) },
    all { advKnown != Set(), nondet c = advKnown.oneOf() advReplay(c) },
    {
      nondet g = 0.to(MAX_GEN).oneOf()
      nondet e = 0.to(MAX_EPOCH + 2).oneOf()
      nondet s = 0.to(M - 1).oneOf()
      advForge(g, e, s)
    },
  }

  // ------------------------------------------------------- invariants
  // I1 (WF:115) receiver moves at most +1 epoch per accepted cell, and no
  //    AEAD check is ever run for an epoch beyond current+1.
  val invCapPlusOne =
    lastRx.epochAfter <= lastRx.epochBefore + 1
    and lastRx.decryptEpoch <= lastRx.epochBefore + 1

  // I2 (WF:117) current_epoch, active key/window, prev_key/old window and the
  //    grace timer change only on an authenticated cell.
  val invAuthOnlyMutation = lastRx.stateChanged implies lastRx.authOk

  // I3 (WF:33, 121-124) no (session, nonce) is accepted twice, including
  //    across the epoch boundary and inside the grace window.
  val invNoReplay = not(everReplay)

  // I4 (WF:121-124) an old-epoch cell is accepted only for epoch-1 and only
  //    before commitTime + GRACE (ghost deadline, not the resettable timer).
  val invGraceCap =
    lastRx.oldAccept implies
      (lastRx.cellEpoch == lastRx.epochBefore - 1
       and lastRx.time < lastRx.graceDeadline)

  // I5 (WF:109) timer-driven drift is at most +1 epoch while no peer cell
  //    has been authenticated.
  val invTimerDrift = tx.timerJumps <= 1

  // I6 (WF:97-98, vector 5) a cached next_key is only ever the key for
  //    current_epoch+1 of the current session; prev_key belongs to the
  //    current session.
  val invNextKeyFresh =
    not(rx.next.valid) or (rx.next.gen == rx.gen and rx.next.epoch == rx.epoch + 1)
  val invPrevScoped =
    not(rx.prev.valid) or (rx.prev.gen == rx.gen and rx.prev.epoch == rx.epoch - 1)

  // Sanity: nothing is accepted without authentication.
  val invAcceptOnlyAuth = lastRx.accepted implies lastRx.authOk

  val invAll = and {
    invCapPlusOne, invAuthOnlyMutation, invNoReplay, invGraceCap,
    invTimerDrift, invNextKeyFresh, invPrevScoped, invAcceptOnlyAuth,
  }

  // --------------------------------------------- spec-level properties
  // Not claimed by the spec, but required by vectors 6 and 7 ("recovers
  // cleanly", "without stalling until the hourly re-handshake").
  //
  // P-strand: the sender is >= 2 epochs ahead of the receiver of the same
  // session and no cell of epoch rx.epoch+1 is left on the honest network.
  // The receiver drops every later cell before decryption (+1 cap) and the
  // sender never emits epoch rx.epoch+1 again (monotonic nonce, WF:92), so
  // the direction is dead until the next re-handshake.
  val stranded =
    tx.gen == rx.gen and tx.epoch >= rx.epoch + 2
    and not(inflight.exists(c => c.gen == rx.gen and c.epoch == rx.epoch + 1))
  val propNoStrand = not(stranded)

  // P-stall: the sender has used up the sequence space of its epoch, may not
  // rekey (ECHO_HOLD without an echo), and the receiver is behind with no
  // cell of rx.epoch+1 left in flight. Nothing can move until a re-handshake.
  // Trivially false in the spec models (the count trigger is unconditional);
  // it measures the cost of the proposed fix.
  val deadStall =
    tx.gen == rx.gen and tx.seq == M and tx.epoch < MAX_EPOCH and not(countGuard)
    and tx.epoch > rx.epoch
    and not(inflight.exists(c => c.gen == rx.gen and c.epoch == rx.epoch + 1))
  val propNoDeadStall = not(deadStall)

  // P-rl: a genuine next-epoch cell is never dropped by the rate limit.
  val propNoGenuineRateLimitDrop = not(everRLDropGenuine)

  // P-evict: prev_key is never evicted before its grace cap by a second commit.
  val propNoEarlyPrevEviction = not(everPrevEvicted)

  // ------------------------------------------ non-vacuity observations
  observation obsRxEpoch2 = rx.epoch >= 2
  observation obsCommit = lastRx.kind == "commit"
  observation obsOldAcceptInGrace = lastRx.kind == "acceptOld"
  observation obsForgedNextChecked = lastRx.kind == "authFailNext"
  observation obsFarFutureDropped =
    lastRx.kind == "dropPreDecrypt" and lastRx.cellEpoch > lastRx.epochBefore + 1
  observation obsOldDroppedAfterGrace =
    lastRx.kind == "dropPreDecrypt" and lastRx.cellEpoch == lastRx.epochBefore - 1
    and lastRx.genuine
  observation obsGraceExpired = lastRx.kind == "graceExpired"
  observation obsReplayBlocked =
    lastRx.kind == "dropReplayWindow" or lastRx.kind == "dropOldWindow"
  observation obsRehsWithNextCached = lastRx.kind == "rehsWithNext"
  observation obsTimerRekey = lastAction == "timerRekey"
  observation obsCountRekey = lastAction == "countRekey"
  observation obsHoldEngaged =
    tx.seq < M and now - tx.epochStart >= REKEY_T and not(tx.peerSeen)
    and tx.epoch < MAX_EPOCH
}

// ======================================================================
// Instances. Small parameters: see model/README.md, "Scaling".
// ======================================================================

// The spec as written.
module epoch_guarded {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 12, MAX_GEN = 1,
               CAP_PLUS_ONE = true, AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = true, OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = true, LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = true, CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = true, ECHO_HOLD = false).*
}

// ---------------------------------------------------------------
// Weakened variants: each drops exactly one guard.
// ---------------------------------------------------------------

// W1: forward jumps beyond +1 are decrypted and committed. Target: invCapPlusOne.
module epoch_w_noCap {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 12, MAX_GEN = 1,
               CAP_PLUS_ONE = false,
               AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = true,
               OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = true,
               LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = true,
               CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = true,
               ECHO_HOLD = false).*
}

// W2: state is mutated before AEAD succeeds. Target: invAuthOnlyMutation.
module epoch_w_mutateBeforeAuth {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 12, MAX_GEN = 1,
               CAP_PLUS_ONE = true,
               AUTH_BEFORE_MUTATE = false,
               OLD_WINDOW = true,
               OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = true,
               LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = true,
               CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = true,
               ECHO_HOLD = false).*
}

// W3: prev_key kept for the grace cap but the old replay window is dropped at commit. Target: invNoReplay.
module epoch_w_noOldWindow {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 12, MAX_GEN = 1,
               CAP_PLUS_ONE = true,
               AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = false,
               OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = true,
               LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = true,
               CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = true,
               ECHO_HOLD = false).*
}

// W4: old window checked but never updated on old-epoch accepts. Target: invNoReplay.
module epoch_w_oldWindowFrozen {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 12, MAX_GEN = 1,
               CAP_PLUS_ONE = true,
               AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = true,
               OLD_WINDOW_UPDATE = false,
               GRACE_NONEXTEND = true,
               LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = true,
               CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = true,
               ECHO_HOLD = false).*
}

// W5: grace timer restarts on every accepted old-epoch cell. Target: invGraceCap.
module epoch_w_graceReset {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 12, MAX_GEN = 1,
               CAP_PLUS_ONE = true,
               AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = true,
               OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = false,
               LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = true,
               CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = true,
               ECHO_HOLD = false).*
}

// W6: timer trigger without liveness hold. Target: invTimerDrift.
module epoch_w_noHold {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 12, MAX_GEN = 1,
               CAP_PLUS_ONE = true,
               AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = true,
               OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = true,
               LIVENESS_HOLD = false,
               CLEAR_NEXT_ON_COMMIT = true,
               CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = true,
               ECHO_HOLD = false).*
}

// W7: next_key cache survives the epoch commit. Target: invNextKeyFresh.
module epoch_w_keepNextOnCommit {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 12, MAX_GEN = 1,
               CAP_PLUS_ONE = true,
               AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = true,
               OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = true,
               LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = false,
               CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = true,
               ECHO_HOLD = false).*
}

// W8: next_key cache survives a re-handshake. Target: invNextKeyFresh.
module epoch_w_keepNextOnRehs {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 12, MAX_GEN = 1,
               CAP_PLUS_ONE = true,
               AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = true,
               OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = true,
               LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = true,
               CLEAR_NEXT_ON_REHS = false,
               CLEAR_PREV_ON_REHS = true,
               ECHO_HOLD = false).*
}

// W9: prev_key survives a re-handshake. Target: invPrevScoped.
module epoch_w_keepPrevOnRehs {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 12, MAX_GEN = 1,
               CAP_PLUS_ONE = true,
               AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = true,
               OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = true,
               LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = true,
               CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = false,
               ECHO_HOLD = false).*
}

// ---------------------------------------------------------------
// Proposed fix for FINDINGS F1-F3 (not in the spec).
// ---------------------------------------------------------------

// Spec guards plus ECHO_HOLD: advance only after the peer echoed the current epoch. Target: propNoStrand holds.
module epoch_fix_echo {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 12, MAX_GEN = 1,
               CAP_PLUS_ONE = true,
               AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = true,
               OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = true,
               LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = true,
               CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = true,
               ECHO_HOLD = true).*
}

// ---------------------------------------------------------------
// ADR 0005 (proposed, not in the spec): acknowledgement-gated epoch
// advance, a full re-handshake at the end of an unacknowledged epoch, and
// an unlimited next_key check. Source: docs/adr/0005-ack-gated-epoch-advance.md
// (PR #47).
//
// The receive pipeline, the forward network, the adversary and the clock
// are the epoch module's, imported as B with the spec guards. This module
// replaces the sender's two triggers and the reverse direction:
//
//   - The reverse direction is a set `rev` of cells in flight. They can be
//     lost, delayed and reordered. Each carries the session it was sealed
//     in and the highest epoch the receiver had accepted a cell of in that
//     session when it was sent, or -1 if none (the #15 epoch echo, with -1
//     for "nothing accepted yet").
//   - The sender's epoch E is acknowledged once it has sent a cell in E and
//     then authenticates a reverse cell of this session that confirms E.
//     Confirmations of other epochs are ignored, and the acknowledged state
//     is cleared on every epoch entry. The handshake does not acknowledge
//     epoch 0.
//   - The check runs before seq M-1 (0xFFFF) is sealed. If E is
//     acknowledged, the sender seals M-1 and calls Rekey() in one step. If
//     not, it seals nothing more in E and a re-handshake is pending. A later
//     acknowledgement does not cancel it.
//   - The timer advances only if E is acknowledged. There is no liveness
//     hold.
//   - A re-handshake is one atomic step: new session id, both directions
//     reset, so reverse cells of the old session no longer authenticate.
//   - The receiver has no next_key rate limit: RL is set above the step
//     bound, so the counter never reaches it. next_key is cached once per
//     epoch, as in the base model.
//
// Each flag below is true for the ADR as written. The instances that set
// one to false are the weakened variants.
// ---------------------------------------------------------------
module epoch_adr5 {
  const RL: int                    // next_key failures allowed per tick
  const CLEAR_ACK_ON_ENTRY: bool   // acknowledged state cleared on every epoch entry
  const ACK_SAME_EPOCH: bool       // confirmations of other epochs are ignored
  const ACK_SAME_SESSION: bool     // re-handshake replaces the reverse keys too
  const HS_NO_ACK: bool            // completing the handshake does not ack epoch 0
  const REHS_ON_STALL: bool        // an unacknowledged epoch end starts a re-handshake
  const LATE_ACK_KEEPS_REHS: bool  // a later acknowledgement does not cancel it
  const CHECK_BEFORE_SEAL: bool    // the check runs before seq M-1 is sealed

  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = RL,
               MAX_EPOCH = 4, MAX_TIME = 12, MAX_GEN = 2,
               CAP_PLUS_ONE = true, AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = true, OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = true, LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = true, CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = true, ECHO_HOLD = false) as B

  pure val M = 2
  pure val MAX_EPOCH = 4
  pure val MAX_GEN = 2

  // A reverse cell: its session and the epoch it confirms (-1 = none).
  type RevCell = { gen: int, conf: int }

  var ack: bool            // the sender's current epoch is acknowledged
  var rehsPending: bool    // a re-handshake has been started and not yet run
  var rev: Set[RevCell]    // reverse cells in flight

  action keepA = all { ack' = ack, rehsPending' = rehsPending, rev' = rev }

  action keepB(name: str): bool = all {
    B::tx' = B::tx, B::rx' = B::rx, B::now' = B::now, B::revUp' = B::revUp,
    B::inflight' = B::inflight, B::advKnown' = B::advKnown, B::keepGhosts(name),
  }

  // Rekey(): the next epoch starts at seq 0 and its timer restarts.
  pure def enter(t: B::TState, now: int): B::TState =
    { ...t, epoch: t.epoch + 1, seq: 0, epochStart: now, peerSeen: false }

  // The last sequence number the sender may reach in an epoch before the
  // check. Under CHECK_BEFORE_SEAL the check comes before seq M-1 is sealed;
  // otherwise (the alternative in the ADR) M-1 is sealed first and the
  // check runs at seq M.
  pure val END_SEQ = if (CHECK_BEFORE_SEAL) M - 1 else M

  val ackAfterEntry = if (CLEAR_ACK_ON_ENTRY) false else ack

  // Seal the next cell of the current epoch.
  val sendGuard = not(rehsPending) and B::tx.seq < END_SEQ
  action send = all { sendGuard, B::send, keepA }

  // End of an acknowledged epoch: seal M-1 (if not yet sealed) and Rekey()
  // in one step.
  val rekeyGuard =
    B::tx.seq == END_SEQ and ack and not(rehsPending) and B::tx.epoch < MAX_EPOCH
  action endRekey = all {
    rekeyGuard,
    val c = { gen: B::tx.gen, epoch: B::tx.epoch, seq: M - 1, genuine: true }
    val sealed = if (CHECK_BEFORE_SEAL) Set(c) else Set()
    all {
      B::tx' = enter(B::tx, B::now),
      B::inflight' = B::inflight.union(sealed),
      B::advKnown' = B::advKnown.union(sealed),
      B::rx' = B::rx, B::now' = B::now, B::revUp' = B::revUp,
      B::keepGhosts("endRekey"),
      ack' = ackAfterEntry, rehsPending' = false, rev' = rev,
    }
  }

  // End of an unacknowledged epoch: seal nothing more in it and start a
  // full re-handshake at once.
  val stallGuard =
    REHS_ON_STALL and B::tx.seq == END_SEQ and not(ack) and not(rehsPending)
  action endStall = all {
    stallGuard, keepB("endStall"),
    ack' = ack, rehsPending' = true, rev' = rev,
  }

  // Timer trigger: advance only if the current epoch is acknowledged.
  val timerGuard = B::timerExpired and ack and not(rehsPending)
  action timerRekey = all {
    timerGuard,
    B::tx' = { ...enter(B::tx, B::now), timerJumps: B::tx.timerJumps + 1 },
    B::rx' = B::rx, B::now' = B::now, B::revUp' = B::revUp,
    B::inflight' = B::inflight, B::advKnown' = B::advKnown,
    B::keepGhosts("timerRekey"),
    ack' = ackAfterEntry, rehsPending' = rehsPending, rev' = rev,
  }

  // What the receiver confirms: the highest epoch it has accepted a cell of
  // in its session, or -1 if none. rx.hi >= 0 iff a cell of rx.epoch was
  // accepted (RX0 and a re-handshake set hi = -1; a commit sets hi = seq).
  val rxConf = if (B::rx.hi >= 0) B::rx.epoch else -1

  // The peer seals a reverse cell carrying its confirmation.
  action peerSend = all {
    B::revUp, keepB("peerSend"),
    ack' = ack, rehsPending' = rehsPending,
    rev' = rev.union(Set({ gen: B::rx.gen, conf: rxConf })),
  }

  // The sender receives reverse cell r. It authenticates only in its own
  // session (unless the reverse keys survive a re-handshake).
  action peerRecv(r: RevCell): bool =
    val authentic = r.gen == B::tx.gen or not(ACK_SAME_SESSION)
    val confirms = authentic and B::tx.seq > 0
                   and (if (ACK_SAME_EPOCH) r.conf == B::tx.epoch else r.conf >= 0)
    val name = if (not(authentic)) "peerRecvStale"
               else if (confirms and rehsPending) "lateAck"
               else if (confirms) "ack"
               else "peerRecv"
    all {
      rev.contains(r), rev' = rev.exclude(Set(r)),
      B::tx' = if (authentic) { ...B::tx, peerSeen: true, timerJumps: 0 } else B::tx,
      B::rx' = B::rx, B::now' = B::now, B::revUp' = B::revUp,
      B::inflight' = B::inflight, B::advKnown' = B::advKnown, B::keepGhosts(name),
      ack' = (ack or confirms),
      rehsPending' = (rehsPending and (LATE_ACK_KEEPS_REHS or not(confirms))),
    }

  action loseRev(r: RevCell): bool = all {
    rev.contains(r), rev' = rev.exclude(Set(r)),
    keepB("loseRev"), ack' = ack, rehsPending' = rehsPending,
  }

  // Full re-handshake, atomic: new session id, both directions reset, nonces
  // restart at 0. Reverse cells of the old session stay in flight.
  action reHandshakeAs(name: str): bool =
    val g = B::tx.gen + 1
    all {
      B::tx' = { ...B::TX0, gen: g, epochStart: B::now },
      B::rx' = { ...B::RX0, gen: g, graceStart: B::now, commitTime: B::now },
      B::now' = B::now, B::revUp' = B::revUp,
      B::inflight' = B::inflight, B::advKnown' = B::advKnown,
      B::keepGhosts(name),
      ack' = not(HS_NO_ACK), rehsPending' = false, rev' = rev,
    }
  // The hourly re-handshake, bounded for exploration.
  action hourlyRehs = all { B::tx.gen < MAX_GEN, reHandshakeAs("reHandshake") }
  // The re-handshake started at an unacknowledged epoch end. Not bounded by
  // MAX_GEN, so a pending re-handshake can always run.
  action stallRehs = all { rehsPending, reHandshakeAs("stallRehs") }

  action init = all {
    B::init, ack' = not(HS_NO_ACK), rehsPending' = false, rev' = Set(),
  }

  action step = any {
    send, send, endRekey, endStall, timerRekey,
    peerSend, peerSend,
    all { rev != Set(), nondet r = rev.oneOf() peerRecv(r) },
    all { rev != Set(), nondet r = rev.oneOf() peerRecv(r) },
    all { rev != Set(), nondet r = rev.oneOf() loseRev(r) },
    all { B::toggleRev, keepA },
    all { B::tick, keepA }, all { B::tick, keepA },
    hourlyRehs, stallRehs,
    all { B::inflight != Set(), nondet c = B::inflight.oneOf()
          nondet d = Set(true, false).oneOf()
          B::deliver(c, d), keepA },
    all { B::inflight != Set(), nondet c = B::inflight.oneOf()
          B::deliver(c, false), keepA },
    all { B::inflight != Set(), nondet c = B::inflight.oneOf() B::lose(c), keepA },
    all { B::advKnown != Set(), nondet c = B::advKnown.oneOf() B::advReplay(c), keepA },
    {
      nondet g = 0.to(MAX_GEN).oneOf()
      nondet e = 0.to(MAX_EPOCH + 2).oneOf()
      nondet s = 0.to(M - 1).oneOf()
      all { B::advForge(g, e, s), keepA }
    },
  }

  // Names for deterministic runs (epoch_vectors.qnt): the base state and
  // the network actions, each keeping this module's variables.
  val tx = B::tx
  val rx = B::rx
  val inflight = B::inflight
  val advKnown = B::advKnown
  val lastRx = B::lastRx
  val lastAction = B::lastAction
  val stranded = B::stranded
  action deliver(c: B::Cell, dup: bool): bool = all { B::deliver(c, dup), keepA }
  action lose(c: B::Cell): bool = all { B::lose(c), keepA }

  // ------------------------------------------------ properties
  // The base model's invariants and properties, under their own names.
  val invCapPlusOne = B::invCapPlusOne
  val invAuthOnlyMutation = B::invAuthOnlyMutation
  val invNoReplay = B::invNoReplay
  val invGraceCap = B::invGraceCap
  val invTimerDrift = B::invTimerDrift
  val invNextKeyFresh = B::invNextKeyFresh
  val invPrevScoped = B::invPrevScoped
  val invAcceptOnlyAuth = B::invAcceptOnlyAuth
  val propNoStrand = B::propNoStrand
  val propNoGenuineRateLimitDrop = B::propNoGenuineRateLimitDrop

  // P-ahead (ADR 0005, Consequences): the sender is never more than one
  // epoch ahead of the highest epoch the receiver has accepted a cell of in
  // this session (-1 if none). Ground truth from the ghost set of accepted
  // nonces, not from the sender's acknowledged state.
  val rxAcceptedEpoch =
    B::acceptedEver.fold(-1, (m, k) => if (k._1 == B::tx.gen and k._2 > m) k._2 else m)
  val propOneAhead = B::tx.epoch <= rxAcceptedEpoch + 1

  // An acknowledgement of the sender's epoch can still arrive over the
  // honest network: the receiver already accepted a cell of it, such a cell
  // is in flight, or a reverse cell confirming it is in flight. Adversary
  // replay is not counted, as in the base propNoDeadStall.
  val ackReachable =
    rxConf == B::tx.epoch
    or B::inflight.exists(c => c.gen == B::tx.gen and c.epoch == B::tx.epoch)
    or rev.exists(r => r.gen == B::tx.gen and r.conf == B::tx.epoch)

  // P-stall, the ADR 0005 analogue of epoch::propNoDeadStall: the sender is
  // at the end of its epoch, no sender step is enabled (send, Rekey(),
  // timer, start of a re-handshake), no re-handshake is pending, and no
  // acknowledgement can arrive. The direction is dead until the hourly
  // re-handshake.
  val senderBlocked =
    not(sendGuard) and not(rekeyGuard) and not(stallGuard) and not(timerGuard)
  val deadStall =
    B::tx.gen == B::rx.gen and B::tx.seq == END_SEQ and B::tx.epoch < MAX_EPOCH
    and senderBlocked and not(rehsPending) and not(ackReachable)
  val propNoDeadStall = not(deadStall)

  // ------------------------------------------ non-vacuity observations
  observation obsRxEpoch2 = B::rx.epoch >= 2
  observation obsTxEpoch2 = B::tx.epoch >= 2
  observation obsEndRekey = B::lastAction == "endRekey"
  observation obsTimerRekey = B::lastAction == "timerRekey"
  observation obsEndStall = B::lastAction == "endStall"
  observation obsStallRehs = B::lastAction == "stallRehs"
  observation obsLateAck = B::lastAction == "lateAck"
  observation obsStaleRevDropped = B::lastAction == "peerRecvStale"
  observation obsNewSessionCommit = B::rx.gen >= 1 and B::lastRx.kind == "commit"
  observation obsForgedNextChecked = B::lastRx.kind == "authFailNext"
}

// ADR 0005 as written. Targets: propNoStrand, propOneAhead and
// propNoDeadStall hold, with all guarded invariants.
module epoch_fix_adr5 {
  import epoch_adr5(RL = 1000,
                    CLEAR_ACK_ON_ENTRY = true, ACK_SAME_EPOCH = true,
                    ACK_SAME_SESSION = true, HS_NO_ACK = true,
                    REHS_ON_STALL = true, LATE_ACK_KEEPS_REHS = true,
                    CHECK_BEFORE_SEAL = true).*
}

// ---------------------------------------------------------------
// ADR 0005 weakened variants: each drops one rule of the ADR.
// ---------------------------------------------------------------

// A1: the gate without the re-handshake (as epoch_fix_echo). Target: propNoDeadStall.
module epoch_adr5_w_noRehs {
  import epoch_adr5(RL = 1000,
                    CLEAR_ACK_ON_ENTRY = true,
                    ACK_SAME_EPOCH = true,
                    ACK_SAME_SESSION = true,
                    HS_NO_ACK = true,
                    REHS_ON_STALL = false,
                    LATE_ACK_KEEPS_REHS = true,
                    CHECK_BEFORE_SEAL = true).*
}

// A2: the acknowledged state survives Rekey(). Target: propNoStrand.
module epoch_adr5_w_ackNotCleared {
  import epoch_adr5(RL = 1000,
                    CLEAR_ACK_ON_ENTRY = false,
                    ACK_SAME_EPOCH = true,
                    ACK_SAME_SESSION = true,
                    HS_NO_ACK = true,
                    REHS_ON_STALL = true,
                    LATE_ACK_KEEPS_REHS = true,
                    CHECK_BEFORE_SEAL = true).*
}

// A3: a confirmation of any epoch acknowledges the current one. Target: propNoStrand.
module epoch_adr5_w_ackAnyEpoch {
  import epoch_adr5(RL = 1000,
                    CLEAR_ACK_ON_ENTRY = true,
                    ACK_SAME_EPOCH = false,
                    ACK_SAME_SESSION = true,
                    HS_NO_ACK = true,
                    REHS_ON_STALL = true,
                    LATE_ACK_KEEPS_REHS = true,
                    CHECK_BEFORE_SEAL = true).*
}

// A4: the re-handshake keeps the reverse keys, so confirmations sealed in an
// older session still count. Target: propNoStrand.
module epoch_adr5_w_ackAnySession {
  import epoch_adr5(RL = 1000,
                    CLEAR_ACK_ON_ENTRY = true,
                    ACK_SAME_EPOCH = true,
                    ACK_SAME_SESSION = false,
                    HS_NO_ACK = true,
                    REHS_ON_STALL = true,
                    LATE_ACK_KEEPS_REHS = true,
                    CHECK_BEFORE_SEAL = true).*
}

// A5: completing the handshake acknowledges epoch 0. Target: propOneAhead.
// propNoStrand still holds (FINDINGS, ADR 0005).
module epoch_adr5_w_hsAcksEpoch0 {
  import epoch_adr5(RL = 1000,
                    CLEAR_ACK_ON_ENTRY = true,
                    ACK_SAME_EPOCH = true,
                    ACK_SAME_SESSION = true,
                    HS_NO_ACK = false,
                    REHS_ON_STALL = true,
                    LATE_ACK_KEEPS_REHS = true,
                    CHECK_BEFORE_SEAL = true).*
}

// A6: a later acknowledgement cancels the pending re-handshake. Expected to
// keep every property: a genuine acknowledgement makes Rekey() safe in this
// model (FINDINGS, ADR 0005).
module epoch_adr5_ws_lateAckCancels {
  import epoch_adr5(RL = 1000,
                    CLEAR_ACK_ON_ENTRY = true,
                    ACK_SAME_EPOCH = true,
                    ACK_SAME_SESSION = true,
                    HS_NO_ACK = true,
                    REHS_ON_STALL = true,
                    LATE_ACK_KEEPS_REHS = false,
                    CHECK_BEFORE_SEAL = true).*
}

// A7: the alternative in the ADR: seal M-1 first, then check at seq M, so an
// acknowledgement arriving in between counts. Expected to keep every
// property (FINDINGS, ADR 0005).
module epoch_adr5_ws_sealThenCheck {
  import epoch_adr5(RL = 1000,
                    CLEAR_ACK_ON_ENTRY = true,
                    ACK_SAME_EPOCH = true,
                    ACK_SAME_SESSION = true,
                    HS_NO_ACK = true,
                    REHS_ON_STALL = true,
                    LATE_ACK_KEEPS_REHS = true,
                    CHECK_BEFORE_SEAL = false).*
}
