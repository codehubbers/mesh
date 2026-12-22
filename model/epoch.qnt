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
