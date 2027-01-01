// -*- mode: Bluespec; -*-
// SPDX-License-Identifier: Apache-2.0
//
// Deterministic scenarios over the guarded epoch model (spec as written):
//   - vector<N>Test : the 7 required test vectors of WIRE_FORMAT.md L126-135
//   - witness*Test  : reachability witnesses (liveness flavour)
//   - finding*Test  : concrete traces for model/FINDINGS.md
//
// Run:   quint test --main=epoch_vectors --out-itf 'traces/test_{test}.itf.json' epoch_vectors.qnt
// Every run must pass. Each finding test *passes* because it reaches the bad
// state on purpose (checked with .expect), and that trace is the evidence.
//
// Parameters as in epoch_guarded: M = 2 cells per epoch, REKEY_T = 3 ticks,
// GRACE = 2 ticks, RL = 1 failed next_key check per tick.
//
// Author: d3vn0mi
module epoch_vectors {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 30, MAX_GEN = 1,
               CAP_PLUS_ONE = true, AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = true, OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = true, LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = true, CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = true, ECHO_HOLD = false).* from "./epoch"

  pure def cell(g: int, e: int, s: int): Cell = { gen: g, epoch: e, seq: s, genuine: true }
  action dlv(e: int, s: int): bool = deliver(cell(0, e, s), false)
  action drop(e: int, s: int): bool = lose(cell(0, e, s))
  run ticks(n: int): bool = n.reps(_ => tick)

  // ---------------------------------------------------- required vectors

  // V1 count-triggered epoch boundary: M cells in epoch 0 force Rekey(); the
  // sender restarts at (1, 0); the receiver commits on the first epoch-1 cell.
  run vector1CountBoundaryTest =
    init
      .then(send).then(dlv(0, 0))
      .then(send).then(dlv(0, 1))
      .then(countRekey)
      .expect(tx.epoch == 1 and tx.seq == 0)
      .then(send).then(dlv(1, 0))
      .expect(lastRx.kind == "commit" and rx.epoch == 1 and rx.prev.epoch == 0)

  // V2 delayed in-window cell: a reordered epoch-0 cell arrives after the
  // commit, inside the grace cap. It passes the old window, then prev_key.
  // A replay of the same cell is stopped by the old window before decryption.
  run vector2DelayedInGraceTest =
    init
      .then(send).then(send).then(countRekey).then(send)
      .then(dlv(0, 0)).then(dlv(1, 0))
      .expect(rx.epoch == 1)
      .then(dlv(0, 1))
      .expect(lastRx.kind == "acceptOld" and lastRx.decryptEpoch == 0)
      .then(advReplay(cell(0, 0, 1)))
      .expect(lastRx.kind == "dropOldWindow" and lastRx.decryptEpoch == -1
              and not(lastRx.accepted))

  // V3 expired grace cap: the same delayed cell after GRACE ticks fails
  // closed before decryption; prev_key and the old window are gone.
  run vector3ExpiredGraceTest =
    init
      .then(send).then(send).then(countRekey).then(send)
      .then(dlv(0, 0)).then(dlv(1, 0))
      .then(ticks(2))
      .expect(not(rx.prev.valid) and lastRx.kind == "graceExpired")
      .then(dlv(0, 1))
      .expect(lastRx.kind == "dropPreDecrypt" and lastRx.decryptEpoch == -1
              and not(lastRx.accepted) and rx.epoch == 1)

  // V4 forged future epoch: one forged (0, 1, x) costs one AEAD check against
  // the cached next_key and changes nothing; a second one in the same tick is
  // rate-limited before decryption; a forged +2 jump is dropped pre-decrypt.
  run vector4ForgedFutureTest =
    init
      .then(advForge(0, 1, 0))
      .expect(lastRx.kind == "authFailNext" and lastRx.decryptEpoch == 1
              and not(lastRx.stateChanged) and rx.epoch == 0 and rx.next.valid)
      .then(advForge(0, 1, 1))
      .expect(lastRx.kind == "dropRateLimited" and lastRx.decryptEpoch == -1)
      .then(advForge(0, 3, 0))
      .expect(lastRx.kind == "dropPreDecrypt" and lastRx.decryptEpoch == -1
              and rx.epoch == 0)

  // V5 stale cached-key disposal: next_key cached by a forgery is cleared on
  // commit; a new cache is cleared on re-handshake.
  run vector5StaleNextKeyTest =
    init
      .then(advForge(0, 1, 0)).expect(rx.next == { valid: true, gen: 0, epoch: 1 })
      .then(tick)   // reset the rate limit, see FINDINGS F4
      .then(send).then(send).then(countRekey).then(send).then(dlv(1, 0))
      .expect(lastRx.kind == "commit" and not(rx.next.valid))
      .then(advForge(0, 2, 0)).expect(rx.next == { valid: true, gen: 0, epoch: 2 })
      .then(reHandshake)
      .expect(rx.gen == 1 and not(rx.next.valid) and not(rx.prev.valid))

  // V6 cross-boundary burst loss: (0,1) and (1,0) are lost; (1,1) commits.
  run vector6BurstLossTest =
    init
      .then(send).then(dlv(0, 0))
      .then(send).then(drop(0, 1))
      .then(countRekey)
      .then(send).then(drop(1, 0))
      .then(send).then(dlv(1, 1))
      .expect(lastRx.kind == "commit" and rx.epoch == 1 and rx.hi == 1)

  // Shared prefix of V7 and findings F2: liveness seen in epoch 0, then a
  // full outage (both directions) for three timer intervals with a low-rate
  // keepalive. The sender advances once, to epoch 1, then holds.
  run outagePrefix =
    init
      .then(send).then(dlv(0, 0))
      .then(peerAuth)                    // liveness observed in E = 0
      .then(toggleRev)                   // outage starts (reverse path down)
      .then(ticks(3)).then(timerRekey)   // first interval: E -> E+1
      .expect(tx.epoch == 1 and tx.timerJumps == 1)
      .then(send).then(drop(1, 0))       // keepalive lost (forward path down)
      .then(ticks(6))                    // two more intervals
      .expect(timerExpired and not(timerGuard) and tx.epoch == 1)  // held
      .then(toggleRev)                   // outage ends

  // V7 multi-interval outage recovery, and the liveness witness: after the
  // outage the first E+1 cell commits at the receiver.
  run vector7OutageRecoveryTest =
    outagePrefix
      .then(send).then(dlv(1, 1))
      .expect(lastRx.kind == "commit" and rx.epoch == 1 and tx.epoch == 1)

  // ---------------------------------------------------- other witnesses

  // Old-session cells are demultiplexed away after a re-handshake, so a nonce
  // reset to 0 cannot be confused with a replay of the old session.
  run witnessRehsOldSessionTest =
    init
      .then(send).then(dlv(0, 0))
      .then(reHandshake)
      .then(advReplay(cell(0, 0, 0)))
      .expect(lastRx.kind == "otherSession" and not(lastRx.accepted))
      .then(send).then(deliver(cell(1, 0, 0), false))
      .expect(lastRx.kind == "acceptCurrent" and rx.gen == 1)

  // ---------------------------------------------------- findings

  // F1 count trigger plus burst loss: every cell of epoch 1 is lost, the
  // count trigger moves the sender to epoch 2 unconditionally, and the +1 cap
  // drops every later cell. No timer and no outage of the reverse path.
  run findingF1CountStrandTest =
    init
      .then(send).then(dlv(0, 0))
      .then(send).then(drop(0, 1))
      .then(countRekey)
      .then(send).then(drop(1, 0))
      .then(send).then(drop(1, 1))
      .then(countRekey)
      .expect(stranded and tx.epoch == 2 and rx.epoch == 0)
      .then(send).then(dlv(2, 0))
      .expect(lastRx.kind == "dropPreDecrypt" and rx.epoch == 0)

  // F2 resume race in vector 7: when the outage ends, the first event is a
  // reverse-direction cell. The timer expired long ago, so the hold releases
  // and the sender jumps to epoch 2 before it sends any epoch-1 cell. The
  // only epoch-1 cell was lost during the outage.
  run findingF2ResumeRaceTest =
    outagePrefix
      .then(peerAuth)
      .then(timerRekey)
      .expect(stranded and tx.epoch == 2 and rx.epoch == 0)
      .then(send).then(dlv(2, 0))
      .expect(lastRx.kind == "dropPreDecrypt" and rx.epoch == 0)

  // F3 asymmetric loss: the forward path is dead, the reverse path works.
  // Reverse cells keep authenticating, so the liveness hold never engages
  // and the sender advances every REKEY_T while the receiver stays put.
  run findingF3AsymmetricLossTest =
    init
      .then(send).then(dlv(0, 0))
      .then(peerAuth).then(ticks(3)).then(timerRekey)
      .then(send).then(drop(1, 0))
      .then(peerAuth).then(ticks(3)).then(timerRekey)
      .expect(stranded and tx.epoch == 2 and rx.epoch == 0
              and tx.timerJumps == 1)   // invTimerDrift still holds

  // F4 next_key rate limit as an availability lever: an inject-only
  // adversary (sees the session id, cannot drop) spends the per-tick budget
  // with one forgery right before each genuine epoch-1 cell. Both genuine
  // epoch-1 cells are dropped unverified; the count trigger then strands
  // the direction.
  run findingF4RateLimitStrandTest =
    init
      .then(send).then(dlv(0, 0))
      .then(send).then(dlv(0, 1))
      .then(countRekey)
      .then(send).then(advForge(0, 1, 0)).then(dlv(1, 0))
      .expect(lastRx.kind == "dropRateLimited" and lastRx.genuine)
      .then(send).then(dlv(1, 1))
      .expect(lastRx.kind == "dropRateLimited" and lastRx.genuine)
      .then(countRekey)
      .expect(stranded and rx.epoch == 0)

  // F5 two commits inside one grace window: epoch 1 lasts less than GRACE,
  // the single prev_key slot moves to epoch 1 and epoch 0 is evicted at once.
  // A reordered epoch-0 cell then fails closed 0 ticks after its own epoch
  // ended, although the grace cap is 2 ticks.
  run findingF5DoubleCommitTest =
    init
      .then(send).then(send).then(countRekey)
      .then(send).then(send).then(countRekey)
      .then(send)
      .then(dlv(0, 0)).then(dlv(1, 0)).then(dlv(2, 0))
      .expect(lastRx.kind == "commit" and lastRx.prevEvicted and rx.prev.epoch == 1)
      .then(dlv(0, 1))
      .expect(lastRx.kind == "dropPreDecrypt" and now == 0)
}

// The F2 scenario under the proposed echo hold (not in the spec): the
// sender may not leave epoch 1 until the peer echoes that the receiver
// reached epoch 1, so the resume race cannot strand the direction.
module epoch_fix_vectors {
  import epoch(M = 2, REKEY_T = 3, GRACE = 2, W = 2, RL = 1,
               MAX_EPOCH = 4, MAX_TIME = 30, MAX_GEN = 1,
               CAP_PLUS_ONE = true, AUTH_BEFORE_MUTATE = true,
               OLD_WINDOW = true, OLD_WINDOW_UPDATE = true,
               GRACE_NONEXTEND = true, LIVENESS_HOLD = true,
               CLEAR_NEXT_ON_COMMIT = true, CLEAR_NEXT_ON_REHS = true,
               CLEAR_PREV_ON_REHS = true, ECHO_HOLD = true).* from "./epoch"

  pure def cell(g: int, e: int, s: int): Cell = { gen: g, epoch: e, seq: s, genuine: true }
  run ticks(n: int): bool = n.reps(_ => tick)

  run fixF2ResumeRaceTest =
    init
      .then(send).then(deliver(cell(0, 0, 0), false))
      .then(peerAuth).then(toggleRev)
      .then(ticks(3)).then(timerRekey)
      .then(send).then(lose(cell(0, 1, 0)))
      .then(ticks(6)).then(toggleRev)
      .then(peerAuth)                                  // echo = 0 < 1
      .expect(timerExpired and not(timerGuard) and not(stranded))
      .then(send).then(deliver(cell(0, 1, 1), false))  // receiver commits E+1
      .then(peerAuth)                                  // echo = 1
      .then(countRekey)                                // seq == M: count trigger
      .expect(tx.epoch == 2 and rx.epoch == 1 and not(stranded))

  // F1 under the echo hold: the strand becomes a stall. All epoch-1 cells
  // are lost, the sequence space of epoch 1 is used up and no echo arrives,
  // so the sender can neither send nor rekey. The direction is dead until a
  // re-handshake, which the fix must therefore trigger.
  run fixF1BecomesStallTest =
    init
      .then(send).then(deliver(cell(0, 0, 0), false))
      .then(send).then(lose(cell(0, 0, 1)))
      .then(countRekey)
      .then(send).then(lose(cell(0, 1, 0)))
      .then(send).then(lose(cell(0, 1, 1)))
      .then(peerAuth)                                  // echo = 0 < 1
      .expect(deadStall and not(stranded) and not(countGuard)
              and not(timerGuard) and tx.seq == M)
}

// ADR 0005 as written (not in the spec): the sender leaves an epoch only
// once the peer confirmed it, and an unacknowledged epoch end starts a
// re-handshake at once. The confirmation is a reverse cell { gen, conf }.
module epoch_adr5_vectors {
  import epoch_adr5(RL = 1000,
                    CLEAR_ACK_ON_ENTRY = true, ACK_SAME_EPOCH = true,
                    ACK_SAME_SESSION = true, HS_NO_ACK = true,
                    REHS_ON_STALL = true, LATE_ACK_KEEPS_REHS = true,
                    CHECK_BEFORE_SEAL = true).* from "./epoch"

  pure def cell(g: int, e: int, s: int): { gen: int, epoch: int, seq: int, genuine: bool } =
    { gen: g, epoch: e, seq: s, genuine: true }

  // Epoch 0 is confirmed: the sender seals seq M-1 and calls Rekey() in one step.
  run ackedEpoch0 =
    init
      .then(send).then(deliver(cell(0, 0, 0), false))
      .then(peerSend).then(peerRecv({ gen: 0, conf: 0 }))
      .expect(ack and rekeyGuard)
      .then(endRekey)
      .expect(tx.epoch == 1 and tx.seq == 0 and not(ack)
              and inflight.contains(cell(0, 0, 1)))

  // F1 under ADR 0005: every epoch-1 cell is lost. Before sealing seq M-1
  // the sender finds epoch 1 unacknowledged, seals nothing more and starts a
  // re-handshake. The new session works at once. Contrast with
  // fixF1BecomesStallTest, where the gate alone stalls the direction.
  run adr5F1RehandshakeTest =
    ackedEpoch0
      .then(send).then(lose(cell(0, 1, 0)))
      .expect(not(sendGuard) and not(rekeyGuard) and stallGuard)
      .then(endStall)
      .expect(rehsPending and not(sendGuard) and not(timerGuard)
              and not(advKnown.contains(cell(0, 1, 1)))
              and propNoStrand and propNoDeadStall)
      .then(stallRehs)
      .expect(tx.gen == 1 and rx.gen == 1 and tx.epoch == 0
              and not(ack) and not(rehsPending))
      .then(send).then(deliver(cell(1, 0, 0), false))
      .expect(lastRx.kind == "acceptCurrent" and rx.gen == 1)

  // A late acknowledgement does not cancel the re-handshake: the epoch-1
  // cell was only delayed, and its confirmation arrives after endStall.
  run adr5LateAckKeepsRehsTest =
    ackedEpoch0
      .then(send)
      .then(endStall)
      .then(deliver(cell(0, 1, 0), false))
      .expect(rx.epoch == 1)
      .then(peerSend).then(peerRecv({ gen: 0, conf: 1 }))
      .expect(lastAction == "lateAck" and ack and rehsPending
              and not(rekeyGuard) and not(timerGuard) and not(sendGuard))
      .then(stallRehs)
      .expect(tx.gen == 1 and not(rehsPending))
}

// Weakened variant A4 (epoch_adr5_w_ackAnySession): the re-handshake keeps
// the reverse keys. A confirmation of epoch 1 sealed in the old session
// acknowledges epoch 1 of the new one, and the direction is stranded.
module epoch_adr5_w_vectors {
  import epoch_adr5(RL = 1000,
                    CLEAR_ACK_ON_ENTRY = true, ACK_SAME_EPOCH = true,
                    ACK_SAME_SESSION = false, HS_NO_ACK = true,
                    REHS_ON_STALL = true, LATE_ACK_KEEPS_REHS = true,
                    CHECK_BEFORE_SEAL = true).* from "./epoch"

  pure def cell(g: int, e: int, s: int): { gen: int, epoch: int, seq: int, genuine: bool } =
    { gen: g, epoch: e, seq: s, genuine: true }

  run adr5StaleSessionAckStrandTest =
    init
      .then(send).then(deliver(cell(0, 0, 0), false))
      .then(peerSend).then(peerRecv({ gen: 0, conf: 0 }))
      .then(endRekey)
      .then(send).then(deliver(cell(0, 1, 0), false))
      .then(peerSend)                                  // { gen: 0, conf: 1 } stays in flight
      .then(hourlyRehs)
      .then(send).then(deliver(cell(1, 0, 0), false))
      .then(peerSend).then(peerRecv({ gen: 1, conf: 0 }))
      .then(endRekey)
      .then(send).then(lose(cell(1, 1, 0)))
      .then(peerRecv({ gen: 0, conf: 1 }))             // old session, still counted
      .expect(ack)
      .then(endRekey)
      .then(lose(cell(1, 1, 1)))
      .expect(tx.epoch == 2 and rx.epoch == 0 and stranded
              and not(propNoStrand) and not(propOneAhead))
}
