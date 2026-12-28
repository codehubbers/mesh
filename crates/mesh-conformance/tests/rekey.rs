// SPDX-License-Identifier: Apache-2.0

//! Runs `vectors/rekey.json` against a minimal reference epoch state machine.
//!
//! The state machine below exists only to prove that the vectors are
//! self-consistent with the "Rekey and key epochs" section of WIRE_FORMAT.md.
//! It is pure and deterministic: no crypto (whether a cell authenticates under
//! the key for its epoch is the vector's `auth_ok` input), no I/O, no clock
//! (time is the vector's `t_ms`). Each branch quotes the spec rule it
//! implements; choices the spec leaves open come from the file's `parameters`.

mod common;

use std::collections::{BTreeMap, BTreeSet, HashSet};

use common::{assert_spec_ref, parse_nonce, read_repo_file};
use mesh_conformance::rekey::*;

// ---------------------------------------------------------------------------
// Reference receiver
// ---------------------------------------------------------------------------

/// Sliding replay window over the full 64-bit nonce of one epoch.
#[derive(Clone, Default)]
struct ReplayWindow {
    highest: Option<u64>,
    seen: BTreeSet<u64>,
}

impl ReplayWindow {
    /// "Old cells that fall outside the window are dropped before decryption,
    /// which is also our replay protection." (Why the nonce is on the wire)
    fn is_replay(&self, nonce: u64, size: u64) -> bool {
        match self.highest {
            None => false,
            Some(highest) if nonce > highest => false,
            Some(highest) if highest - nonce >= size => true,
            Some(_) => self.seen.contains(&nonce),
        }
    }

    fn mark(&mut self, nonce: u64, size: u64) {
        let highest = self.highest.map_or(nonce, |h| h.max(nonce));
        self.highest = Some(highest);
        self.seen.insert(nonce);
        self.seen.retain(|&n| highest - n < size);
    }
}

struct PrevEpoch {
    epoch: u64,
    window: ReplayWindow,
    expires_at_ms: u64,
}

struct Receiver {
    spec: SpecParameters,
    params: Parameters,
    current_epoch: u64,
    window: ReplayWindow,
    prev: Option<PrevEpoch>,
    next_key_epoch: Option<u64>,
}

impl Receiver {
    fn new(spec: SpecParameters, params: Parameters, current_epoch: u64) -> Self {
        Self {
            spec,
            params,
            current_epoch,
            window: ReplayWindow::default(),
            prev: None,
            next_key_epoch: None,
        }
    }

    /// "Once the grace cap expires, both prev_key and the old epoch's replay
    /// state are discarded" and "The grace cap is non-extendable".
    fn expire_prev(&mut self, t_ms: u64) {
        if self.prev.as_ref().is_some_and(|p| t_ms >= p.expires_at_ms) {
            self.prev = None;
        }
    }

    /// "Upon completing a full re-handshake ... all prior directional state ...
    /// is zeroized and discarded" and the new direction starts at "epoch = 0,
    /// sequence = 0 with a fresh replay window".
    fn rehandshake(&mut self) {
        *self = Self::new(self.spec, self.params.clone(), 0);
    }

    fn on_cell(&mut self, t_ms: u64, nonce: u64, auth_ok: bool) -> (Verdict, AeadKey) {
        let size = self.params.replay_window;
        // "the key epoch is derived directly from the upper 48 bits of the
        // nonce (epoch = nonce >> 16)"
        let epoch = nonce >> self.spec.epoch_shift;
        let current = self.current_epoch;

        if epoch > current + 1 {
            // "Forward epoch jumps are capped at current_epoch + 1 (larger
            // jumps are dropped before decryption)."
            return (Verdict::DropEpochJump, AeadKey::None);
        }

        if epoch == current + 1 {
            self.next_key_epoch = Some(epoch);
            if !auth_ok {
                // "A forged future nonce costs at most one cached AEAD check,
                // and the only state it can change is the next_key cache."
                return (Verdict::DropAuthFail, AeadKey::Next);
            }
            // "incoming epoch transitions are strictly wire-driven by the
            // first authenticated cell from the new epoch." The old key and
            // its window become prev ("retains prev_key together with the old
            // epoch's replay window"); a single prev slot is kept.
            let old_window = std::mem::take(&mut self.window);
            self.prev = Some(PrevEpoch {
                epoch: current,
                window: old_window,
                expires_at_ms: t_ms + self.spec.grace_cap_ms,
            });
            self.window.mark(nonce, size);
            self.current_epoch = epoch;
            // "Any cached speculative next_key is also cleared as soon as the
            // direction commits an epoch transition (promoting it to the
            // active key)".
            self.next_key_epoch = None;
            return (Verdict::Accept, AeadKey::Next);
        }

        if epoch == current {
            if self.window.is_replay(nonce, size) {
                return (Verdict::DropReplay, AeadKey::None);
            }
            if !auth_ok {
                // "mutated only after AEAD authentication succeeds"
                return (Verdict::DropAuthFail, AeadKey::Current);
            }
            self.window.mark(nonce, size);
            return (Verdict::Accept, AeadKey::Current);
        }

        // epoch < current
        match self.prev.as_mut() {
            Some(prev) if prev.epoch == epoch => {
                // "A delayed old-epoch cell arriving within the grace cap is
                // first checked against the old epoch's replay window before
                // decryption, and only then authenticated against prev_key."
                if prev.window.is_replay(nonce, size) {
                    return (Verdict::DropReplay, AeadKey::None);
                }
                if !auth_ok {
                    return (Verdict::DropAuthFail, AeadKey::Prev);
                }
                prev.window.mark(nonce, size);
                (Verdict::Accept, AeadKey::Prev)
            }
            // "any cell from an older epoch fails closed as a replay, even if
            // it would otherwise have decrypted."
            _ => (Verdict::DropReplay, AeadKey::None),
        }
    }

    fn view(&self) -> ReceiverStateView {
        ReceiverStateView {
            current_epoch: self.current_epoch,
            highest_nonce: self.window.highest.map(|n| format!("0x{n:016x}")),
            prev_epoch: self.prev.as_ref().map(|p| p.epoch),
            prev_expires_at_ms: self.prev.as_ref().map(|p| p.expires_at_ms),
            next_key_epoch: self.next_key_epoch,
        }
    }
}

// ---------------------------------------------------------------------------
// Reference sender
// ---------------------------------------------------------------------------

struct Sender {
    spec: SpecParameters,
    state: SenderState,
}

/// What one event did, next to the new state.
#[derive(Debug, Default, PartialEq, Eq)]
struct SenderOutcome {
    emitted: Option<u64>,
    rekeyed: bool,
    timer_held: bool,
    rehandshake_required: bool,
}

impl Sender {
    /// Enter the next epoch: "starts the next epoch at sequence 0
    /// (nonce = (current_epoch + 1) << 16)". The rekey timer and the ACK
    /// flag are both scoped to the epoch ("since entering current_epoch").
    fn advance(&mut self, t_ms: u64) {
        self.state.current_epoch += 1;
        self.state.next_seq = Some(0);
        self.state.epoch_started_at_ms = t_ms;
        self.state.epoch_acked = false;
    }

    fn timer_due(&self, t_ms: u64) -> bool {
        t_ms - self.state.epoch_started_at_ms >= self.spec.rekey_interval_ms
    }

    fn on_event(&mut self, t_ms: u64, event: &SenderEvent) -> SenderOutcome {
        let stopped = SenderOutcome {
            rehandshake_required: true,
            ..SenderOutcome::default()
        };
        // "Once it has stopped, a later confirmation does not cancel the
        // re-handshake."
        if self.state.next_seq.is_none() {
            return stopped;
        }
        let mut rekeys = 0;
        if let SenderEvent::EpochAck { epoch, .. } = event {
            self.state.epoch_acked |=
                *epoch == self.state.current_epoch && self.state.next_seq.is_some_and(|n| n > 0);
        }
        if self.timer_due(t_ms) && self.state.epoch_acked {
            self.advance(t_ms);
            rekeys += 1;
        }
        let mut emitted = None;
        if matches!(event, SenderEvent::Send { .. }) {
            let seq = self.state.next_seq.expect("checked above");
            let last = seq == self.spec.messages_per_epoch - 1;
            if last && !self.state.epoch_acked {
                self.state.next_seq = None;
                return stopped;
            }
            emitted = Some((self.state.current_epoch << self.spec.epoch_shift) | seq);
            if last {
                self.advance(t_ms);
                rekeys += 1;
            } else {
                self.state.next_seq = Some(seq + 1);
            }
        }
        assert!(rekeys <= 1, "at most one Rekey() per event");
        let held = self.timer_due(t_ms) && !self.state.epoch_acked;
        SenderOutcome {
            emitted,
            rekeyed: rekeys == 1,
            timer_held: held,
            rehandshake_required: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

fn check_monotonic(id: &str, last: &mut u64, t_ms: u64) {
    assert!(t_ms >= *last, "{id}: t_ms must not go backwards");
    *last = t_ms;
}

fn run_receiver(
    id: &str,
    spec: SpecParameters,
    params: &Parameters,
    initial: &ReceiverInitial,
    events: &[ReceiverEvent],
) {
    let mut rx = Receiver::new(spec, params.clone(), initial.current_epoch);
    let mut last = 0;
    for (index, event) in events.iter().enumerate() {
        match event {
            ReceiverEvent::Cell {
                t_ms,
                nonce,
                auth_ok,
                expect,
                ..
            } => {
                check_monotonic(id, &mut last, *t_ms);
                rx.expire_prev(*t_ms);
                let (verdict, key) = rx.on_cell(*t_ms, parse_nonce(nonce), *auth_ok);
                assert_eq!(verdict, expect.verdict, "{id} event {index}: verdict");
                assert_eq!(key, expect.aead_key, "{id} event {index}: aead_key");
                assert_eq!(rx.view(), expect.state, "{id} event {index}: state");
            }
            ReceiverEvent::Tick { t_ms, expect, .. } => {
                check_monotonic(id, &mut last, *t_ms);
                rx.expire_prev(*t_ms);
                assert_eq!(rx.view(), expect.state, "{id} event {index}: state");
            }
            ReceiverEvent::Rehandshake { t_ms, expect, .. } => {
                check_monotonic(id, &mut last, *t_ms);
                rx.rehandshake();
                assert_eq!(rx.view(), expect.state, "{id} event {index}: state");
            }
        }
    }
}

fn run_sender(id: &str, spec: SpecParameters, initial: SenderState, events: &[SenderEvent]) {
    let mut tx = Sender {
        spec,
        state: initial,
    };
    let mut last = 0;
    for (index, event) in events.iter().enumerate() {
        let (SenderEvent::Send { t_ms, expect, .. }
        | SenderEvent::Tick { t_ms, expect, .. }
        | SenderEvent::EpochAck { t_ms, expect, .. }) = event;
        check_monotonic(id, &mut last, *t_ms);
        let want = SenderOutcome {
            emitted: expect.emitted_nonce.as_deref().map(parse_nonce),
            rekeyed: expect.rekeyed,
            timer_held: expect.timer_held,
            rehandshake_required: expect.rehandshake_required,
        };
        assert_eq!(tx.on_event(*t_ms, event), want, "{id} event {index}");
        assert_eq!(tx.state, expect.state, "{id} event {index}: state");
    }
}

#[test]
fn spec_parameters_match_wire_format_v1() {
    let file = load();
    assert_eq!(file.spec, "WIRE_FORMAT.md");
    // "epoch = nonce >> 16", "every 2 minutes or 2^16 messages",
    // "Previous-key grace cap: 10 seconds".
    assert_eq!(file.spec_parameters.epoch_shift, 16);
    assert_eq!(file.spec_parameters.messages_per_epoch, 1 << 16);
    assert_eq!(file.spec_parameters.rekey_interval_ms, 120_000);
    assert_eq!(file.spec_parameters.grace_cap_ms, 10_000);
}

#[test]
fn declared_gap_choices_are_the_ones_the_reference_implements() {
    let p = load().parameters;
    assert!(p.replay_window > 0);
    assert_eq!(p.grace_clock_start, "receiver_commit");
    assert_eq!(p.grace_boundary, "expired_at_deadline");
    assert_eq!(p.retained_prev_epochs, 1);
    assert_eq!(p.next_key_derivation, "lazy");
    assert_eq!(p.timer_boundary, "due_at_interval");
    assert_eq!(p.timer_restart, "every_epoch_entry");
    assert_eq!(p.held_timer_release, "on_epoch_ack");
}

#[test]
fn every_vector_is_well_formed_and_all_required_cases_are_covered() {
    let file = load();
    let spec_text = read_repo_file("WIRE_FORMAT.md");
    assert_eq!(file.number_of_tests, file.tests.len());
    let mut ids = HashSet::new();
    let mut cases = BTreeMap::<u8, BTreeSet<&str>>::new();
    for test in &file.tests {
        let (role, id, case, comment, spec_ref, flags) = match test {
            Test::Receiver {
                id,
                required_case,
                comment,
                spec_ref,
                flags,
                ..
            } => ("receiver", id, required_case, comment, spec_ref, flags),
            Test::Sender {
                id,
                required_case,
                comment,
                spec_ref,
                flags,
                ..
            } => ("sender", id, required_case, comment, spec_ref, flags),
        };
        assert!(ids.insert(id.clone()), "duplicate id {id}");
        assert!(!comment.is_empty(), "{id}: empty comment");
        assert_spec_ref(id, spec_ref, &spec_text);
        for flag in flags {
            assert!(
                file.notes.contains_key(flag),
                "{id}: flag {flag} has no note"
            );
        }
        if let Some(case) = case {
            cases.entry(*case).or_default().insert(role);
        }
    }
    // WIRE_FORMAT.md "Required test vectors" lists twelve cases.
    assert!(cases.keys().copied().eq(1..=12), "{:?}", cases.keys());
    // Cases 1 and 7 constrain both the sender and the receiver.
    for case in [1, 7] {
        assert_eq!(cases[&case].len(), 2, "case {case} needs both roles");
    }
}

#[test]
fn every_vector_matches_the_reference_state_machine() {
    let file = load();
    assert!(!file.tests.is_empty());
    for test in &file.tests {
        match test {
            Test::Receiver {
                id,
                initial_state,
                events,
                ..
            } => run_receiver(
                id,
                file.spec_parameters,
                &file.parameters,
                initial_state,
                events,
            ),
            Test::Sender {
                id,
                initial_state,
                events,
                ..
            } => run_sender(id, file.spec_parameters, *initial_state, events),
        }
    }
}
