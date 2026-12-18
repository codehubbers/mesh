// SPDX-License-Identifier: Apache-2.0

//! Shared input and expected output for the reference and production machines.
use serde::Deserialize;
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Vector file format
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VectorFile {
    #[serde(rename = "$schema")]
    _schema: String,
    #[serde(rename = "name")]
    _name: String,
    pub spec: String,
    #[serde(rename = "header")]
    _header: Vec<String>,
    pub spec_parameters: SpecParameters,
    pub parameters: Parameters,
    pub notes: BTreeMap<String, String>,
    pub number_of_tests: usize,
    pub tests: Vec<Test>,
}

/// Values stated by WIRE_FORMAT.md itself.
#[derive(Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct SpecParameters {
    pub epoch_shift: u32,
    pub messages_per_epoch: u64,
    pub rekey_interval_ms: u64,
    pub grace_cap_ms: u64,
}

/// Values the spec leaves open; the vectors are relative to these choices.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Parameters {
    pub replay_window: u64,
    pub grace_clock_start: String,
    pub grace_boundary: String,
    pub retained_prev_epochs: u64,
    pub next_key_derivation: String,
    pub next_key_fail_limit: u32,
    pub next_key_fail_window_ms: u64,
    pub next_key_fail_window: String,
    pub timer_boundary: String,
    pub timer_restart: String,
    pub held_timer_release: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "role", rename_all = "snake_case")]
pub enum Test {
    Receiver {
        id: String,
        required_case: Option<u8>,
        comment: String,
        spec_ref: String,
        flags: Vec<String>,
        initial_state: ReceiverInitial,
        events: Vec<ReceiverEvent>,
    },
    Sender {
        id: String,
        required_case: Option<u8>,
        comment: String,
        spec_ref: String,
        flags: Vec<String>,
        initial_state: SenderState,
        events: Vec<SenderEvent>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiverInitial {
    pub current_epoch: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "event", rename_all = "snake_case")]
pub enum ReceiverEvent {
    Cell {
        t_ms: u64,
        nonce: String,
        auth_ok: bool,
        #[serde(default, rename = "comment")]
        _comment: Option<String>,
        expect: CellExpect,
    },
    Tick {
        t_ms: u64,
        #[serde(default, rename = "comment")]
        _comment: Option<String>,
        expect: StateExpect,
    },
    Rehandshake {
        t_ms: u64,
        #[serde(default, rename = "comment")]
        _comment: Option<String>,
        expect: StateExpect,
    },
}

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Accept,
    DropReplay,
    DropEpochJump,
    DropAuthFail,
    DropRateLimited,
}

/// Which key an AEAD verification was attempted under, if any. `None` means
/// the cell was rejected before decryption.
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AeadKey {
    None,
    Current,
    Prev,
    Next,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellExpect {
    pub verdict: Verdict,
    pub aead_key: AeadKey,
    pub state: ReceiverStateView,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateExpect {
    pub state: ReceiverStateView,
}

/// The externally meaningful projection of receiver state.
#[derive(Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReceiverStateView {
    pub current_epoch: u64,
    pub highest_nonce: Option<String>,
    pub prev_epoch: Option<u64>,
    pub prev_expires_at_ms: Option<u64>,
    pub next_key_epoch: Option<u64>,
    pub next_key_failures: u32,
}

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SenderState {
    pub current_epoch: u64,
    pub next_seq: u64,
    pub epoch_started_at_ms: u64,
    pub peer_live: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "event", rename_all = "snake_case")]
pub enum SenderEvent {
    Send {
        t_ms: u64,
        #[serde(default, rename = "comment")]
        _comment: Option<String>,
        expect: SenderExpect,
    },
    Tick {
        t_ms: u64,
        #[serde(default, rename = "comment")]
        _comment: Option<String>,
        expect: SenderExpect,
    },
    PeerAuthenticated {
        t_ms: u64,
        #[serde(default, rename = "comment")]
        _comment: Option<String>,
        expect: SenderExpect,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SenderExpect {
    #[serde(default)]
    pub emitted_nonce: Option<String>,
    pub rekeyed: bool,
    pub timer_held: bool,
    pub state: SenderState,
}

pub fn load() -> VectorFile {
    serde_json::from_str(include_str!("../../../vectors/rekey.json")).expect("invalid rekey.json")
}
