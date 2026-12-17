// SPDX-License-Identifier: Apache-2.0

/// The timing and rate parameters a wire version fixes.
///
/// The epoch length (2^16 messages) is not here because it is structural: it
/// is the width of the sequence field inside the nonce.
///
/// Not exported. The version byte selects the whole set, so a caller has nothing
/// to choose; only tests build other values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Params {
    /// How long a sender stays in an epoch before its timer is due.
    pub(crate) rekey_interval_ms: u64,
    /// How long a receiver keeps the previous key after leaving its epoch.
    ///
    /// The cap starts when the receiver commits the new epoch. The key is gone
    /// at exactly that instant plus the cap, not one tick later.
    pub(crate) grace_cap_ms: u64,
    /// Failed checks against the speculative next key allowed per window.
    ///
    /// WIRE_FORMAT.md requires a rate limit but gives no numbers.
    pub(crate) next_key_fail_limit: u32,
    /// Length of that window, counted from its first failure.
    pub(crate) next_key_fail_window_ms: u64,
}

impl Params {
    /// Wire version 1.
    ///
    /// The rekey interval and the grace cap come from WIRE_FORMAT.md. The two
    /// rate-limit values are not in the spec; they are the ones the proposed
    /// conformance vectors declare.
    pub(crate) const V1: Self = Self {
        rekey_interval_ms: 120_000,
        grace_cap_ms: 10_000,
        next_key_fail_limit: 4,
        next_key_fail_window_ms: 1_000,
    };
}
