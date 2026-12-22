// SPDX-License-Identifier: Apache-2.0

/// The timing parameters a wire version fixes.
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
}

impl Params {
    /// Wire version 1.
    pub(crate) const V1: Self = Self {
        rekey_interval_ms: 120_000,
        grace_cap_ms: 10_000,
    };
}
