// SPDX-License-Identifier: Apache-2.0

/// A reading of the caller's monotonic clock, in milliseconds.
///
/// Only differences matter, so the zero point is the caller's choice. The
/// state machines clamp: a reading earlier than one they have already seen
/// counts as the latest one. A clock that steps backwards therefore cannot bring
/// an expired key back. Until it catches up, though, time stands still: the
/// previous key stays, the rekey timer waits, and a used-up rate limit does not
/// reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Instant(u64);

impl Instant {
    /// Wraps a millisecond reading.
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    /// The reading in milliseconds.
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    pub(crate) const fn plus(self, millis: u64) -> Self {
        Self(self.0.saturating_add(millis))
    }

    pub(crate) const fn millis_since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}
