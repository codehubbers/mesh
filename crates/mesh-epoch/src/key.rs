// SPDX-License-Identifier: Apache-2.0

use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Size of a transport key, in bytes.
pub const KEY_SIZE: usize = 32;

/// A key for one direction and one epoch.
///
/// It cannot be cloned, prints as redacted, and is overwritten with zeros when
/// dropped. Moving a value in Rust may leave a copy of its bytes behind on the
/// stack, and safe code cannot reach that copy, so zeroizing narrows the window
/// for a memory dump without closing it.
pub struct TransportKey(Zeroizing<[u8; KEY_SIZE]>);

impl TransportKey {
    /// Takes raw key bytes, normally one half of a Noise `Split()`.
    ///
    /// Arrays are copied, so the caller still has to wipe its own.
    pub fn from_bytes(bytes: [u8; KEY_SIZE]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The raw key. Named so that every use stands out in review.
    pub(crate) fn expose_secret(&self) -> &[u8; KEY_SIZE] {
        &self.0
    }

    /// Compares two keys without stopping at the first difference.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        let pairs = self.0.iter().zip(other.0.iter());
        pairs.fold(0, |diff, (a, b)| diff | (a ^ b)) == 0
    }
}

impl From<Zeroizing<[u8; KEY_SIZE]>> for TransportKey {
    fn from(bytes: Zeroizing<[u8; KEY_SIZE]>) -> Self {
        Self(bytes)
    }
}

// The field does the work; this only states it for callers.
impl ZeroizeOnDrop for TransportKey {}

impl core::fmt::Debug for TransportKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TransportKey(<redacted>)")
    }
}
