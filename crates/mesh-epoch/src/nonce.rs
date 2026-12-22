// SPDX-License-Identifier: Apache-2.0

/// The on-wire counter: a 48-bit key epoch above a 16-bit sequence number.
///
/// Both are little-endian on the wire, so in the cell header the sequence is
/// bytes 20 to 21 and the epoch is bytes 22 to 27.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Nonce(u64);

impl Nonce {
    /// The highest epoch 48 bits can name.
    pub(crate) const MAX_EPOCH: u64 = (1 << 48) - 1;

    /// 2^64 - 1, which Noise sets aside for `Rekey()` and never uses for a
    /// message. A cell carrying it is invalid whatever its tag says.
    pub(crate) const RESERVED: Self = Self(u64::MAX);

    /// The last nonce a message may use.
    pub(crate) const LAST_USABLE: Self = Self(u64::MAX - 1);

    /// Reads a nonce as it appears in a cell header.
    pub(crate) const fn from_u64(value: u64) -> Self {
        Self(value)
    }

    /// Builds a nonce from its parts, or `None` if the epoch needs more than
    /// 48 bits.
    pub(crate) const fn from_parts(epoch: u64, sequence: u16) -> Option<Self> {
        if epoch > Self::MAX_EPOCH {
            return None;
        }
        Some(Self((epoch << 16) | sequence as u64))
    }

    /// The whole counter.
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// The key epoch, `nonce >> 16`.
    pub const fn epoch(self) -> u64 {
        self.0 >> 16
    }

    /// The sequence number inside the epoch, `nonce & 0xFFFF`.
    pub const fn sequence(self) -> u16 {
        self.0 as u16
    }

    /// The 96-bit AEAD nonce, encoded as Noise does for ChaChaPoly: four zero
    /// bytes, then the counter in little-endian order.
    pub(crate) const fn to_aead_nonce(self) -> [u8; 12] {
        let [a, b, c, d, e, f, g, h] = self.0.to_le_bytes();
        [0, 0, 0, 0, a, b, c, d, e, f, g, h]
    }
}
