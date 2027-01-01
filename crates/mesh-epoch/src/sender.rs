// SPDX-License-Identifier: Apache-2.0

use mesh_wire::{Cell, CellType, ParseError, ROUTING_CONTEXT_SIZE, VERSION_V1};
use zeroize::Zeroizing;

use crate::cipher::{CipherError, TransportCipher};
use crate::params::Params;
use crate::{Instant, Nonce, PLAINTEXT_SIZE, TransportKey};

/// Why a sender could not seal a cell or run its timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SendError {
    /// The count boundary was reached without a current-epoch ACK. Start a fresh handshake immediately.
    RehandshakeRequired,
    /// Every nonce is spent. Only a full re-handshake helps.
    NonceSpaceExhausted,
    /// The cipher refused. ChaCha20-Poly1305 never causes this.
    CipherFailure,
    /// The codec refused to build a version 1 transport cell. This does not
    /// happen with the current codec.
    Cell(ParseError),
}

impl From<CipherError> for SendError {
    fn from(_: CipherError) -> Self {
        Self::CipherFailure
    }
}

impl core::fmt::Display for SendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::RehandshakeRequired => {
                f.write_str("epoch unacknowledged at count limit, re-handshake needed")
            }
            Self::NonceSpaceExhausted => f.write_str("nonce space exhausted, re-handshake needed"),
            Self::CipherFailure => f.write_str("cipher operation failed"),
            Self::Cell(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for SendError {}

/// What the rekey timer did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerOutcome {
    /// Not due yet.
    Idle,
    /// Due, and the sender entered the next epoch.
    Rekeyed,
    /// Due, but the peer has yet to acknowledge this epoch.
    Held,
}

/// Everything about the outgoing direction that is not secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SenderState {
    /// The epoch the next cell will use.
    pub current_epoch: u64,
    /// Its sequence number, or `None` when a new handshake is required.
    pub next_sequence: Option<u16>,
    /// When the sender entered this epoch.
    pub epoch_started_at: Instant,
    /// Whether the peer has acknowledged this sending epoch.
    pub epoch_acked: bool,
    /// Whether the timer is due but waiting for the peer.
    pub timer_held: bool,
}

/// Drives one outgoing direction of a session.
///
/// Both rekey triggers require an authenticated echo of this epoch.
pub(crate) struct Sender<C> {
    cipher: C,
    params: Params,
    session_id: [u8; ROUTING_CONTEXT_SIZE],
    now: Instant,
    key: TransportKey,
    epoch: u64,
    next_sequence: Option<u16>,
    epoch_started_at: Instant,
    epoch_acked: bool,
}

impl<C: TransportCipher> Sender<C> {
    /// Starts a direction at nonce 0, as every handshake does.
    ///
    /// Give each key to one sender, once.
    pub(crate) fn new(
        cipher: C,
        key: TransportKey,
        session_id: [u8; ROUTING_CONTEXT_SIZE],
        params: Params,
        now: Instant,
    ) -> Self {
        Self::starting_at(cipher, key, session_id, Nonce::from_u64(0), params, now)
    }

    /// Starts at an arbitrary nonce.
    ///
    /// Only tests begin mid-session. A sequence above 0 stands for that many
    /// cells already sent in the epoch, so a confirmation of it counts at once.
    pub(crate) fn starting_at(
        cipher: C,
        key: TransportKey,
        session_id: [u8; ROUTING_CONTEXT_SIZE],
        first: Nonce,
        params: Params,
        now: Instant,
    ) -> Self {
        Self {
            cipher,
            params,
            session_id,
            now,
            key,
            epoch: first.epoch(),
            next_sequence: (first != Nonce::RESERVED).then_some(first.sequence()),
            epoch_started_at: now,
            epoch_acked: false,
        }
    }

    /// Seals one plaintext into a cell.
    ///
    /// Runs the timer first, so a due rekey happens before the cell and not
    /// after it. If this returns an error, no nonce was used, though the timer
    /// may have moved the sender into the next epoch.
    pub(crate) fn seal(
        &mut self,
        plaintext: &[u8; PLAINTEXT_SIZE],
        now: Instant,
    ) -> Result<Cell, SendError> {
        self.tick(now)?;
        let sequence = self.next_sequence.ok_or(SendError::NonceSpaceExhausted)?;
        let nonce =
            Nonce::from_parts(self.epoch, sequence).ok_or(SendError::NonceSpaceExhausted)?;

        // From here on, everything that can fail comes before the nonce is spent.
        // If the rekey after the last sequence number ran after the seal and
        // failed, the nonce would be spent but still be next in line.
        let following_key = if sequence == u16::MAX {
            if !self.epoch_acked {
                // Terminal even if a late echo arrives. No cell was sealed.
                self.next_sequence = None;
                return Err(SendError::RehandshakeRequired);
            }
            Some(self.cipher.rekey(&self.key)?)
        } else {
            None
        };
        let mut cell = Cell::new(VERSION_V1, CellType::Transport).map_err(SendError::Cell)?;
        cell.set_routing_context(&self.session_id);
        cell.set_nonce(nonce.as_u64());
        let mut buffer = Zeroizing::new(*plaintext);
        let tag = self
            .cipher
            .seal(&self.key, nonce, cell.header(), &mut buffer)?;
        let (ciphertext, sealed_tag) = cell.payload_mut().split_at_mut(PLAINTEXT_SIZE);
        ciphertext.copy_from_slice(buffer.as_slice());
        sealed_tag.copy_from_slice(&tag);

        match following_key {
            Some(key) => self.enter_next_epoch(key),
            None if nonce == Nonce::LAST_USABLE => self.next_sequence = None,
            None => self.next_sequence = sequence.checked_add(1),
        }
        Ok(cell)
    }

    /// Lets time pass and runs the rekey timer if it is due.
    pub(crate) fn tick(&mut self, now: Instant) -> Result<TimerOutcome, SendError> {
        self.now = self.now.max(now);
        if self.next_sequence.is_none() {
            // The final epoch ends one sequence earlier (reserved nonce).
            return Err(if self.epoch == Nonce::MAX_EPOCH {
                SendError::NonceSpaceExhausted
            } else {
                SendError::RehandshakeRequired
            });
        }
        if !self.timer_due() {
            return Ok(TimerOutcome::Idle);
        }
        if !self.epoch_acked {
            return Ok(TimerOutcome::Held);
        }
        if self.epoch == Nonce::MAX_EPOCH {
            // No epoch is left to move to, and staying would outlive the rekey
            // interval.
            self.next_sequence = None;
            return Err(SendError::NonceSpaceExhausted);
        }
        let key = self.cipher.rekey(&self.key)?;
        self.enter_next_epoch(key);
        Ok(TimerOutcome::Rekeyed)
    }

    pub(crate) fn on_epoch_ack(
        &mut self,
        epoch: u64,
        now: Instant,
    ) -> Result<TimerOutcome, SendError> {
        if epoch == self.epoch && self.next_sequence.is_some_and(|seq| seq != 0) {
            self.epoch_acked = true;
        }
        self.tick(now)
    }

    fn enter_next_epoch(&mut self, key: TransportKey) {
        self.key = key;
        self.epoch += 1;
        self.next_sequence = Some(0);
        self.epoch_started_at = self.now;
        self.epoch_acked = false;
    }
}

impl<C> Sender<C> {
    /// The non-secret state.
    pub(crate) fn state(&self) -> SenderState {
        SenderState {
            current_epoch: self.epoch,
            next_sequence: self.next_sequence,
            epoch_started_at: self.epoch_started_at,
            epoch_acked: self.epoch_acked,
            timer_held: self.next_sequence.is_some() && self.timer_due() && !self.epoch_acked,
        }
    }

    fn timer_due(&self) -> bool {
        self.now.millis_since(self.epoch_started_at) >= self.params.rekey_interval_ms
    }
}
