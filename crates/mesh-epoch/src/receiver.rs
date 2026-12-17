// SPDX-License-Identifier: Apache-2.0

use mesh_wire::{Cell, CellType, ROUTING_CONTEXT_SIZE};
use zeroize::Zeroizing;

use crate::cipher::{TAG_SIZE, TransportCipher};
use crate::params::Params;
use crate::replay::ReplayWindow;
use crate::{Instant, Nonce, PLAINTEXT_SIZE, TransportKey};

/// Why a cell was dropped.
///
/// For logs and tests. None of these should be reported to whoever sent the
/// cell: a node stays silent to anything it cannot authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reject {
    /// Not a transport cell.
    NotTransport,
    /// The routing context names another session.
    WrongSession,
    /// The nonce is 2^64 - 1, which no message may use.
    ReservedNonce,
    /// More than one epoch ahead of the current one.
    EpochJump,
    /// Already accepted, behind the replay window, or from an epoch whose key
    /// is gone.
    Replay,
    /// Too many recent failures against the next key.
    RateLimited,
    /// The AEAD tag did not verify.
    AuthFailed,
    /// The next key could not be derived. ChaCha20-Poly1305 never causes this.
    CipherFailure,
}

impl core::fmt::Display for Reject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotTransport => "not a transport cell",
            Self::WrongSession => "cell belongs to another session",
            Self::ReservedNonce => "nonce 2^64 - 1 is reserved",
            Self::EpochJump => "more than one epoch ahead",
            Self::Replay => "replayed or expired nonce",
            Self::RateLimited => "next-key checks are rate limited",
            Self::AuthFailed => "authentication failed",
            Self::CipherFailure => "next key derivation failed",
        })
    }
}

impl core::error::Error for Reject {}

/// Which key a cell authenticated under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeySlot {
    /// The active key.
    Current,
    /// The previous epoch's key, still inside its grace cap.
    Previous,
    /// The next key. This cell moved the receiver into its epoch.
    Next,
}

/// An authenticated cell. The plaintext is zeroized when this is dropped.
pub struct Opened {
    nonce: Nonce,
    slot: KeySlot,
    plaintext: Plaintext,
}

type Plaintext = Zeroizing<[u8; PLAINTEXT_SIZE]>;

impl Opened {
    /// The nonce the cell carried.
    pub const fn nonce(&self) -> Nonce {
        self.nonce
    }

    /// The key it authenticated under.
    pub const fn slot(&self) -> KeySlot {
        self.slot
    }

    /// The decrypted payload, inner framing and padding included.
    pub fn plaintext(&self) -> &[u8; PLAINTEXT_SIZE] {
        &self.plaintext
    }
}

impl core::fmt::Debug for Opened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Opened")
            .field("nonce", &self.nonce)
            .field("slot", &self.slot)
            .field("plaintext", &"<redacted>")
            .finish()
    }
}

/// Everything about the incoming direction that is not secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceiverState {
    /// The active epoch.
    pub current_epoch: u64,
    /// The highest nonce accepted in the active epoch.
    pub highest_nonce: Option<Nonce>,
    /// The epoch whose key and replay window are retained.
    pub prev_epoch: Option<u64>,
    /// When they are discarded.
    pub prev_expires_at: Option<Instant>,
    /// The epoch of the cached next key.
    pub next_key_epoch: Option<u64>,
    /// Failed checks against it since the rate-limit window opened. Once that
    /// window has run out the count no longer blocks anything, but it is only
    /// reset when the next cell claiming the next epoch arrives.
    pub next_key_failures: u32,
}

/// One epoch's key together with the replay window that guards it.
struct Epoch {
    number: u64,
    key: TransportKey,
    window: ReplayWindow,
}

impl Epoch {
    const fn new(number: u64, key: TransportKey) -> Self {
        Self {
            number,
            key,
            window: ReplayWindow::new(),
        }
    }

    /// Replay check, then one AEAD verification, then the window update. The
    /// only way any key opens a cell.
    fn open<C: TransportCipher>(
        &mut self,
        cipher: &C,
        nonce: Nonce,
        cell: &Cell,
    ) -> Result<Plaintext, Reject> {
        let fresh = self.window.check(nonce).map_err(|_| Reject::Replay)?;

        let (ciphertext, sealed_tag) = cell.payload().split_at(PLAINTEXT_SIZE);
        let mut buffer = Zeroizing::new([0u8; PLAINTEXT_SIZE]);
        buffer.copy_from_slice(ciphertext);
        let mut tag = [0u8; TAG_SIZE];
        tag.copy_from_slice(sealed_tag);
        cipher
            .open(&self.key, nonce, cell.header(), &mut buffer, &tag)
            .map_err(|_| Reject::AuthFailed)?;

        self.window.mark(fresh);
        Ok(buffer)
    }
}

/// The epoch we just left. Dropping it zeroizes the key and the window at once.
struct Previous {
    epoch: Epoch,
    expires_at: Instant,
}

/// Tracks one incoming direction of a session.
///
/// Epochs are driven by the wire: the receiver moves forward only when a cell
/// from the next epoch authenticates, never on its own clock. A re-handshake
/// means building a new receiver. Dropping the old one zeroizes its current,
/// previous and cached next keys, and their replay windows.
pub(crate) struct Receiver<C> {
    cipher: C,
    params: Params,
    session_id: [u8; ROUTING_CONTEXT_SIZE],
    now: Instant,
    current: Epoch,
    previous: Option<Previous>,
    next: Option<Epoch>,
    failures: u32,
    first_failure_at: Option<Instant>,
}

impl<C: TransportCipher> Receiver<C> {
    /// Starts a direction at epoch 0, as every handshake does.
    pub(crate) fn new(
        cipher: C,
        key: TransportKey,
        session_id: [u8; ROUTING_CONTEXT_SIZE],
        params: Params,
        now: Instant,
    ) -> Self {
        Self::starting_at(cipher, key, session_id, 0, params, now)
    }

    /// Starts at an arbitrary epoch with an empty replay window.
    ///
    /// Only tests begin mid-session. An epoch above [`Nonce::MAX_EPOCH`] does not
    /// exist and is read as that one.
    pub(crate) fn starting_at(
        cipher: C,
        key: TransportKey,
        session_id: [u8; ROUTING_CONTEXT_SIZE],
        epoch: u64,
        params: Params,
        now: Instant,
    ) -> Self {
        Self {
            cipher,
            params,
            session_id,
            now,
            current: Epoch::new(epoch.min(Nonce::MAX_EPOCH), key),
            previous: None,
            next: None,
            failures: 0,
            first_failure_at: None,
        }
    }

    /// Lets time pass, discarding the previous key once its cap is reached.
    ///
    /// [`Receiver::open`] does this too, but a direction that has gone quiet
    /// receives no cells. Call it on a timer so the old key still goes away.
    pub(crate) fn tick(&mut self, now: Instant) {
        self.now = self.now.max(now);
        if self
            .previous
            .as_ref()
            .is_some_and(|previous| self.now >= previous.expires_at)
        {
            self.previous = None;
        }
    }

    /// Authenticates and decrypts one cell.
    ///
    /// On any error the epoch, the keys and the replay windows are what
    /// [`Receiver::tick`] alone would have left. A cell claiming the next epoch
    /// can additionally cache that epoch's key and count one failure.
    pub(crate) fn open(&mut self, cell: &Cell, now: Instant) -> Result<Opened, Reject> {
        self.tick(now);

        if cell.cell_type() != CellType::Transport {
            return Err(Reject::NotTransport);
        }
        if cell.routing_context() != &self.session_id {
            return Err(Reject::WrongSession);
        }
        let nonce = Nonce::from_u64(cell.nonce());
        if nonce == Nonce::RESERVED {
            return Err(Reject::ReservedNonce);
        }

        let epoch = nonce.epoch();
        let current = self.current.number;
        let (slot, plaintext) = if epoch > current + 1 {
            return Err(Reject::EpochJump);
        } else if epoch == current + 1 {
            (KeySlot::Next, self.open_next(nonce, cell)?)
        } else if epoch == current {
            let plaintext = self.current.open(&self.cipher, nonce, cell)?;
            (KeySlot::Current, plaintext)
        } else {
            match &mut self.previous {
                Some(previous) if previous.epoch.number == epoch => {
                    let plaintext = previous.epoch.open(&self.cipher, nonce, cell)?;
                    (KeySlot::Previous, plaintext)
                }
                _ => return Err(Reject::Replay),
            }
        };

        Ok(Opened {
            nonce,
            slot,
            plaintext,
        })
    }

    /// Tries a cell from the next epoch, and enters that epoch if it is genuine.
    fn open_next(&mut self, nonce: Nonce, cell: &Cell) -> Result<Plaintext, Reject> {
        if self
            .first_failure_at
            .is_some_and(|at| self.now.millis_since(at) >= self.params.next_key_fail_window_ms)
        {
            self.clear_failures();
        }
        if self.failures >= self.params.next_key_fail_limit {
            return Err(Reject::RateLimited);
        }

        let mut next = match self.next.take() {
            Some(cached) => cached,
            None => {
                let key = self
                    .cipher
                    .rekey(&self.current.key)
                    .map_err(|_| Reject::CipherFailure)?;
                Epoch::new(nonce.epoch(), key)
            }
        };

        match next.open(&self.cipher, nonce, cell) {
            Ok(plaintext) => {
                let left = core::mem::replace(&mut self.current, next);
                self.previous = Some(Previous {
                    epoch: left,
                    expires_at: self.now.plus(self.params.grace_cap_ms),
                });
                self.clear_failures();
                Ok(plaintext)
            }
            Err(reject) => {
                self.next = Some(next);
                self.failures = self.failures.saturating_add(1);
                self.first_failure_at.get_or_insert(self.now);
                Err(reject)
            }
        }
    }

    fn clear_failures(&mut self) {
        self.failures = 0;
        self.first_failure_at = None;
    }
}

impl<C> Receiver<C> {
    /// The non-secret state.
    pub(crate) fn state(&self) -> ReceiverState {
        let previous = self.previous.as_ref();
        ReceiverState {
            current_epoch: self.current.number,
            highest_nonce: self.current.window.highest(),
            prev_epoch: previous.map(|previous| previous.epoch.number),
            prev_expires_at: previous.map(|previous| previous.expires_at),
            next_key_epoch: self.next.as_ref().map(|next| next.number),
            next_key_failures: self.failures,
        }
    }
}
