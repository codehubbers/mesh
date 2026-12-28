// SPDX-License-Identifier: Apache-2.0

use mesh_wire::{Cell, ROUTING_CONTEXT_SIZE};

use crate::cipher::{ChaChaPoly, TransportCipher};
use crate::params::Params;
use crate::receiver::Receiver;
use crate::sender::Sender;
use crate::{
    Instant, Opened, PLAINTEXT_SIZE, ReceiverState, Reject, SendError, SenderState, TimerOutcome,
    TransportKey,
};

/// Both directions were given the same key.
///
/// Each direction counts nonces from 0, so a shared key would encrypt two
/// messages under every nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SharedKey;

impl core::fmt::Display for SharedKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("both directions were given the same key")
    }
}

impl core::error::Error for SharedKey {}

/// One session: an outgoing and an incoming direction, with the parameters of
/// wire version 1.
///
/// The sender's timer may only fire if the peer has been heard from, and only
/// the receiver knows that. Keeping both here means a caller cannot forget to
/// pass the signal on.
///
/// The caller owns the clock and the life of the session:
///
/// - Call [`Duplex::tick`] regularly, about once a second. An expired key cannot
///   open anything, but it is only wiped when something calls into this type.
/// - Re-handshake every hour by building a new `Duplex` from the new keys and
///   dropping this one. Dropping it wipes the keys and replay windows.
pub struct Duplex(Halves<ChaChaPoly>);

impl Duplex {
    /// Starts both directions at epoch 0 from the two keys of a fresh handshake.
    ///
    /// The peer passes the same two keys in the opposite order. If both ends use
    /// the same order, both seal under one key from nonce 0, and nothing here can
    /// detect that. Building a second `Duplex` from keys that were already used
    /// reuses every nonce too.
    pub fn new(
        send_key: TransportKey,
        receive_key: TransportKey,
        session_id: [u8; ROUTING_CONTEXT_SIZE],
        now: Instant,
    ) -> Result<Self, SharedKey> {
        if send_key.same_as(&receive_key) {
            return Err(SharedKey);
        }
        Ok(Self(Halves {
            sender: Sender::new(ChaChaPoly, send_key, session_id, Params::V1, now),
            receiver: Receiver::new(ChaChaPoly, receive_key, session_id, Params::V1, now),
        }))
    }

    /// Seals one plaintext into a cell.
    ///
    /// Runs the rekey timer first, so a due rekey happens before the cell and not
    /// after it. If this returns an error, no nonce was used, though the timer
    /// may have moved the sender into the next epoch.
    pub fn seal(
        &mut self,
        plaintext: &[u8; PLAINTEXT_SIZE],
        now: Instant,
    ) -> Result<Cell, SendError> {
        self.0.seal(plaintext, now)
    }

    /// Authenticates and decrypts one cell, and if it is genuine tells the sender
    /// that the peer is alive.
    ///
    /// An error leaves the epoch, the active key and the replay windows alone. A
    /// cell claiming the next epoch can still cache that epoch's key and count
    /// one failure.
    pub fn open(&mut self, cell: &Cell, now: Instant) -> Result<Opened, Reject> {
        self.0.open(cell, now)
    }

    /// Lets time pass: wipes the previous key once its grace cap is reached, and
    /// runs the rekey timer if it is due.
    pub fn tick(&mut self, now: Instant) -> Result<TimerOutcome, SendError> {
        self.0.tick(now)
    }

    /// The non-secret state of the outgoing direction.
    pub fn sender_state(&self) -> SenderState {
        self.0.sender.state()
    }

    /// The non-secret state of the incoming direction.
    pub fn receiver_state(&self) -> ReceiverState {
        self.0.receiver.state()
    }
}

impl core::fmt::Debug for Duplex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Duplex")
            .field("sender", &self.sender_state())
            .field("receiver", &self.receiver_state())
            .field("keys", &"<redacted>")
            .finish()
    }
}

/// Both directions and what passes between them, for any cipher.
///
/// [`Duplex`] is this with the cipher fixed. The chaos sweep runs it with a
/// faster one.
pub(crate) struct Halves<C> {
    pub(crate) sender: Sender<C>,
    pub(crate) receiver: Receiver<C>,
}

impl<C: TransportCipher> Halves<C> {
    pub(crate) fn seal(
        &mut self,
        plaintext: &[u8; PLAINTEXT_SIZE],
        now: Instant,
    ) -> Result<Cell, SendError> {
        // An endpoint that sends but hears nothing back still has to discard its
        // previous key on time.
        self.receiver.tick(now);
        self.sender.seal(plaintext, now)
    }

    pub(crate) fn open(&mut self, cell: &Cell, now: Instant) -> Result<Opened, Reject> {
        let opened = self.receiver.open(cell, now)?;
        // A sender that cannot rekey must not cost us a cell we have already
        // accepted. It reports the same error on its next `seal` or `tick`.
        let _ = self.sender.on_peer_authenticated(now);
        Ok(opened)
    }

    pub(crate) fn tick(&mut self, now: Instant) -> Result<TimerOutcome, SendError> {
        self.receiver.tick(now);
        self.sender.tick(now)
    }
}
