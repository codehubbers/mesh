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
/// Tell the peer [`Duplex::epoch_echo`] in outgoing cells, and pass what it
/// tells you to [`Duplex::on_epoch_ack`]. On
/// [`SendError::RehandshakeRequired`], immediately start a new handshake.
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

    /// The epoch to confirm to the peer: the highest one in which this side has
    /// accepted a cell, or `None` before the first cell.
    ///
    /// [`ReceiverState::current_epoch`] is not a substitute. It is 0 from the
    /// start, so echoing it would confirm epoch 0 with nothing received. While
    /// this is `None`, outgoing cells have to say that nothing is confirmed.
    pub fn epoch_echo(&self) -> Option<u64> {
        self.0.receiver.epoch_echo()
    }

    /// Reports an epoch the peer confirmed in an authenticated cell.
    ///
    /// Only pass the peer's [`Duplex::epoch_echo`], parsed from the payload of a
    /// cell that [`Duplex::open`] accepted in this session. The nonce of that
    /// cell belongs to the opposite direction. Stale, future and unsent epochs
    /// cannot authorize a transition. Runs the timer.
    pub fn on_epoch_ack(&mut self, epoch: u64, now: Instant) -> Result<TimerOutcome, SendError> {
        self.0.receiver.tick(now);
        self.0.sender.on_epoch_ack(epoch, now)
    }

    /// Authenticates and decrypts a cell. The caller decodes any ACK inside.
    ///
    /// An error leaves the epoch, the active key and the replay windows alone. A
    /// cell claiming the next epoch can still cache that epoch's key.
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
        self.receiver.open(cell, now)
    }

    pub(crate) fn tick(&mut self, now: Instant) -> Result<TimerOutcome, SendError> {
        self.receiver.tick(now);
        self.sender.tick(now)
    }
}
