// SPDX-License-Identifier: Apache-2.0

//! Noise XX handshake over mesh cells.
//!
//! ```text
//! Initiator::start   --- e --------------->  Responder::accept
//! Initiator::finish  <-- e, ee, s, es -----
//!                    --- s, se ----------->  Responder::finish
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use mesh_wire::{Cell, CellType, HEADER_SIZE, PAYLOAD_SIZE, ROUTING_CONTEXT_SIZE, VERSION_V1};
use snow::{Builder, HandshakeState};

const NOISE_NAME: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const KEY_SIZE: usize = 32;
const TAG_SIZE: usize = 16;

// Without padding.
const MSG1_SIZE: usize = KEY_SIZE;
const MSG2_SIZE: usize = 2 * KEY_SIZE + 2 * TAG_SIZE;
const MSG3_SIZE: usize = KEY_SIZE + 2 * TAG_SIZE;

/// Why a handshake stopped.
#[derive(Debug, PartialEq)]
pub enum Error {
    /// Not a handshake cell of this session.
    UnexpectedCell,
    /// Noise rejected the message.
    Noise(snow::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnexpectedCell => f.write_str("not a handshake cell of this session"),
            Self::Noise(_) => f.write_str("noise handshake failed"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::UnexpectedCell => None,
            Self::Noise(error) => Some(error),
        }
    }
}

impl From<snow::Error> for Error {
    fn from(error: snow::Error) -> Self {
        Self::Noise(error)
    }
}

/// A finished handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// Chosen by the initiator.
    pub session_id: [u8; ROUTING_CONTEXT_SIZE],
    /// The peer's public key. Check that it is the one you expect.
    pub peer_key: [u8; KEY_SIZE],
    /// Equal on both sides.
    pub handshake_hash: [u8; 32],
}

/// The side that starts.
#[derive(Debug)]
pub struct Initiator(Handshake);

impl Initiator {
    /// Returns the first cell. `session_id` must be random and new.
    pub fn start(
        private_key: &[u8; KEY_SIZE],
        session_id: [u8; ROUTING_CONTEXT_SIZE],
    ) -> Result<(Self, Cell), Error> {
        let cell = empty_cell(&session_id);
        let noise = builder(private_key, cell.header())?.build_initiator()?;
        let mut handshake = Handshake { noise, session_id };
        let msg1 = handshake.send(MSG1_SIZE)?;
        Ok((Self(handshake), msg1))
    }

    /// Reads the second cell, returns the third.
    pub fn finish(mut self, msg2: &Cell) -> Result<(Session, Cell), Error> {
        self.0.receive(msg2)?;
        let msg3 = self.0.send(MSG3_SIZE)?;
        Ok((self.0.into_session(), msg3))
    }
}

/// The side that answers.
#[derive(Debug)]
pub struct Responder(Handshake);

impl Responder {
    /// Reads the first cell, returns the second. The peer is not proven yet.
    pub fn accept(private_key: &[u8; KEY_SIZE], msg1: &Cell) -> Result<(Self, Cell), Error> {
        let noise = builder(private_key, msg1.header())?.build_responder()?;
        let session_id = *msg1.routing_context();
        let mut handshake = Handshake { noise, session_id };
        handshake.receive(msg1)?;
        let msg2 = handshake.send(MSG2_SIZE)?;
        Ok((Self(handshake), msg2))
    }

    /// Reads the third cell.
    pub fn finish(mut self, msg3: &Cell) -> Result<Session, Error> {
        self.0.receive(msg3)?;
        Ok(self.0.into_session())
    }
}

#[derive(Debug)]
struct Handshake {
    noise: HandshakeState,
    session_id: [u8; ROUTING_CONTEXT_SIZE],
}

impl Handshake {
    fn send(&mut self, message_size: usize) -> Result<Cell, Error> {
        let mut cell = empty_cell(&self.session_id);
        let padding = &[0; PAYLOAD_SIZE][message_size..];
        self.noise.write_message(padding, cell.payload_mut())?;
        Ok(cell)
    }

    fn receive(&mut self, cell: &Cell) -> Result<(), Error> {
        if cell.cell_type() != CellType::Handshake
            || cell.routing_context() != &self.session_id
            || cell.nonce() != 0
        {
            return Err(Error::UnexpectedCell);
        }
        self.noise
            .read_message(cell.payload(), &mut [0; PAYLOAD_SIZE])?;
        Ok(())
    }

    fn into_session(self) -> Session {
        let peer_key = self.noise.get_remote_static().expect("XX sends both keys");
        let hash = self.noise.get_handshake_hash();
        Session {
            session_id: self.session_id,
            peer_key: peer_key.try_into().expect("key is 32 bytes"),
            handshake_hash: hash.try_into().expect("hash is 32 bytes"),
        }
    }
}

fn builder<'a>(
    private_key: &'a [u8; KEY_SIZE],
    first_header: &'a [u8; HEADER_SIZE],
) -> Result<Builder<'a>, Error> {
    // The first header has no key yet, so the prologue protects it.
    Ok(Builder::new(NOISE_NAME.parse()?)
        .local_private_key(private_key)?
        .prologue(first_header)?)
}

fn empty_cell(session_id: &[u8; ROUTING_CONTEXT_SIZE]) -> Cell {
    let mut cell = Cell::new(VERSION_V1, CellType::Handshake).expect("version 1 is supported");
    cell.set_routing_context(session_id);
    cell
}
