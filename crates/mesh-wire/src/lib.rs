// SPDX-License-Identifier: Apache-2.0

//! Fixed-size cell codec for the [mesh wire format](https://github.com/codehubbers/mesh/blob/main/WIRE_FORMAT.md).
//!
//! Every cell on the wire is exactly [`CELL_SIZE`] bytes. This crate models a
//! cell as a fixed-size value instead of a variable-length buffer, so parsing
//! is total for arbitrary input, performs no allocation, and never reads past
//! the end of the array. Cryptography is deliberately out of scope here: the
//! sealed payload area is an opaque byte range until the cipher suite lands.
//!
//! Ground rules enforced by this codec:
//!
//! 1. A cell is exactly 1200 bytes. No exceptions.
//! 2. The version byte selects a whole parameter set; only version 1 exists.
//! 3. The type byte is one of handshake, transport, or relay.
//! 4. Reserved bytes are zero when a cell is created and ignored on receipt.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Size of a cell on the wire, in bytes.
pub const CELL_SIZE: usize = 1200;

/// Size of the plaintext cell header, in bytes.
pub const HEADER_SIZE: usize = 28;

/// Size of the routing context field, in bytes.
pub const ROUTING_CONTEXT_SIZE: usize = 16;

/// Size of the nonce field, in bytes.
pub const NONCE_SIZE: usize = 8;

/// Size of the sealed payload area, in bytes.
pub const PAYLOAD_SIZE: usize = CELL_SIZE - HEADER_SIZE;

/// The only wire-format version defined so far.
pub const VERSION_V1: u8 = 1;

const VERSION_OFFSET: usize = 0;
const TYPE_OFFSET: usize = 1;
const ROUTING_CONTEXT_OFFSET: usize = 4;
const NONCE_OFFSET: usize = 20;
const PAYLOAD_OFFSET: usize = HEADER_SIZE;

/// The three cell types defined for version 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CellType {
    /// Establishes a session.
    Handshake = 0,
    /// Carries data inside an established session.
    Transport = 1,
    /// Routed by an untrusted relay on the plaintext type byte.
    Relay = 2,
}

impl CellType {
    /// The numeric value of this type on the wire.
    pub const fn to_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for CellType {
    type Error = ParseError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Handshake),
            1 => Ok(Self::Transport),
            2 => Ok(Self::Relay),
            other => Err(ParseError::UnknownCellType(other)),
        }
    }
}

/// Why a byte slice could not be parsed as a cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParseError {
    /// The input was not exactly [`CELL_SIZE`] bytes.
    InvalidLength {
        /// Required length.
        expected: usize,
        /// Length actually seen.
        actual: usize,
    },
    /// The version byte names a parameter set this codec does not know.
    UnknownVersion(u8),
    /// The type byte names a cell type this codec does not know.
    UnknownCellType(u8),
}

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(f, "invalid length: expected {expected} bytes, got {actual}")
            }
            Self::UnknownVersion(version) => write!(f, "unknown wire-format version {version}"),
            Self::UnknownCellType(cell_type) => write!(f, "unknown cell type {cell_type}"),
        }
    }
}

impl core::error::Error for ParseError {}

/// A single wire-format cell: a fixed 1200-byte value.
///
/// A cell is created with [`Cell::new`], mutated through typed accessors, and
/// serialized with [`Cell::as_bytes`]. Reserved bytes written by other
/// implementations are preserved verbatim so a relay can forward a cell it
/// cannot read; senders that build cells through this type always emit zeros
/// there, as the format requires.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cell {
    bytes: [u8; CELL_SIZE],
}

impl core::fmt::Debug for Cell {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cell")
            .field("version", &self.version())
            .field("cell_type", &self.cell_type())
            .field("reserved", &[self.bytes[2], self.bytes[3]])
            .field("routing_context", &self.routing_context())
            .field("nonce", &self.nonce())
            .field("payload", &"<redacted>")
            .finish()
    }
}

impl Cell {
    /// Creates a zeroed cell of the given version and type.
    ///
    /// Fails with [`ParseError::UnknownVersion`] if `version` is not
    /// [`VERSION_V1`].
    pub fn new(version: u8, cell_type: CellType) -> Result<Self, ParseError> {
        if version != VERSION_V1 {
            return Err(ParseError::UnknownVersion(version));
        }
        let mut cell = Self {
            bytes: [0u8; CELL_SIZE],
        };
        cell.bytes[VERSION_OFFSET] = version;
        cell.bytes[TYPE_OFFSET] = cell_type.to_u8();
        Ok(cell)
    }

    /// Parses a cell from exactly [`CELL_SIZE`] bytes.
    ///
    /// Reserved bytes are not inspected; anything there is carried through a
    /// round trip unchanged. Returns an error for any other length, an unknown
    /// version, or an unknown type. Never panics and never allocates.
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        let bytes: &[u8; CELL_SIZE] = bytes.try_into().map_err(|_| ParseError::InvalidLength {
            expected: CELL_SIZE,
            actual: bytes.len(),
        })?;
        let version = bytes[VERSION_OFFSET];
        if version != VERSION_V1 {
            return Err(ParseError::UnknownVersion(version));
        }
        CellType::try_from(bytes[TYPE_OFFSET])?;
        Ok(Self { bytes: *bytes })
    }

    /// The wire-format version of this cell.
    pub const fn version(&self) -> u8 {
        self.bytes[VERSION_OFFSET]
    }

    /// The type of this cell.
    pub const fn cell_type(&self) -> CellType {
        // Cell::new and Cell::parse both validate the type byte, so this
        // conversion cannot fail by construction.
        match self.bytes[TYPE_OFFSET] {
            0 => CellType::Handshake,
            1 => CellType::Transport,
            2 => CellType::Relay,
            _ => unreachable!(),
        }
    }

    /// The 28-byte plaintext header, authenticated verbatim as AEAD associated
    /// data (including the reserved bytes).
    pub fn header(&self) -> &[u8; HEADER_SIZE] {
        self.bytes[..HEADER_SIZE]
            .try_into()
            .expect("header is fixed size")
    }

    /// The 16-byte routing context.
    ///
    /// For transport cells this is the session id; for relay cells the
    /// destination key prefix plus relay hint. Interpretation is up to the
    /// layer above this codec.
    pub fn routing_context(&self) -> &[u8; ROUTING_CONTEXT_SIZE] {
        self.bytes[ROUTING_CONTEXT_OFFSET..ROUTING_CONTEXT_OFFSET + ROUTING_CONTEXT_SIZE]
            .try_into()
            .expect("routing context is fixed size")
    }

    /// Overwrites the routing context.
    pub fn set_routing_context(&mut self, context: &[u8; ROUTING_CONTEXT_SIZE]) {
        self.bytes[ROUTING_CONTEXT_OFFSET..ROUTING_CONTEXT_OFFSET + ROUTING_CONTEXT_SIZE]
            .copy_from_slice(context);
    }

    /// The nonce as a host integer.
    ///
    /// The nonce travels on the wire as an 8-byte little-endian counter; this
    /// accessor performs the byte order conversion.
    pub fn nonce(&self) -> u64 {
        u64::from_le_bytes(
            self.bytes[NONCE_OFFSET..NONCE_OFFSET + NONCE_SIZE]
                .try_into()
                .expect("nonce is fixed size"),
        )
    }

    /// Sets the nonce from a host integer, storing it little-endian.
    pub fn set_nonce(&mut self, nonce: u64) {
        self.bytes[NONCE_OFFSET..NONCE_OFFSET + NONCE_SIZE].copy_from_slice(&nonce.to_le_bytes());
    }

    /// The 1172-byte sealed payload area, opaque to this codec.
    pub fn payload(&self) -> &[u8] {
        &self.bytes[PAYLOAD_OFFSET..]
    }

    /// Mutable access to the sealed payload area.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[PAYLOAD_OFFSET..]
    }

    /// Splits the cell into its immutable 28-byte header (AEAD associated data)
    /// and mutable 1172-byte payload area for in-place encryption or decryption.
    pub fn split_payload_mut(&mut self) -> (&[u8; HEADER_SIZE], &mut [u8]) {
        let (header, payload) = self.bytes.split_at_mut(HEADER_SIZE);
        let header: &[u8] = header;
        let header: &[u8; HEADER_SIZE] = header.try_into().expect("header is fixed size");
        (header, payload)
    }

    /// The cell as its exact wire bytes.
    pub const fn as_bytes(&self) -> &[u8; CELL_SIZE] {
        &self.bytes
    }

    /// Consumes the cell and returns the wire bytes.
    pub fn into_bytes(self) -> [u8; CELL_SIZE] {
        self.bytes
    }
}

impl AsRef<[u8]> for Cell {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<Cell> for [u8; CELL_SIZE] {
    fn from(cell: Cell) -> Self {
        cell.bytes
    }
}

impl TryFrom<&[u8]> for Cell {
    type Error = ParseError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::parse(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_the_wire_format_spec() {
        assert_eq!(CELL_SIZE, 1200);
        assert_eq!(HEADER_SIZE, 28);
        assert_eq!(ROUTING_CONTEXT_SIZE, 16);
        assert_eq!(NONCE_SIZE, 8);
        assert_eq!(PAYLOAD_SIZE, 1172);
    }

    #[test]
    fn payload_area_is_the_trailing_slice() {
        let cell = Cell::new(VERSION_V1, CellType::Handshake).unwrap();
        assert_eq!(cell.payload().len(), PAYLOAD_SIZE);
        assert_eq!(cell.as_bytes().len() - cell.payload().len(), HEADER_SIZE);
    }

    #[test]
    fn debug_redacts_payload() {
        struct Buf {
            data: [u8; 512],
            len: usize,
        }

        impl core::fmt::Write for Buf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let bytes = s.as_bytes();
                let end = self.len + bytes.len();
                if end > self.data.len() {
                    return Err(core::fmt::Error);
                }
                self.data[self.len..end].copy_from_slice(bytes);
                self.len = end;
                Ok(())
            }
        }

        let mut cell = Cell::new(VERSION_V1, CellType::Transport).unwrap();
        cell.payload_mut().fill(0xAB);

        let mut buf = Buf {
            data: [0u8; 512],
            len: 0,
        };
        core::fmt::write(&mut buf, format_args!("{cell:?}")).unwrap();
        let rendered = core::str::from_utf8(&buf.data[..buf.len]).unwrap();

        assert!(rendered.contains("version: 1"));
        assert!(rendered.contains("cell_type: Transport"));
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("171"));
    }

    #[test]
    fn header_and_split_payload_match_wire_layout() {
        let mut cell = Cell::new(VERSION_V1, CellType::Transport).unwrap();
        cell.set_nonce(42);
        assert_eq!(cell.header(), &cell.as_bytes()[..HEADER_SIZE]);

        let (header, payload) = cell.split_payload_mut();
        assert_eq!(header.len(), HEADER_SIZE);
        assert_eq!(payload.len(), PAYLOAD_SIZE);
        payload[0] = 0x5A;
        assert_eq!(cell.payload()[0], 0x5A);
    }
}
