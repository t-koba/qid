//! Strict TLS 1.3 handshake-message framing and transcript hashing.
//!
//! These are offline byte computations for RFC 8446 §§4.4.1 and 5.4: one
//! message is `msg_type || 3-byte length || body`, and a transcript is the
//! SHA-256 hash of complete encoded messages in wire order. No handshake
//! state machine, record protection or transport lives here.

use sha2::{Digest, Sha256};
use std::fmt;

/// Largest handshake body representable by the RFC 8446 three-byte length.
pub const MAX_HANDSHAKE_BODY_LEN: usize = 0x00ff_ffff;

const HEADER_LEN: usize = 4;

/// Invalid handshake-message bytes or an unencodable body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Fewer than four bytes are available for the type and length fields.
    TruncatedHeader,
    /// The declared body length exceeds the supplied bytes.
    TruncatedBody,
    /// Bytes follow one complete message where exactly one is required.
    TrailingBytes,
    /// The body does not fit the three-byte length field.
    BodyTooLarge,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TruncatedHeader => "TLS 1.3 handshake header is truncated",
            Self::TruncatedBody => "TLS 1.3 handshake body length exceeds input",
            Self::TrailingBytes => "TLS 1.3 handshake message has trailing bytes",
            Self::BodyTooLarge => "TLS 1.3 handshake body exceeds the 24-bit maximum",
        })
    }
}

impl std::error::Error for Error {}

/// One framed RFC 8446 §5.4 handshake message and its exact wire bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandshakeMessage<'a> {
    pub msg_type: u8,
    pub body: &'a [u8],
    pub encoded: &'a [u8],
}

/// Split one complete message from the front of `input`.
///
/// The returned message borrows only from `input`; any bytes after its body
/// are returned as the remainder.
pub fn split_message(input: &[u8]) -> Result<(HandshakeMessage<'_>, &[u8]), Error> {
    let (header, _) = input
        .split_at_checked(HEADER_LEN)
        .ok_or(Error::TruncatedHeader)?;
    let body_len =
        (usize::from(header[1]) << 16) | (usize::from(header[2]) << 8) | usize::from(header[3]);
    let (encoded, remaining) = input
        .split_at_checked(HEADER_LEN + body_len)
        .ok_or(Error::TruncatedBody)?;
    Ok((
        HandshakeMessage {
            msg_type: header[0],
            body: &encoded[HEADER_LEN..],
            encoded,
        },
        remaining,
    ))
}

/// Frame one message as type, 24-bit big-endian length, then body.
pub fn encode_message(msg_type: u8, body: &[u8]) -> Result<Vec<u8>, Error> {
    if body.len() > MAX_HANDSHAKE_BODY_LEN {
        return Err(Error::BodyTooLarge);
    }
    let length = u32::try_from(body.len()).map_err(|_| Error::BodyTooLarge)?;
    let [_, high, middle, low] = length.to_be_bytes();
    let mut encoded = Vec::with_capacity(HEADER_LEN + body.len());
    encoded.push(msg_type);
    encoded.extend_from_slice(&[high, middle, low]);
    encoded.extend_from_slice(body);
    Ok(encoded)
}

/// Running SHA-256 hash of a TLS 1.3 handshake transcript.
#[derive(Clone)]
pub struct Transcript {
    sha256: Sha256,
}

impl Transcript {
    /// Start the empty transcript.
    pub fn new() -> Self {
        Self {
            sha256: Sha256::new(),
        }
    }

    /// Append exactly one complete encoded message, rejecting trailing bytes.
    ///
    /// A failed update leaves the transcript unchanged.
    pub fn update(&mut self, encoded_message: &[u8]) -> Result<(), Error> {
        let (message, remaining) = split_message(encoded_message)?;
        if !remaining.is_empty() {
            return Err(Error::TrailingBytes);
        }
        self.sha256.update(message.encoded);
        Ok(())
    }

    /// Hash of all messages appended so far (RFC 8446 §4.4.1).
    pub fn hash(&self) -> [u8; 32] {
        self.sha256.clone().finalize().into()
    }
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "transcript/tests.rs"]
mod tests;
