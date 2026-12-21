//! Strict TLS 1.3 CertificateVerify framing and signature-input construction.
//!
//! Signature verification belongs to the cryptography layer; this module only
//! checks wire framing and builds the RFC 8446 §4.4.3 signed byte string.

use std::fmt;

/// Signature scheme identifying the algorithm used by a CertificateVerify.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignatureScheme(pub u16);

impl SignatureScheme {
    pub const RSA_PSS_RSAE_SHA256: Self = Self(0x0804);
    pub const ECDSA_SECP256R1_SHA256: Self = Self(0x0403);
}

/// Which side produced a CertificateVerify message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateVerifySender {
    Client,
    Server,
}

/// A parsed CertificateVerify message body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertificateVerify<'a> {
    pub algorithm: SignatureScheme,
    pub signature: &'a [u8],
}

/// Malformed CertificateVerify framing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    EmptySignature,
    TrailingBytes,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "CertificateVerify message is truncated",
            Self::EmptySignature => "CertificateVerify signature is empty",
            Self::TrailingBytes => "CertificateVerify message has trailing bytes",
        })
    }
}

impl std::error::Error for Error {}

/// Parse an exact CertificateVerify handshake body.
pub fn parse(body: &[u8]) -> Result<CertificateVerify<'_>, Error> {
    if body.len() < 4 {
        return Err(Error::Truncated);
    }
    let algorithm = SignatureScheme(u16::from_be_bytes([body[0], body[1]]));
    let signature_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
    if signature_len == 0 {
        return Err(Error::EmptySignature);
    }
    if body.len() < 4 + signature_len {
        return Err(Error::Truncated);
    }
    if body.len() > 4 + signature_len {
        return Err(Error::TrailingBytes);
    }
    Ok(CertificateVerify {
        algorithm,
        signature: &body[4..],
    })
}

/// Build the RFC 8446 §4.4.3 byte string signed by a CertificateVerify.
pub fn signed_content(sender: CertificateVerifySender, transcript_hash: &[u8; 32]) -> Vec<u8> {
    let context = match sender {
        CertificateVerifySender::Client => b"TLS 1.3, client CertificateVerify",
        CertificateVerifySender::Server => b"TLS 1.3, server CertificateVerify",
    };
    let mut out = Vec::with_capacity(64 + 1 + context.len() + 1 + transcript_hash.len());
    out.extend_from_slice(&[0x20; 64]);
    out.extend_from_slice(context);
    out.push(0x00);
    out.extend_from_slice(transcript_hash);
    out
}

#[cfg(test)]
#[path = "certificate_verify/tests.rs"]
mod tests;
