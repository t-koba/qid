//! Strict TLS 1.3 Certificate message parsing and raw public key checking.
//!
//! Offline framing only: this module never parses X.509 or validates a
//! signature. For TLS-POK the certificate payload is an RFC 7250 raw public
//! key (a DER `SubjectPublicKeyInfo`), checked byte-for-byte against the key
//! that produced the external PSK identity.

use std::fmt;

const U24_HEADER_LEN: usize = 3;
const EXTENSION_HEADER_LEN: usize = 4;

/// One RFC 8446 `CertificateEntry`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertificateEntry<'a> {
    pub cert_data: &'a [u8],
    pub extensions: &'a [u8],
}

/// A parsed Certificate message body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Certificate<'a> {
    pub certificate_request_context: &'a [u8],
    pub entries: Vec<CertificateEntry<'a>>,
}

/// Malformed Certificate framing or a raw public key mismatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    TrailingBytes,
    EmptyCertificate,
    MalformedExtensions,
    RawPublicKeyMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "Certificate message is truncated",
            Self::TrailingBytes => "Certificate message has trailing bytes",
            Self::EmptyCertificate => "CertificateEntry cert_data is empty",
            Self::MalformedExtensions => "CertificateEntry extensions are malformed",
            Self::RawPublicKeyMismatch => "raw public key differs from the TLS-POK BSK",
        })
    }
}

impl std::error::Error for Error {}

fn take_u24(remaining: &mut &[u8]) -> Result<usize, Error> {
    if remaining.len() < U24_HEADER_LEN {
        return Err(Error::Truncated);
    }
    let bytes = &remaining[..U24_HEADER_LEN];
    *remaining = &remaining[U24_HEADER_LEN..];
    Ok(usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2]))
}

fn take<'a>(remaining: &mut &'a [u8], len: usize) -> Result<&'a [u8], Error> {
    if remaining.len() < len {
        return Err(Error::Truncated);
    }
    let (head, tail) = remaining.split_at(len);
    *remaining = tail;
    Ok(head)
}

fn validate_extensions(mut bytes: &[u8]) -> Result<(), Error> {
    while !bytes.is_empty() {
        if bytes.len() < EXTENSION_HEADER_LEN {
            return Err(Error::MalformedExtensions);
        }
        let len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        let _ =
            take(&mut bytes, EXTENSION_HEADER_LEN + len).map_err(|_| Error::MalformedExtensions)?;
    }
    Ok(())
}

/// Parse an exact Certificate handshake body, rejecting malformed vectors.
pub fn parse(body: &[u8]) -> Result<Certificate<'_>, Error> {
    let mut reader = body;
    if reader.is_empty() {
        return Err(Error::Truncated);
    }
    let context_len = usize::from(reader[0]);
    reader = &reader[1..];
    let context = take(&mut reader, context_len)?;

    let list_len = take_u24(&mut reader)?;
    let mut list = take(&mut reader, list_len)?;
    if !reader.is_empty() {
        return Err(Error::TrailingBytes);
    }

    let mut entries = Vec::new();
    while !list.is_empty() {
        let cert_len = take_u24(&mut list)?;
        if cert_len == 0 {
            return Err(Error::EmptyCertificate);
        }
        let cert_data = take(&mut list, cert_len)?;
        if list.len() < 2 {
            return Err(Error::Truncated);
        }
        let ext_len = usize::from(u16::from_be_bytes([list[0], list[1]]));
        list = &list[2..];
        let extensions = take(&mut list, ext_len)?;
        validate_extensions(extensions)?;
        entries.push(CertificateEntry {
            cert_data,
            extensions,
        });
    }
    Ok(Certificate {
        certificate_request_context: context,
        entries,
    })
}

/// Check that a TLS-POK client Certificate carries exactly the BSK raw public
/// key used to derive the imported PSK identity, with no extensions.
pub fn parse_raw_public_key(body: &[u8], expected_spki: &[u8]) -> Result<(), Error> {
    let cert = parse(body)?;
    if !cert.certificate_request_context.is_empty()
        || cert.entries.len() != 1
        || !cert.entries[0].extensions.is_empty()
        || cert.entries[0].cert_data != expected_spki
    {
        return Err(Error::RawPublicKeyMismatch);
    }
    Ok(())
}

#[cfg(test)]
#[path = "certificate/tests.rs"]
mod tests;
