//! Strict TLS 1.3 EncryptedExtensions parsing.
//!
//! Offline parsing only: the caller supplies the handshake body, the extension
//! types offered in its ClientHello, and whether RFC 9973
//! `tls_cert_with_extern_psk` was negotiated in the ServerHello.

use super::psk_extension::{
    CERT_WITH_EXTERN_PSK_TYPE, EARLY_DATA_TYPE, PRE_SHARED_KEY_TYPE, PSK_KEY_EXCHANGE_MODES_TYPE,
};
use super::tls_pok::{CLIENT_CERTIFICATE_TYPE_TYPE, RAW_PUBLIC_KEY};
use std::fmt;

const KEY_SHARE_TYPE: u16 = 0x0033;
const SUPPORTED_VERSIONS_TYPE: u16 = 0x002b;
const COOKIE_TYPE: u16 = 0x002c;

/// A well-formed EncryptedExtensions response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extension<'a> {
    pub kind: u16,
    pub body: &'a [u8],
}

/// Parameters from the surrounding handshake needed to validate responses.
#[derive(Clone, Copy, Debug)]
pub struct ParseParams<'a> {
    pub offered_extensions: &'a [u16],
    pub cert_with_extern_psk: bool,
}

/// Malformed framing or a forbidden/unrequested extension response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Malformed,
    DuplicateExtension,
    ForbiddenExtension,
    UnrequestedExtension,
    EarlyDataWithCertificatePsk,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "EncryptedExtensions framing is malformed",
            Self::DuplicateExtension => "EncryptedExtensions repeats an extension type",
            Self::ForbiddenExtension => "extension is forbidden in EncryptedExtensions",
            Self::UnrequestedExtension => "extension was not offered in the ClientHello",
            Self::EarlyDataWithCertificatePsk => "early_data conflicts with certificate plus PSK",
        })
    }
}

impl std::error::Error for Error {}

fn is_ch_sh_only(kind: u16) -> bool {
    matches!(
        kind,
        CERT_WITH_EXTERN_PSK_TYPE
            | PRE_SHARED_KEY_TYPE
            | SUPPORTED_VERSIONS_TYPE
            | KEY_SHARE_TYPE
            | PSK_KEY_EXCHANGE_MODES_TYPE
            | COOKIE_TYPE
    )
}

/// Parse an EncryptedExtensions handshake body and validate its responses.
pub fn parse<'a>(body: &'a [u8], params: ParseParams<'_>) -> Result<Vec<Extension<'a>>, Error> {
    if body.len() < 2 {
        return Err(Error::Malformed);
    }
    let extensions_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let mut remaining = &body[2..];
    if remaining.len() != extensions_len {
        return Err(Error::Malformed);
    }

    let mut out = Vec::new();
    while !remaining.is_empty() {
        if remaining.len() < 4 {
            return Err(Error::Malformed);
        }
        let kind = u16::from_be_bytes([remaining[0], remaining[1]]);
        let body_len = usize::from(u16::from_be_bytes([remaining[2], remaining[3]]));
        if remaining.len() < 4 + body_len {
            return Err(Error::Malformed);
        }
        let ext_body = &remaining[4..4 + body_len];
        remaining = &remaining[4 + body_len..];

        if out.iter().any(|ext: &Extension<'_>| ext.kind == kind) {
            return Err(Error::DuplicateExtension);
        }
        if is_ch_sh_only(kind) {
            return Err(Error::ForbiddenExtension);
        }
        if kind == EARLY_DATA_TYPE && params.cert_with_extern_psk {
            return Err(Error::EarlyDataWithCertificatePsk);
        }
        if !params.offered_extensions.contains(&kind) {
            return Err(Error::UnrequestedExtension);
        }
        if kind == EARLY_DATA_TYPE && !ext_body.is_empty() {
            return Err(Error::Malformed);
        }
        // RFC 9966 §3.2: the TLS-POK server agrees to RawPublicKey here.
        if kind == CLIENT_CERTIFICATE_TYPE_TYPE && ext_body != [RAW_PUBLIC_KEY] {
            return Err(Error::Malformed);
        }
        out.push(Extension {
            kind,
            body: ext_body,
        });
    }
    Ok(out)
}

#[cfg(test)]
#[path = "encrypted_extensions/tests.rs"]
mod tests;
