//! Strict TLS 1.3 ServerHello parsing and RFC 9973 negotiation validation.
//!
//! This is offline byte computation on a ServerHello handshake body: no
//! handshake state, key derivation, certificate parsing or transport lives
//! here.

use super::psk_extension::{
    CERT_WITH_EXTERN_PSK_TYPE, EARLY_DATA_TYPE, KEY_SHARE_TYPE, PRE_SHARED_KEY_TYPE,
    parse_selected_identity,
};
use std::fmt;

const LEGACY_VERSION: u16 = 0x0303;
const RANDOM_LEN: usize = 32;
const EXTENSION_HEADER_LEN: usize = 4;
const SUPPORTED_VERSIONS_TYPE: u16 = 0x002b;

/// ServerHello handshake fields, excluding the four-byte handshake header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServerHello<'a> {
    pub legacy_version: u16,
    pub random: &'a [u8],
    pub legacy_session_id_echo: &'a [u8],
    pub cipher_suite: u16,
    pub legacy_compression_method: u8,
    pub extensions: &'a [u8],
}

/// A single RFC 8446 `KeyShareEntry` from a ServerHello.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyShare<'a> {
    pub group: u16,
    pub key_exchange: &'a [u8],
}

/// ServerHello extensions that determine key establishment and PSK policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Negotiated<'a> {
    pub selected_psk: Option<u16>,
    pub key_share: Option<KeyShare<'a>>,
    pub cert_with_extern_psk: bool,
    pub early_data: bool,
}

/// Malformed ServerHello bytes or an invalid RFC 9973 negotiation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TruncatedBody,
    InvalidLegacyFields,
    MalformedExtensions,
    TrailingBytes,
    DuplicateExtension,
    InvalidSelectedIdentity,
    InvalidKeyShare,
    InvalidSupportedVersions,
    InvalidNegotiation,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TruncatedBody => "ServerHello body is truncated",
            Self::InvalidLegacyFields => "ServerHello legacy fields are invalid",
            Self::MalformedExtensions => "ServerHello extensions are malformed",
            Self::TrailingBytes => "ServerHello has trailing bytes",
            Self::DuplicateExtension => "ServerHello extension appears more than once",
            Self::InvalidSelectedIdentity => "selected_identity must be exactly two bytes",
            Self::InvalidKeyShare => "key_share entry is malformed",
            Self::InvalidSupportedVersions => "supported_versions must select TLS 1.3",
            Self::InvalidNegotiation => "certificate with external PSK negotiation is invalid",
        })
    }
}

impl std::error::Error for Error {}

/// Consume exactly `len` bytes, failing if fewer remain.
fn take<'a>(remaining: &mut &'a [u8], len: usize) -> Result<&'a [u8], Error> {
    if remaining.len() < len {
        return Err(Error::TruncatedBody);
    }
    let (head, tail) = remaining.split_at(len);
    *remaining = tail;
    Ok(head)
}

fn read_u16(remaining: &mut &[u8]) -> Result<u16, Error> {
    let bytes = take(remaining, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn parse_key_share(body: &[u8]) -> Result<KeyShare<'_>, Error> {
    let mut reader = body;
    let group = read_u16(&mut reader).map_err(|_| Error::InvalidKeyShare)?;
    let exchange_len = usize::from(read_u16(&mut reader).map_err(|_| Error::InvalidKeyShare)?);
    let key_exchange = take(&mut reader, exchange_len).map_err(|_| Error::InvalidKeyShare)?;
    if !reader.is_empty() || key_exchange.is_empty() {
        return Err(Error::InvalidKeyShare);
    }
    Ok(KeyShare {
        group,
        key_exchange,
    })
}

/// Parse a ServerHello handshake body and validate its negotiated extensions.
pub fn parse(body: &[u8]) -> Result<(ServerHello<'_>, Negotiated<'_>), Error> {
    let mut reader = body;
    let legacy_version = read_u16(&mut reader)?;
    let random = take(&mut reader, RANDOM_LEN)?;
    let session_id_len = usize::from(take(&mut reader, 1)?[0]);
    if session_id_len > 32 {
        return Err(Error::InvalidLegacyFields);
    }
    let legacy_session_id_echo = take(&mut reader, session_id_len)?;
    let cipher_suite = read_u16(&mut reader)?;
    let legacy_compression_method = take(&mut reader, 1)?[0];
    if legacy_version != LEGACY_VERSION || legacy_compression_method != 0 {
        return Err(Error::InvalidLegacyFields);
    }

    let extensions_len = usize::from(read_u16(&mut reader)?);
    if extensions_len < 6 {
        return Err(Error::MalformedExtensions);
    }
    let extensions = take(&mut reader, extensions_len)?;
    if !reader.is_empty() {
        return Err(Error::TrailingBytes);
    }

    let mut selected_psk = None;
    let mut key_share = None;
    let mut cert_with_extern_psk = false;
    let mut early_data = false;
    let mut supported_versions = false;
    let mut seen = Vec::new();
    let mut remaining = extensions;
    while !remaining.is_empty() {
        if remaining.len() < EXTENSION_HEADER_LEN {
            return Err(Error::MalformedExtensions);
        }
        let kind = read_u16(&mut remaining)?;
        let body_len = usize::from(read_u16(&mut remaining)?);
        let ext_body = take(&mut remaining, body_len)?;
        if seen.contains(&kind) {
            return Err(Error::DuplicateExtension);
        }
        seen.push(kind);

        match kind {
            PRE_SHARED_KEY_TYPE => {
                selected_psk = Some(
                    parse_selected_identity(ext_body)
                        .map_err(|_| Error::InvalidSelectedIdentity)?,
                );
            }
            KEY_SHARE_TYPE => key_share = Some(parse_key_share(ext_body)?),
            CERT_WITH_EXTERN_PSK_TYPE => {
                if !ext_body.is_empty() {
                    return Err(Error::MalformedExtensions);
                }
                cert_with_extern_psk = true;
            }
            EARLY_DATA_TYPE => {
                if !ext_body.is_empty() {
                    return Err(Error::MalformedExtensions);
                }
                early_data = true;
            }
            SUPPORTED_VERSIONS_TYPE => {
                if ext_body != [0x03, 0x04] {
                    return Err(Error::InvalidSupportedVersions);
                }
                supported_versions = true;
            }
            _ => {}
        }
    }

    if !supported_versions {
        return Err(Error::InvalidSupportedVersions);
    }

    // RFC 9973 §4: the certificate extension requires both a selected PSK and
    // a key share, and never accompanies early data.
    if cert_with_extern_psk && (selected_psk.is_none() || key_share.is_none() || early_data) {
        return Err(Error::InvalidNegotiation);
    }

    Ok((
        ServerHello {
            legacy_version,
            random,
            legacy_session_id_echo,
            cipher_suite,
            legacy_compression_method,
            extensions,
        },
        Negotiated {
            selected_psk,
            key_share,
            cert_with_extern_psk,
            early_data,
        },
    ))
}

#[cfg(test)]
#[path = "server_hello/tests.rs"]
mod tests;
