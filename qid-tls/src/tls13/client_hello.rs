//! Strict TLS 1.3 ClientHello construction for TLS-POK (RFC 9966).
//!
//! This is offline byte assembly: the caller supplies randomness, a key share,
//! and an imported external PSK. No RNG, transport, or handshake state lives
//! here. The binder is computed over the exact ClientHello prefix required by
//! RFC 8446 §4.2.11.2.

use super::external_psk::{ImportedIdentity, imported_psk_binder};
use super::psk_extension::{
    CERT_WITH_EXTERN_PSK_TYPE, KEY_SHARE_TYPE, OfferedPsks, PRE_SHARED_KEY_TYPE,
    PSK_KEY_EXCHANGE_MODES_TYPE, PskIdentity, SUPPORTED_GROUPS_TYPE, encode_body,
};
use super::tls_pok::{
    CLIENT_CERTIFICATE_TYPE_TYPE, CONTEXT, RAW_PUBLIC_KEY, SERVER_CERTIFICATE_TYPE_TYPE,
};
use super::transcript::encode_message;
use std::fmt;

const CLIENT_HELLO: u8 = 0x01;
const LEGACY_VERSION: u16 = 0x0303;
const LEGACY_COMPRESSION_NULL: u8 = 0;
// RFC 8446 §4.2.1: client_hello carries a one-byte-length versions vector.
const TLS13_CLIENT_VERSIONS: [u8; 3] = [0x02, 0x03, 0x04];
const SUPPORTED_VERSIONS_TYPE: u16 = 0x002b;
const SIGNATURE_ALGORITHMS_TYPE: u16 = 0x000d;
const BINDER_LEN: usize = 32;
// RFC 8446 §4.2.11: the OfferedPsks body frames the binder with a
// two-byte binders vector length and a one-byte binder length.
const BINDER_FRAMING_LEN: usize = 3;
const OBFUSCATED_TICKET_AGE: u32 = 0;
const MAX_VECTOR_LEN: usize = u16::MAX as usize;

// RFC 8446 §4.2.3: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, ed25519.
const SIGNATURE_ALGORITHMS: [u8; 6] = [0x04, 0x03, 0x08, 0x04, 0x08, 0x07];

/// Invalid or oversized ClientHello inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidSessionId,
    InvalidCipherSuite,
    InvalidKeyShare,
    InvalidImportedIdentity,
    InvalidImportedPsk,
    InvalidTlsPokIdentity,
    VectorTooLong,
    BinderDerivation,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSessionId => "legacy_session_id exceeds 32 bytes",
            Self::InvalidCipherSuite => "cipher suite is not a TLS 1.3 suite",
            Self::InvalidKeyShare => "key_exchange entry is empty or oversized",
            Self::InvalidImportedIdentity => "imported PSK identity is invalid",
            Self::InvalidImportedPsk => "imported PSK must be 32 bytes",
            Self::InvalidTlsPokIdentity => "ImportedIdentity context must be tls13-bsk",
            Self::VectorTooLong => "ClientHello vector exceeds its wire limit",
            Self::BinderDerivation => "PSK binder derivation failed",
        })
    }
}

impl std::error::Error for Error {}

/// Inputs for a TLS 1.3 certificate plus external PSK ClientHello.
#[derive(Clone, Copy, Debug)]
pub struct ClientHelloParams<'a> {
    pub random: [u8; 32],
    pub legacy_session_id: &'a [u8],
    pub cipher_suite: u16,
    pub key_share_group: u16,
    pub key_exchange: &'a [u8],
    pub imported_identity: &'a ImportedIdentity,
    pub imported_psk: &'a [u8],
}

fn push_extension(out: &mut Vec<u8>, kind: u16, body: &[u8]) -> Result<(), Error> {
    let len = u16::try_from(body.len()).map_err(|_| Error::VectorTooLong)?;
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(())
}

fn vector(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    if bytes.len() > MAX_VECTOR_LEN {
        return Err(Error::VectorTooLong);
    }
    let mut out = Vec::with_capacity(bytes.len() + 2);
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(out)
}

fn key_share_body(group: u16, exchange: &[u8]) -> Result<Vec<u8>, Error> {
    if exchange.is_empty() {
        return Err(Error::InvalidKeyShare);
    }
    // RFC 8446 4.2.8: the extension body is a vector of KeyShareEntry
    // values; each entry then carries its own key_exchange vector.
    let mut entry = group.to_be_bytes().to_vec();
    entry.extend(vector(exchange)?);
    vector(&entry)
}

fn extensions(params: &ClientHelloParams<'_>) -> Result<Vec<u8>, Error> {
    let identity = params
        .imported_identity
        .encode()
        .map_err(|_| Error::InvalidImportedIdentity)?;
    let offered = OfferedPsks {
        identities: vec![PskIdentity {
            identity,
            obfuscated_ticket_age: OBFUSCATED_TICKET_AGE,
        }],
        binders: vec![vec![0; BINDER_LEN]],
    };

    let mut out = Vec::new();
    push_extension(&mut out, SUPPORTED_VERSIONS_TYPE, &TLS13_CLIENT_VERSIONS)?;
    push_extension(
        &mut out,
        SUPPORTED_GROUPS_TYPE,
        &vector(&params.key_share_group.to_be_bytes())?,
    )?;
    push_extension(
        &mut out,
        SIGNATURE_ALGORITHMS_TYPE,
        &vector(&SIGNATURE_ALGORITHMS)?,
    )?;
    push_extension(
        &mut out,
        PSK_KEY_EXCHANGE_MODES_TYPE,
        &[0x01, 0x01], // psk_dhe_ke (RFC 8446 §4.2.9)
    )?;
    push_extension(
        &mut out,
        KEY_SHARE_TYPE,
        &key_share_body(params.key_share_group, params.key_exchange)?,
    )?;
    push_extension(&mut out, CERT_WITH_EXTERN_PSK_TYPE, &[])?;
    // RFC 9966 §3.2: TLS-POK clients request RawPublicKey client certificates.
    push_extension(
        &mut out,
        CLIENT_CERTIFICATE_TYPE_TYPE,
        &[0x01, RAW_PUBLIC_KEY],
    )?;
    // RFC 7250 also lets the client accept a RawPublicKey from the server;
    // the TLS-POK interop peer authenticates with one.
    push_extension(
        &mut out,
        SERVER_CERTIFICATE_TYPE_TYPE,
        &[0x01, RAW_PUBLIC_KEY],
    )?;
    // RFC 8446 §4.2.11 and RFC 9973 §4: pre_shared_key is always last.
    push_extension(
        &mut out,
        PRE_SHARED_KEY_TYPE,
        &encode_body(&offered).map_err(|_| Error::InvalidImportedIdentity)?,
    )?;
    Ok(out)
}

/// Build a complete TLS 1.3 ClientHello handshake message.
///
/// The returned bytes include the four-byte handshake header so they can be
/// fed directly to [`super::transcript::Transcript`] and record protection.
pub fn build_cert_with_extern_psk(params: &ClientHelloParams<'_>) -> Result<Vec<u8>, Error> {
    if params.legacy_session_id.len() > 32 {
        return Err(Error::InvalidSessionId);
    }
    if params.imported_identity.context != CONTEXT {
        return Err(Error::InvalidTlsPokIdentity);
    }
    if params.imported_psk.len() != BINDER_LEN {
        return Err(Error::InvalidImportedPsk);
    }
    if !(0x1301..=0x1303).contains(&params.cipher_suite) {
        return Err(Error::InvalidCipherSuite);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&LEGACY_VERSION.to_be_bytes());
    body.extend_from_slice(&params.random);
    body.push(u8::try_from(params.legacy_session_id.len()).map_err(|_| Error::InvalidSessionId)?);
    body.extend_from_slice(params.legacy_session_id);
    body.extend_from_slice(&vector(&params.cipher_suite.to_be_bytes())?);
    // RFC 8446 §4.1.2: legacy_compression_methods is a one-byte-length vector.
    body.push(0x01);
    body.push(LEGACY_COMPRESSION_NULL);

    let ext = extensions(params)?;
    body.extend(vector(&ext)?);

    // With pre_shared_key last, the binder is the final 32 bytes of the body.
    // RFC 8446 §4.4.1 hashes the framed message, including its four-byte
    // header, up to and including the identities field. The binders vector
    // length and the binder length are not part of the transcript, and the
    // message length still includes the binder placeholder.
    if body.len() < BINDER_LEN + BINDER_FRAMING_LEN {
        return Err(Error::BinderDerivation);
    }
    let binder_offset = body.len() - BINDER_LEN;
    let transcript_end = binder_offset - BINDER_FRAMING_LEN;
    let mut framed = encode_message(CLIENT_HELLO, &body).map_err(|_| Error::VectorTooLong)?;
    let binder = imported_psk_binder(params.imported_psk, &framed[..4 + transcript_end])
        .map_err(|_| Error::BinderDerivation)?;
    framed[4 + binder_offset..].copy_from_slice(&binder[..]);
    Ok(framed)
}

#[cfg(test)]
#[path = "client_hello/tests.rs"]
mod tests;
