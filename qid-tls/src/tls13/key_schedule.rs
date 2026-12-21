//! RFC 8446 §7.1 TLS 1.3 key schedule derivations.
//!
//! These are offline byte computations: secrets are derived from caller-supplied
//! inputs, with no handshake state, transport, or record protection here.

use super::expand_label;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const KEY_LEN: usize = 32;
const ZEROES: [u8; KEY_LEN] = [0; KEY_LEN];

/// Failure to initialize a pseudorandom key or expand a TLS 1.3 label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The supplied secret is shorter than the SHA-256 output length.
    InvalidSecret,
    /// The shared HKDF-Expand-Label helper rejected the label inputs.
    LabelExpansion,
    /// The peer's Finished verify_data did not match this transcript.
    FinishedMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSecret => "TLS 1.3 secret is shorter than the hash output",
            Self::LabelExpansion => "TLS 1.3 HKDF-Expand-Label failed",
            Self::FinishedMismatch => "TLS 1.3 Finished verify_data mismatch",
        })
    }
}

impl std::error::Error for Error {}

/// RFC 8446 §7.1 early secret: HKDF-Extract(0, psk).
pub fn early_secret(psk: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    extract_secret(&ZEROES, psk)
}

/// HKDF-Extract(salt, ikm) with the extracted PRK held in a zeroizing buffer.
pub fn extract_secret(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let (mut prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut secret = Zeroizing::new([0u8; KEY_LEN]);
    secret.copy_from_slice(&prk);
    prk.as_mut_slice().zeroize();
    secret
}

/// RFC 8446 §7.1 Derive-Secret via the crate's single HKDF-Expand-Label helper.
pub fn derive_secret(
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let hkdf = Hkdf::<Sha256>::from_prk(secret).map_err(|_| Error::InvalidSecret)?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    expand_label(&hkdf, label, transcript_hash, out.as_mut()).map_err(|_| Error::LabelExpansion)?;
    Ok(out)
}

fn empty_hash() -> Zeroizing<[u8; KEY_LEN]> {
    Zeroizing::new(<[u8; KEY_LEN]>::from(Sha256::digest(b"")))
}

/// RFC 8446 §4.4.4: `finished_key = Derive-Secret(traffic_secret, "finished", "")`.
pub fn finished_key(traffic_secret: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    derive_secret(traffic_secret, b"finished", &[])
}

/// RFC 8446 §4.4.4: `verify_data = HMAC(finished_key, Hash(transcript))`.
///
/// `transcript_hash` is the 32-byte SHA-256 hash of the handshake transcript up
/// to, but not including, the Finished message being produced or checked.
pub fn finished_verify_data(
    finished_key: &[u8],
    transcript_hash: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let mut mac = Hmac::<Sha256>::new_from_slice(finished_key).map_err(|_| Error::InvalidSecret)?;
    mac.update(transcript_hash);
    let tag = mac.finalize().into_bytes();
    let mut verify_data = Zeroizing::new([0u8; KEY_LEN]);
    verify_data.copy_from_slice(&tag);
    Ok(verify_data)
}

/// Constant-time check of a peer's Finished `verify_data` (RFC 8446 §4.4.4).
///
/// `transcript_hash` must cover all messages before that Finished message.
pub fn verify_finished(
    finished_key: &[u8],
    transcript_hash: &[u8],
    expected: &[u8],
) -> Result<(), Error> {
    let expected: [u8; KEY_LEN] = expected.try_into().map_err(|_| Error::FinishedMismatch)?;
    let actual = finished_verify_data(finished_key, transcript_hash)?;
    if bool::from(actual.ct_eq(&expected)) {
        Ok(())
    } else {
        Err(Error::FinishedMismatch)
    }
}

/// Handshake secret and the two handshake traffic secrets for one transcript.
pub struct HandshakeSecrets {
    pub handshake_secret: Zeroizing<[u8; KEY_LEN]>,
    pub client_traffic: Zeroizing<[u8; KEY_LEN]>,
    pub server_traffic: Zeroizing<[u8; KEY_LEN]>,
}

/// RFC 8446 §7.1: derive the handshake secret from the early secret and ECDHE
/// input, then the client and server handshake traffic secrets over the hash
/// of the transcript through ServerHello.
pub fn handshake_secrets(
    early_secret: &[u8],
    dhe_secret: &[u8],
    transcript_hash: &[u8],
) -> Result<HandshakeSecrets, Error> {
    // The salt for this Extract is Derive-Secret(early, "derived", ""): the
    // empty transcript is hashed, not the supplied handshake transcript.
    let empty = empty_hash();
    let derived = derive_secret(early_secret, b"derived", &empty[..])?;
    let handshake_secret = extract_secret(&derived[..], dhe_secret);
    Ok(HandshakeSecrets {
        client_traffic: derive_secret(&handshake_secret[..], b"c hs traffic", transcript_hash)?,
        server_traffic: derive_secret(&handshake_secret[..], b"s hs traffic", transcript_hash)?,
        handshake_secret,
    })
}

/// RFC 8446 §7.1: master secret from the handshake secret and SHA-256 of an
/// empty transcript as the Derive-Secret context.
pub fn master_secret(handshake_secret: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let empty = empty_hash();
    let derived = derive_secret(handshake_secret, b"derived", &empty[..])?;
    Ok(extract_secret(&derived[..], &ZEROES))
}

/// Application traffic secret for the `"c ap traffic"` or `"s ap traffic"`
/// label; this is `derive_secret` under its RFC 8446 name.
pub fn traffic_secret(
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    derive_secret(secret, label, transcript_hash)
}

#[cfg(test)]
#[path = "key_schedule/tests.rs"]
mod tests;
