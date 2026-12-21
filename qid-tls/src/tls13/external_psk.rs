//! RFC 9258 external PSK import and the RFC 9973 empty extension.
//!
//! These are offline byte computations: identity encoding, HKDF derivation and
//! extension framing. No handshake state, listener or transport lives here,
//! and this module does not implement TLS-POK authentication.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

/// Target protocol field of an RFC 9258 `ImportedIdentity`: TLS 1.3 (RFC 8446).
pub const TARGET_PROTOCOL: u16 = 0x0304;
/// Target KDF field of an RFC 9258 `ImportedIdentity`: HKDF-SHA256.
pub const TARGET_KDF: u16 = 0x0001;
/// RFC 9973 `tls_cert_with_extern_psk` extension type.
pub const EXTENSION_TYPE: u16 = 0x0021;

const SALT: [u8; 32] = [0; 32];
const KEY_LEN: usize = 32;
const EXTENSION_HEADER_LEN: usize = 4;

/// Encoded extension with type 33 and zero-length `extension_data`.
pub const EMPTY_EXTENSION: [u8; EXTENSION_HEADER_LEN] =
    [(EXTENSION_TYPE >> 8) as u8, EXTENSION_TYPE as u8, 0, 0];

/// Invalid identity input, failed derivation or malformed RFC 9973 extension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    EmptyExternalIdentity,
    FieldTooLong,
    Derivation,
    InvalidExtension,
    UnsupportedTarget,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyExternalIdentity => "external identity must not be empty",
            Self::FieldTooLong => "imported identity field exceeds u16 length",
            Self::Derivation => "TLS 1.3 label expansion failed",
            Self::InvalidExtension => "invalid RFC 9973 empty extension",
            Self::UnsupportedTarget => "imported identity target must be TLS 1.3 with HKDF-SHA256",
        })
    }
}

impl std::error::Error for Error {}

/// RFC 9258 §5.1 `ImportedIdentity` fields. `new` pins the target protocol
/// and KDF; direct construction is checked again by `encode`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedIdentity {
    pub external_identity: Vec<u8>,
    pub context: Vec<u8>,
    pub target_protocol: u16,
    pub target_kdf: u16,
}

impl ImportedIdentity {
    /// Build an identity for TLS 1.3 with HKDF-SHA256.
    pub fn new(external_identity: Vec<u8>, context: Vec<u8>) -> Result<Self, Error> {
        let identity = Self {
            external_identity,
            context,
            target_protocol: TARGET_PROTOCOL,
            target_kdf: TARGET_KDF,
        };
        identity.validate()?;
        Ok(identity)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.target_protocol != TARGET_PROTOCOL || self.target_kdf != TARGET_KDF {
            return Err(Error::UnsupportedTarget);
        }
        if self.external_identity.is_empty() {
            return Err(Error::EmptyExternalIdentity);
        }
        if self.external_identity.len() > usize::from(u16::MAX)
            || self.context.len() > usize::from(u16::MAX)
        {
            return Err(Error::FieldTooLong);
        }
        Ok(())
    }

    /// RFC 9258 §5.1: each variable-length field carries a big-endian u16
    /// length, and the two target fields are big-endian u16 values.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let external_len = u16::try_from(self.external_identity.len())
            .map_err(|_| Error::FieldTooLong)?
            .to_be_bytes();
        let context_len = u16::try_from(self.context.len())
            .map_err(|_| Error::FieldTooLong)?
            .to_be_bytes();
        let mut encoded = Vec::with_capacity(
            EXTENSION_HEADER_LEN + self.external_identity.len() + self.context.len() + 4,
        );
        encoded.extend_from_slice(&external_len);
        encoded.extend_from_slice(&self.external_identity);
        encoded.extend_from_slice(&context_len);
        encoded.extend_from_slice(&self.context);
        encoded.extend_from_slice(&self.target_protocol.to_be_bytes());
        encoded.extend_from_slice(&self.target_kdf.to_be_bytes());
        Ok(encoded)
    }
}

/// RFC 9258 §5.1: import an external PSK into a TLS 1.3 PSK.
///
/// `epskx = HKDF-Extract(0, epsk)` and `ipsk = HKDF-Expand-Label(epskx,
/// "derived psk", SHA256(ImportedIdentity), 32)`. The key is returned in a
/// zeroizing buffer; this function performs no handshake or PSK storage.
pub fn import_external_psk(
    epsk: &[u8],
    identity: &ImportedIdentity,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let hash = Zeroizing::new(<[u8; KEY_LEN]>::from(Sha256::digest(identity.encode()?)));
    let epskx = Hkdf::<Sha256>::new(Some(&SALT), epsk);
    let mut ipsk = Zeroizing::new(vec![0u8; KEY_LEN]);
    super::expand_label(&epskx, b"derived psk", &hash[..], ipsk.as_mut())
        .map_err(|_| Error::Derivation)?;
    Ok(ipsk)
}

/// RFC 9258 §5.2 binder key for an imported PSK.
///
/// `Derive-Secret(HKDF-Extract(0, ipsk), "imp binder", "")`; RFC 8446 §7.1
/// hashes the empty Messages argument, so the label context is SHA256("").
pub fn imported_binder_key(ipsk: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    binder_key(ipsk, b"imp binder")
}

fn binder_key(ipsk: &[u8], label: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let early_secret = Hkdf::<Sha256>::new(Some(&SALT), ipsk);
    let transcript_hash = Zeroizing::new(<[u8; KEY_LEN]>::from(Sha256::digest(b"")));
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    super::expand_label(&early_secret, label, &transcript_hash[..], out.as_mut())
        .map_err(|_| Error::Derivation)?;
    Ok(out)
}

/// RFC 8446 §4.2.11.2 / RFC 8448 PSK binder over a ClientHello prefix.
///
/// `transcript_hash = SHA256(prefix)`, `finished_key =
/// HKDF-Expand-Label(binder_key, "finished", "", 32)` and `binder =
/// HMAC-SHA256(finished_key, transcript_hash)`. The finished key and binder
/// are returned in zeroizing buffers.
pub fn psk_binder(
    binder_key: &[u8; KEY_LEN],
    transcript_prefix: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let transcript_hash = Zeroizing::new(<[u8; KEY_LEN]>::from(Sha256::digest(transcript_prefix)));
    let prk = Hkdf::<Sha256>::from_prk(binder_key).map_err(|_| Error::Derivation)?;
    let mut finished_key = Zeroizing::new([0u8; KEY_LEN]);
    super::expand_label(&prk, b"finished", b"", finished_key.as_mut())
        .map_err(|_| Error::Derivation)?;
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&finished_key[..]).map_err(|_| Error::Derivation)?;
    mac.update(&transcript_hash[..]);
    let mut binder = Zeroizing::new([0u8; KEY_LEN]);
    binder.copy_from_slice(&mac.finalize().into_bytes()[..]);
    Ok(binder)
}

/// RFC 9258 §5.2 binder for an imported PSK over a ClientHello prefix.
///
/// Uses the `imp binder` key from `imported_binder_key` with the RFC 8446
/// binder computation. No handshake state is involved.
pub fn imported_psk_binder(
    ipsk: &[u8],
    transcript_prefix: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let binder_key = imported_binder_key(ipsk)?;
    psk_binder(&binder_key, transcript_prefix)
}

/// Encode the RFC 9973 `tls_cert_with_extern_psk` extension as `extension_type || 0x0000 ||`
/// empty `extension_data`; no handshake message is constructed here.
pub fn encode_empty_extension() -> [u8; EXTENSION_HEADER_LEN] {
    EMPTY_EXTENSION
}

/// Validate the `extension_data` body of an RFC 9973 extension: only exactly
/// zero bytes are accepted, never a populated body.
pub fn parse_empty_extension(data: &[u8]) -> Result<(), Error> {
    if data.is_empty() {
        Ok(())
    } else {
        Err(Error::InvalidExtension)
    }
}

/// Parse a whole framed ClientHello/ServerHello extension of type 33: u16 type,
/// u16 data length, `extension_data`. Rejects other types, truncated framing,
/// trailing bytes and any nonzero-length body.
pub fn parse_extension(wire: &[u8]) -> Result<(), Error> {
    if wire.len() < EXTENSION_HEADER_LEN {
        return Err(Error::InvalidExtension);
    }
    let extension_type = u16::from_be_bytes([wire[0], wire[1]]);
    let data_len = usize::from(u16::from_be_bytes([wire[2], wire[3]]));
    if extension_type != EXTENSION_TYPE || wire.len() != EXTENSION_HEADER_LEN + data_len {
        return Err(Error::InvalidExtension);
    }
    parse_empty_extension(&wire[EXTENSION_HEADER_LEN..])
}

#[cfg(test)]
#[path = "external_psk/tests.rs"]
mod tests;
