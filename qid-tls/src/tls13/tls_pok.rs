//! RFC 9966 TLS-POK identity derivation.
//!
//! Offline derivation of the EPSK external identity from a raw public key's
//! DER `SubjectPublicKeyInfo`, plus the pinned `ImportedIdentity` context.
//! The EPSK Base Key is that same DER SPKI; no private key is handled here.

use super::external_psk::ImportedIdentity;
use hkdf::Hkdf;
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroizing;

pub const CONTEXT: &[u8] = b"tls13-bsk";
pub const RAW_PUBLIC_KEY: u8 = 2;
pub const CLIENT_CERTIFICATE_TYPE_TYPE: u16 = 0x0013;
pub const SERVER_CERTIFICATE_TYPE_TYPE: u16 = 0x0014;
const IDENTITY_LEN: usize = 32;
const ZERO_SALT: [u8; IDENTITY_LEN] = [0; IDENTITY_LEN];
const IDENTITY_INFO: &[u8] = b"tls13-bspsk-identity";

/// An SPKI base key could not be turned into a TLS-POK identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    EmptyBaseKey,
    Derivation,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyBaseKey => "TLS-POK base key is empty",
            Self::Derivation => "TLS-POK identity derivation failed",
        })
    }
}

impl std::error::Error for Error {}

/// RFC 9966 §3.1 `epskid` from a DER-encoded EC `SubjectPublicKeyInfo`.
pub fn epskid(base_key: &[u8]) -> Result<Zeroizing<[u8; IDENTITY_LEN]>, Error> {
    if base_key.is_empty() {
        return Err(Error::EmptyBaseKey);
    }
    let hkdf = Hkdf::<Sha256>::new(Some(&ZERO_SALT), base_key);
    let mut identity = Zeroizing::new([0u8; IDENTITY_LEN]);
    hkdf.expand(IDENTITY_INFO, identity.as_mut())
        .map_err(|_| Error::Derivation)?;
    Ok(identity)
}

/// RFC 9966 §3.1 `ImportedIdentity` for a TLS-POK raw public key.
pub fn imported_identity(base_key: &[u8]) -> Result<ImportedIdentity, Error> {
    let identity = epskid(base_key)?;
    ImportedIdentity::new(identity.to_vec(), CONTEXT.to_vec()).map_err(|_| Error::Derivation)
}

#[cfg(test)]
#[path = "tls_pok/tests.rs"]
mod tests;
