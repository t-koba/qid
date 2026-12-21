//! RFC 7638 JWK thumbprints shared by every key-identity check.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

/// Required JWK Thumbprint members (RFC 7638 section 3) per key type, in
/// lexicographic order so their serialization is the canonical form.
fn thumbprint_required_members(kty: &str) -> Option<&'static [&'static str]> {
    match kty {
        "RSA" => Some(&["e", "kty", "n"]),
        "EC" => Some(&["crv", "kty", "x", "y"]),
        "OKP" => Some(&["crv", "kty", "x"]),
        "oct" => Some(&["k", "kty"]),
        _ => None,
    }
}

/// Compute the RFC 7638 JWK thumbprint (SHA-256, base64url without padding).
///
/// Only the members RFC 7638 requires for `kty` are hashed, in lexicographic
/// order, so extra members (`alg`, `kid`, `use`, `x5c`, private material, ...)
/// and member order never affect the result. Returns `None` for a non-object
/// JWK, a blank or unknown `kty`, or a missing, non-string or empty required
/// member.
pub fn thumbprint(jwk: &serde_json::Value) -> Option<String> {
    let object = jwk.as_object()?;
    let kty = object.get("kty")?.as_str()?;
    let members = thumbprint_required_members(kty.trim())?;
    let mut canonical = serde_json::Map::new();
    for name in members {
        let value = object.get(*name)?.as_str()?;
        if value.is_empty() {
            return None;
        }
        canonical.insert(
            (*name).to_string(),
            serde_json::Value::String(value.to_owned()),
        );
    }
    let json = serde_json::to_string(&canonical).ok()?;
    Some(URL_SAFE_NO_PAD.encode(Sha256::digest(json.as_bytes())))
}

#[cfg(test)]
#[path = "jwk/tests.rs"]
mod tests;
