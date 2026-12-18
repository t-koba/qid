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
mod tests {
    use super::thumbprint;
    use serde_json::json;

    const RFC7638_RSA_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

    /// RFC 7638 section 3.1: the required members hash to the published
    /// value regardless of member order or extra members.
    #[test]
    fn rfc7638_rsa_example_vector() {
        let full = json!({
            "kty": "RSA",
            "n": RFC7638_RSA_N,
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29",
        });
        assert_eq!(
            thumbprint(&full).as_deref(),
            Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
        );
        let reordered = json!({
            "e": "AQAB",
            "kid": "ignored",
            "n": RFC7638_RSA_N,
            "kty": "RSA",
        });
        assert_eq!(thumbprint(&reordered), thumbprint(&full));
    }

    /// `oct` hashes exactly `k` and `kty`, nothing else.
    #[test]
    fn oct_hashes_only_k_and_kty() {
        let jwk = json!({"kty": "oct", "k": "GawgguFyGrWKav7AX4VKUg", "kid": "extra"});
        assert_eq!(
            thumbprint(&jwk).as_deref(),
            Some("k1JnWRfC-5zzmL72vXIuBgTLfVROXBakS4OmGcrMCoc")
        );
    }

    #[test]
    fn rejects_non_object_unknown_kty_and_incomplete_members() {
        for jwk in [
            json!("not-an-object"),
            json!({"kty": "AKP", "x": "abc"}),
            json!({"kty": " "}),
            json!({"kty": "OKP", "crv": "Ed25519"}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": ""}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": 7}),
            json!({"kty": "EC", "crv": "P-256", "x": "a"}),
            json!({"n": "x"}),
        ] {
            assert_eq!(thumbprint(&jwk), None, "{jwk}");
        }
    }
}
