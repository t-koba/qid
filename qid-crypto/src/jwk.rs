//! JWK and key generation helpers.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::{
    ecdsa::SigningKey,
    elliptic_curve::Generate,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey},
};

use qid_core::error::{QidError, QidResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub(crate) fn generate_es256_signing_key() -> anyhow::Result<SigningKey> {
    SigningKey::try_generate_from_rng(&mut getrandom::SysRng).map_err(Into::into)
}

/// A JSON Web Key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    pub kid: String,
    #[serde(rename = "use", skip_serializing_if = "Option::is_none")]
    pub use_: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
}

/// A JWK Set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    pub fn new(keys: Vec<Jwk>) -> Self {
        Self { keys }
    }
}

/// Return JWK values matching the optional `kid` header exactly.
///
/// Without a `kid`, all entries remain candidates for caller-side validation.
pub fn matching_jwk_candidates<'a>(
    keys: &'a [serde_json::Value],
    kid: Option<&str>,
) -> Vec<&'a serde_json::Value> {
    keys.iter()
        .filter(|key| {
            kid.is_none_or(|expected| {
                key.get("kid").and_then(|value| value.as_str()) == Some(expected)
            })
        })
        .collect()
}

/// A generated key pair with PEM private key, public key, and public JWK.
pub struct GeneratedKeyPair {
    pub kid: String,
    pub private_pem: String,
    pub public_pem: String,
    pub public_jwk: Jwk,
}

/// Generate a new ES256 key pair.
pub fn generate_es256(kid: impl Into<String>) -> anyhow::Result<GeneratedKeyPair> {
    let kid = kid.into();
    let signing_key = generate_es256_signing_key()?;
    let private_pem = signing_key
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)?
        .to_string();

    let verifying_key = signing_key.verifying_key();
    let public_pem = verifying_key
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)?
        .to_string();
    let encoded_point = verifying_key.to_sec1_point(false);
    let x = encoded_point
        .x()
        .map(|b| qid_core::util::base64_url_encode(b));
    let y = encoded_point
        .y()
        .map(|b| qid_core::util::base64_url_encode(b));

    let public_jwk = Jwk {
        kty: "EC".to_string(),
        crv: Some("P-256".to_string()),
        x,
        y,
        n: None,
        e: None,
        kid: kid.clone(),
        use_: Some("sig".to_string()),
        alg: Some("ES256".to_string()),
    };

    Ok(GeneratedKeyPair {
        kid,
        private_pem,
        public_pem,
        public_jwk,
    })
}

/// Generate a new EdDSA (Ed25519) key pair.
pub fn generate_eddsa(kid: impl Into<String>) -> anyhow::Result<GeneratedKeyPair> {
    use ed25519_dalek::{
        SigningKey,
        pkcs8::{EncodePrivateKey, EncodePublicKey},
    };
    use rand::rngs::OsRng;
    let kid = kid.into();
    let mut secret = [0u8; 32];
    use rand::RngCore;
    OsRng.fill_bytes(&mut secret);
    let signing_key = SigningKey::from_bytes(&secret);
    let private_pem = signing_key
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)?
        .to_string();
    let verifying_key = signing_key.verifying_key();
    let public_pem = verifying_key
        .to_public_key_pem(p256::pkcs8::LineEnding::LF)?
        .to_string();

    let public_jwk = Jwk {
        kty: "OKP".to_string(),
        crv: Some("Ed25519".to_string()),
        x: Some(qid_core::util::base64_url_encode(verifying_key.as_bytes())),
        y: None,
        n: None,
        e: None,
        kid: kid.clone(),
        use_: Some("sig".to_string()),
        alg: Some("EdDSA".to_string()),
    };

    Ok(GeneratedKeyPair {
        kid,
        private_pem,
        public_pem,
        public_jwk,
    })
}

/// Reconstruct a JWK from an existing ES256 private key PEM.
///
/// Expects PKCS#8 (`-----BEGIN PRIVATE KEY-----`) format.
pub fn es256_jwk_from_pem(kid: impl Into<String>, pem: &str) -> anyhow::Result<Jwk> {
    let kid = kid.into();
    let signing_key = SigningKey::from_pkcs8_pem(pem)?;
    let verifying_key = signing_key.verifying_key();
    let encoded_point = verifying_key.to_sec1_point(false);
    let x = encoded_point
        .x()
        .map(|b| qid_core::util::base64_url_encode(b));
    let y = encoded_point
        .y()
        .map(|b| qid_core::util::base64_url_encode(b));

    Ok(Jwk {
        kty: "EC".to_string(),
        crv: Some("P-256".to_string()),
        x,
        y,
        n: None,
        e: None,
        kid,
        use_: Some("sig".to_string()),
        alg: Some("ES256".to_string()),
    })
}

/// Reconstruct a JWK from an existing Ed25519 private key PEM.
///
/// Expects PKCS#8 (`-----BEGIN PRIVATE KEY-----`) format.
pub fn eddsa_jwk_from_pem(kid: impl Into<String>, pem: &str) -> anyhow::Result<Jwk> {
    use ed25519_dalek::{SigningKey, pkcs8::DecodePrivateKey};
    let kid = kid.into();
    let signing_key = SigningKey::from_pkcs8_pem(pem)?;
    let verifying_key = signing_key.verifying_key();

    Ok(Jwk {
        kty: "OKP".to_string(),
        crv: Some("Ed25519".to_string()),
        x: Some(qid_core::util::base64_url_encode(verifying_key.as_bytes())),
        y: None,
        n: None,
        e: None,
        kid,
        use_: Some("sig".to_string()),
        alg: Some("EdDSA".to_string()),
    })
}

/// Compute the JWK Thumbprint per RFC 7638 using SHA-256.
pub fn jwk_thumbprint(jwk: &Jwk) -> QidResult<String> {
    let mut canonical = serde_json::Map::new();
    if let Some(ref crv) = jwk.crv {
        canonical.insert("crv".to_string(), serde_json::Value::String(crv.clone()));
    }
    canonical.insert(
        "kty".to_string(),
        serde_json::Value::String(jwk.kty.clone()),
    );
    if let Some(ref x) = jwk.x {
        canonical.insert("x".to_string(), serde_json::Value::String(x.clone()));
    }
    if let Some(ref y) = jwk.y {
        canonical.insert("y".to_string(), serde_json::Value::String(y.clone()));
    }
    if let Some(ref e) = jwk.e {
        canonical.insert("e".to_string(), serde_json::Value::String(e.clone()));
    }
    if let Some(ref n) = jwk.n {
        canonical.insert("n".to_string(), serde_json::Value::String(n.clone()));
    }
    let json = serde_json::to_string(&canonical).map_err(|e| QidError::Internal {
        message: format!("JWK thumbprint serialization failed: {e}"),
    })?;
    let hash = Sha256::digest(json.as_bytes());
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash))
}

/// Compute the JWK Thumbprint URI per RFC 9278.
pub fn jwk_thumbprint_uri(jwk: &Jwk) -> QidResult<String> {
    let thumbprint = jwk_thumbprint(jwk)?;
    Ok(format!(
        "urn:ietf:params:oauth:jwk-thumbprint:sha-256:{thumbprint}"
    ))
}

/// Decode one base64url (no padding) JWK coordinate without describing it.
fn decode_coordinate(value: Option<&str>) -> QidResult<Vec<u8>> {
    let encoded = value.ok_or_else(|| QidError::Crypto {
        message: "public JWK is missing a key coordinate".to_string(),
    })?;
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| QidError::Crypto {
            message: "public JWK has an undecodable key coordinate".to_string(),
        })
}

/// Verify a raw Ed25519 signature over `message` with the `x` coordinate of a
/// public JWK.
///
/// This verifies HTTP message signatures (RFC 9421 style), not JWTs: the
/// caller supplies the exact signed bytes. Key material never appears in
/// errors.
pub fn verify_ed25519_signature(
    public_jwk: &serde_json::Value,
    message: &[u8],
    signature: &[u8],
) -> QidResult<()> {
    use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
    let x = decode_coordinate(public_jwk.get("x").and_then(serde_json::Value::as_str))?;
    let x: [u8; 32] = x.as_slice().try_into().map_err(|_| QidError::Crypto {
        message: "Ed25519 public JWK has an invalid key coordinate".to_string(),
    })?;
    let signature: [u8; 64] = signature.try_into().map_err(|_| QidError::Crypto {
        message: "Ed25519 signature has an invalid length".to_string(),
    })?;
    let key = VerifyingKey::from_bytes(&x).map_err(|_| QidError::Crypto {
        message: "Ed25519 public JWK has an invalid key coordinate".to_string(),
    })?;
    key.verify(message, &Signature::from_bytes(&signature))
        .map_err(|_| QidError::Crypto {
            message: "Ed25519 signature verification failed".to_string(),
        })
}

/// Verify a raw ECDSA P-256/SHA-256 signature over `message` with the `x`/`y`
/// coordinates of a public JWK. The signature is the fixed 64-byte `R || S`
/// form used by HTTP message signatures (RFC 9421 style), not ASN.1 DER and
/// not a JWT. Key material never appears in errors.
pub fn verify_es256_signature(
    public_jwk: &serde_json::Value,
    message: &[u8],
    signature: &[u8],
) -> QidResult<()> {
    use p256::ecdsa::{Signature, VerifyingKey};
    let x = decode_coordinate(public_jwk.get("x").and_then(serde_json::Value::as_str))?;
    let y = decode_coordinate(public_jwk.get("y").and_then(serde_json::Value::as_str))?;
    if x.len() != 32 || y.len() != 32 {
        return Err(QidError::Crypto {
            message: "ES256 public JWK has an invalid key coordinate".to_string(),
        });
    }
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..33].copy_from_slice(&x);
    uncompressed[33..65].copy_from_slice(&y);
    let key = VerifyingKey::from_sec1_bytes(&uncompressed).map_err(|_| QidError::Crypto {
        message: "ES256 public JWK has an invalid key coordinate".to_string(),
    })?;
    let signature = Signature::from_slice(signature).map_err(|_| QidError::Crypto {
        message: "ES256 signature has an invalid length".to_string(),
    })?;
    p256::ecdsa::signature::Verifier::verify(&key, message, &signature).map_err(|_| {
        QidError::Crypto {
            message: "ES256 signature verification failed".to_string(),
        }
    })
}

/// Compute a key ID from a JWK thumbprint.
pub fn compute_kid(jwk: &Jwk) -> String {
    let mut thumbprint = HashMap::new();
    thumbprint.insert("crv", jwk.crv.clone().unwrap_or_default());
    thumbprint.insert("kty", jwk.kty.clone());
    thumbprint.insert("x", jwk.x.clone().unwrap_or_default());
    thumbprint.insert("y", jwk.y.clone().unwrap_or_default());
    let json = serde_json::to_string(&thumbprint).unwrap_or_default();
    let hash = Sha256::digest(json.as_bytes());
    URL_SAFE_NO_PAD.encode(hash)
}

#[cfg(test)]
mod tests {
    use super::{generate_eddsa, generate_es256, verify_ed25519_signature, verify_es256_signature};

    #[test]
    fn public_jwk_serialization_omits_unset_optional_members() {
        let generated = generate_es256("test").unwrap();
        let jwk = serde_json::to_value(generated.public_jwk).unwrap();
        for name in ["n", "e", "d"] {
            assert!(
                jwk.get(name).is_none(),
                "unset member {name} must be omitted"
            );
        }
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
    }

    #[test]
    fn raw_ed25519_signatures_verify_and_reject_tampering() {
        let generated = generate_eddsa("test-ed").unwrap();
        let public = serde_json::to_value(&generated.public_jwk).unwrap();
        use ed25519_dalek::pkcs8::DecodePrivateKey as _;
        let signing = ed25519_dalek::SigningKey::from_pkcs8_pem(&generated.private_pem).unwrap();
        use ed25519_dalek::Signer as _;
        let message = b"verify me";
        let signature = signing.sign(message);
        verify_ed25519_signature(&public, message, &signature.to_bytes()).unwrap();
        let mut tampered = message.to_vec();
        tampered[0] ^= 1;
        assert!(verify_ed25519_signature(&public, &tampered, &signature.to_bytes()).is_err());
        let mut bad = signature.to_bytes();
        bad[0] ^= 1;
        assert!(verify_ed25519_signature(&public, message, &bad).is_err());
        assert!(verify_ed25519_signature(&public, message, b"short").is_err());
    }

    #[test]
    fn raw_es256_signatures_verify_and_reject_tampering() {
        let generated = generate_es256("test-ec").unwrap();
        let public = serde_json::to_value(&generated.public_jwk).unwrap();
        let signing = {
            use p256::pkcs8::DecodePrivateKey as _;
            p256::ecdsa::SigningKey::from_pkcs8_pem(&generated.private_pem).unwrap()
        };
        use p256::ecdsa::signature::Signer as _;
        let message = b"verify me";
        let signature: p256::ecdsa::Signature = signing.sign(message);
        verify_es256_signature(&public, message, &signature.to_bytes()).unwrap();
        let mut tampered = message.to_vec();
        tampered[0] ^= 1;
        assert!(verify_es256_signature(&public, &tampered, &signature.to_bytes()).is_err());
        assert!(verify_es256_signature(&public, message, b"short").is_err());
    }
}
