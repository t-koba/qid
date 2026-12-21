//! JWK and key generation helpers.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::{
    ecdsa::SigningKey,
    elliptic_curve::Generate,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey},
};

use qid_core::error::{QidError, QidResult};
use serde::{Deserialize, Serialize};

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
    let value = serde_json::to_value(jwk).map_err(|err| QidError::Internal {
        message: format!("JWK thumbprint serialization failed: {err}"),
    })?;
    qid_core::jwk::thumbprint(&value).ok_or_else(|| QidError::Crypto {
        message: "JWK has no RFC 7638 thumbprint".to_string(),
    })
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

/// Public coordinates for an RFC 9421 signature algorithm.
#[derive(Debug, Clone)]
pub enum ParsedHttpSignaturePublicKey {
    Ed25519([u8; 32]),
    Es256 { x: [u8; 32], y: [u8; 32] },
}

impl ParsedHttpSignaturePublicKey {
    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "ed25519",
            Self::Es256 { .. } => "ecdsa-p256-sha256",
        }
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> QidResult<()> {
        use ed25519_dalek::Verifier as _;
        match self {
            Self::Ed25519(x) => {
                let signature: [u8; 64] = signature.try_into().map_err(|_| QidError::Crypto {
                    message: "Ed25519 signature has an invalid length".to_string(),
                })?;
                ed25519_verifying_key(x)?
                    .verify(message, &ed25519_dalek::Signature::from_bytes(&signature))
                    .map_err(|_| QidError::Crypto {
                        message: "Ed25519 signature verification failed".to_string(),
                    })
            }
            Self::Es256 { x, y } => {
                let key = es256_verifying_key(x, y)?;
                let signature = p256::ecdsa::Signature::from_slice(signature).map_err(|_| {
                    QidError::Crypto {
                        message: "ES256 signature has an invalid length".to_string(),
                    }
                })?;
                p256::ecdsa::signature::Verifier::verify(&key, message, &signature).map_err(|_| {
                    QidError::Crypto {
                        message: "ES256 signature verification failed".to_string(),
                    }
                })
            }
        }
    }
}

fn ed25519_verifying_key(x: &[u8; 32]) -> QidResult<ed25519_dalek::VerifyingKey> {
    ed25519_dalek::VerifyingKey::from_bytes(x).map_err(|_| QidError::Crypto {
        message: "Ed25519 public JWK has an invalid key coordinate".to_string(),
    })
}

fn es256_verifying_key(x: &[u8; 32], y: &[u8; 32]) -> QidResult<p256::ecdsa::VerifyingKey> {
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..33].copy_from_slice(x);
    uncompressed[33..].copy_from_slice(y);
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&uncompressed).map_err(|_| QidError::Crypto {
        message: "ES256 public JWK has an invalid key coordinate".to_string(),
    })
}

fn ed25519_coordinate(jwk: &serde_json::Value) -> QidResult<[u8; 32]> {
    decode_coordinate(jwk.get("x").and_then(serde_json::Value::as_str))?
        .try_into()
        .map_err(|_| QidError::Crypto {
            message: "Ed25519 public JWK has an invalid key coordinate".to_string(),
        })
}

fn es256_coordinates(jwk: &serde_json::Value) -> QidResult<([u8; 32], [u8; 32])> {
    let x = decode_coordinate(jwk.get("x").and_then(serde_json::Value::as_str))?;
    let y = decode_coordinate(jwk.get("y").and_then(serde_json::Value::as_str))?;
    let invalid = |_| QidError::Crypto {
        message: "ES256 public JWK has an invalid key coordinate".to_string(),
    };
    Ok((
        x.try_into().map_err(invalid)?,
        y.try_into().map_err(invalid)?,
    ))
}

/// Validate ingress key material independently of the JOSE `alg` member.
pub fn parse_http_message_signature_public_key(
    jwk: &serde_json::Value,
) -> QidResult<ParsedHttpSignaturePublicKey> {
    let invalid = || QidError::Crypto {
        message: "expected an Ed25519 or P-256 public JWK".to_string(),
    };
    let object = jwk
        .as_object()
        .filter(|o| !o.contains_key("d"))
        .ok_or_else(invalid)?;
    let member = |name: &str| object.get(name).and_then(serde_json::Value::as_str);
    match (member("kty"), member("crv")) {
        (Some("OKP"), Some("Ed25519")) => {
            let x = ed25519_coordinate(jwk)?;
            ed25519_verifying_key(&x)?;
            Ok(ParsedHttpSignaturePublicKey::Ed25519(x))
        }
        (Some("EC"), Some("P-256")) => {
            let (x, y) = es256_coordinates(jwk)?;
            es256_verifying_key(&x, &y)?;
            Ok(ParsedHttpSignaturePublicKey::Es256 { x, y })
        }
        _ => Err(invalid()),
    }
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
    ParsedHttpSignaturePublicKey::Ed25519(ed25519_coordinate(public_jwk)?)
        .verify(message, signature)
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
    let (x, y) = es256_coordinates(public_jwk)?;
    ParsedHttpSignaturePublicKey::Es256 { x, y }.verify(message, signature)
}

/// Validate an AAuth agent public JWK with verifier-grade key parsing.
///
/// Accepts exactly the key shapes the Person Server verifier authenticates:
/// `OKP`/`Ed25519` with a 32-byte `x` that parses as an Ed25519 verifying
/// key (via `ed25519-dalek::VerifyingKey::from_bytes`, the same constructor
/// [`verify_ed25519_signature`] uses), or `EC`/`P-256` with 32-byte `x`/`y`
/// forming a point on the curve (via
/// `p256::ecdsa::VerifyingKey::from_sec1_bytes` over `0x04 || x || y`, the
/// same constructor [`verify_es256_signature`] uses). A present `alg` must
/// be a string agreeing with the key (`EdDSA` respectively `ES256`),
/// mirroring the verifier's `key_algorithm` gate; a present non-string
/// `alg` is rejected the same way, and anything else could never authenticate.
///
/// Rejects RSA and every other `kty`, other curves (`P-384`, `Ed448`,
/// `X25519`, ...), wrong-length or undecodable coordinates, points off the
/// curve, missing members, and private members. The public-key hygiene gate
/// (`qid_core::aauth::is_enrollment_public_key_jwk`: size cap, blank `kty`,
/// private material such as `d`, `p`, `q`, `dp`, `dq`, `qi`, `k`, `oth` at
/// any depth) runs first so storage-level legacy semantics stay untouched:
/// this strictness applies only to the admin enrollment surface.
///
/// Returns the RFC 7638 thumbprint computed by the shared implementation
/// (`qid_core::jwk::thumbprint`) after the enrollment gate, so the stored
/// thumbprint matches the verifier lookup. Key material never appears in
/// errors.
pub fn validate_aauth_agent_public_jwk(jwk: &serde_json::Value) -> QidResult<String> {
    fn invalid() -> QidError {
        QidError::Crypto {
            message: "AAuth agent public JWK is invalid".to_string(),
        }
    }
    let object = jwk.as_object().ok_or_else(invalid)?;
    if !qid_core::aauth::is_enrollment_public_key_jwk(jwk) {
        return Err(invalid());
    }
    let kty = object
        .get("kty")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let crv = object.get("crv").and_then(serde_json::Value::as_str);
    if let Some(alg_value) = object.get("alg") {
        let alg = alg_value.as_str().ok_or_else(invalid)?;
        let expected = match (kty, crv) {
            ("OKP", Some("Ed25519")) => "EdDSA",
            ("EC", Some("P-256")) => "ES256",
            _ => return Err(invalid()),
        };
        if alg != expected {
            return Err(invalid());
        }
    }
    match (kty, crv) {
        ("OKP", Some("Ed25519")) => {
            let x_encoded = object
                .get("x")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(invalid)?;
            let x = URL_SAFE_NO_PAD.decode(x_encoded).map_err(|_| invalid())?;
            let x: [u8; 32] = x.as_slice().try_into().map_err(|_| invalid())?;
            let _ = ed25519_dalek::VerifyingKey::from_bytes(&x).map_err(|_| invalid())?;
        }
        ("EC", Some("P-256")) => {
            let x_encoded = object
                .get("x")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(invalid)?;
            let y_encoded = object
                .get("y")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(invalid)?;
            let x = URL_SAFE_NO_PAD.decode(x_encoded).map_err(|_| invalid())?;
            let y = URL_SAFE_NO_PAD.decode(y_encoded).map_err(|_| invalid())?;
            if x.len() != 32 || y.len() != 32 {
                return Err(invalid());
            }
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..33].copy_from_slice(&x);
            uncompressed[33..65].copy_from_slice(&y);
            let _ =
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&uncompressed).map_err(|_| invalid())?;
        }
        _ => return Err(invalid()),
    }
    qid_core::aauth::jwk_thumbprint(jwk).ok_or_else(invalid)
}

#[cfg(test)]
#[path = "jwk/tests.rs"]
mod tests;
