use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, TokenData, Validation, decode, encode,
};
use p256::pkcs8::EncodePublicKey;
use qid_core::error::{QidError, QidResult};
use qid_core::jwt::{JwtClaims, Signer};
use qid_core::util::base64_url_encode;
use serde::Serialize;
#[cfg(test)]
use std::collections::HashMap;
use std::collections::HashSet;

use crate::jwk::{Jwk, matching_jwk_candidates};
use crate::keyring::{RemoteSignerConfig, RemoteSignerTransport, remote_sign};

/// An access token / refresh token pair.
///
/// The pair carries both tokens' absolute expiries and the family
/// deadline as absolute timestamps. Callers derive the
/// draft-ietf-oauth-refresh-token-expiration-03 durations
/// (`refresh_token_timeout`, `authorization_expires_in`) from them via
/// [`refresh_expiration_values`] sampled when the response is generated,
/// so asynchronous issuance work before that point cannot stale them.
#[derive(Debug, Clone)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub access_jti: String,
    pub refresh_jti: String,
    pub access_expires_at: u64,
    pub refresh_token_expires_at: u64,
    pub authorization_expires_at: u64,
}

/// Derive draft-ietf-oauth-refresh-token-expiration-03 timeout values from
/// the values used to sign the refresh token.
///
/// Returns `(refresh_token_timeout, authorization_expires_in)`:
/// the presented refresh token's `exp` minus now, and the family deadline
/// minus now. Both saturate at zero past expiry.
pub fn refresh_expiration_values(
    now: u64,
    refresh_token_exp: u64,
    family_deadline: u64,
) -> (u64, u64) {
    (
        refresh_token_exp.saturating_sub(now),
        family_deadline.saturating_sub(now),
    )
}

/// Validate the syntax of an `x5c` JOSE header value. This checks canonical
/// standard-base64 entries and non-empty decoded bytes; certificate parsing
/// and trust validation remain the consumer's responsibility.
pub fn validate_x5c_header(x5c: &[String]) -> QidResult<()> {
    if x5c_chain_is_valid(x5c) {
        Ok(())
    } else {
        Err(QidError::Crypto {
            message: "x5c chain is malformed".to_string(),
        })
    }
}

fn x5c_chain_is_valid(x5c: &[String]) -> bool {
    if x5c.is_empty() {
        return false;
    }
    for entry in x5c {
        if entry.is_empty() || entry.bytes().any(|b| b.is_ascii_whitespace()) {
            return false;
        }
        let Ok(decoded) = STANDARD.decode(entry) else {
            return false;
        };
        if decoded.is_empty() {
            return false;
        }
        if STANDARD.encode(&decoded) != *entry {
            return false;
        }
    }
    true
}

/// Local JWT signer backed by private key material held in process memory.
///
/// Constructors validate the supplied PEM or secret enough to build both the
/// signing and verification keys. They do not persist key material and do not
/// zeroize the `jsonwebtoken` key objects, so long-lived production deployments
/// should load private keys through the encrypted keystore path before building
/// this signer.
#[derive(Clone)]
pub struct LocalSigner {
    kid: String,
    algorithm: Algorithm,
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    ec_signing_key: Option<p256::ecdsa::SigningKey>,
}

impl std::fmt::Debug for LocalSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSigner")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl LocalSigner {
    /// Create an ES256 signer from a PKCS#8 P-256 private key PEM.
    ///
    /// Fails if the input is not UTF-8 PEM, is not a valid PKCS#8 EC private
    /// key, or cannot be converted into `jsonwebtoken` encoding/decoding keys.
    pub fn from_ec_pem(kid: impl Into<String>, pem: &[u8]) -> anyhow::Result<Self> {
        use p256::pkcs8::DecodePrivateKey;
        let signing_key = p256::ecdsa::SigningKey::from_pkcs8_pem(
            std::str::from_utf8(pem).map_err(|e| anyhow::anyhow!("invalid pem: {e}"))?,
        )?;
        let encoding_key = EncodingKey::from_ec_pem(pem)?;
        let public_pem = signing_key
            .verifying_key()
            .to_public_key_pem(p256::pkcs8::LineEnding::LF)?;
        let decoding_key = DecodingKey::from_ec_pem(public_pem.as_bytes())?;
        Ok(Self {
            kid: kid.into(),
            algorithm: Algorithm::ES256,
            encoding_key,
            decoding_key,
            ec_signing_key: Some(signing_key),
        })
    }

    /// Create an RS256 signer from an RSA private key PEM.
    ///
    /// The same PEM is used to construct the local verification key. Fails if
    /// the PEM cannot be parsed by `jsonwebtoken`.
    pub fn from_rsa_pem(kid: impl Into<String>, pem: &[u8]) -> anyhow::Result<Self> {
        let encoding_key = EncodingKey::from_rsa_pem(pem)?;
        let decoding_key = DecodingKey::from_rsa_pem(pem)?;
        Ok(Self {
            kid: kid.into(),
            algorithm: Algorithm::RS256,
            encoding_key,
            decoding_key,
            ec_signing_key: None,
        })
    }

    /// Create an EdDSA signer from a PKCS#8 Ed25519 private key PEM.
    ///
    /// Fails if the input is not UTF-8 PEM or the key is not a valid Ed25519
    /// PKCS#8 private key.
    pub fn from_eddsa_pem(kid: impl Into<String>, pem: &[u8]) -> anyhow::Result<Self> {
        use ed25519_dalek::{
            SigningKey,
            pkcs8::{DecodePrivateKey, EncodePrivateKey},
        };
        let pem_str = std::str::from_utf8(pem).map_err(|e| anyhow::anyhow!("invalid PEM: {e}"))?;
        let signing_key = SigningKey::from_pkcs8_pem(pem_str)?;
        let secret_doc = signing_key.to_pkcs8_der()?;
        let verifying_key = signing_key.verifying_key();
        let encoding_key = EncodingKey::from_ed_der(secret_doc.as_bytes());
        let decoding_key = DecodingKey::from_ed_der(verifying_key.as_bytes());
        Ok(Self {
            kid: kid.into(),
            algorithm: Algorithm::EdDSA,
            encoding_key,
            decoding_key,
            ec_signing_key: None,
        })
    }

    /// Create an HS256 signer from a shared secret.
    ///
    /// Callers must provide sufficient entropy and keep the secret scoped to a
    /// single trust domain; this constructor cannot distinguish weak secrets.
    pub fn from_secret(kid: impl Into<String>, secret: &[u8]) -> Self {
        let encoding_key = EncodingKey::from_secret(secret);
        let decoding_key = DecodingKey::from_secret(secret);
        Self {
            kid: kid.into(),
            algorithm: Algorithm::HS256,
            encoding_key,
            decoding_key,
            ec_signing_key: None,
        }
    }

    /// Return the key identifier placed into JOSE headers by this signer.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    fn sign_header(&self, claims: &JwtClaims, header: &Header) -> anyhow::Result<String> {
        if let Some(signing_key) = &self.ec_signing_key {
            return encode_es256_deterministic(header, claims, signing_key);
        }
        Ok(encode(header, claims, &self.encoding_key)?)
    }
}

fn decode_signed_claims_ignoring_expiration(
    token: &str,
    algorithm: Algorithm,
    decoding_key: &DecodingKey,
) -> anyhow::Result<TokenData<JwtClaims>> {
    let mut validation = Validation::new(algorithm);
    validation.validate_aud = false;
    validation.validate_exp = false;
    validation.set_required_spec_claims(&["exp"]);
    Ok(decode(token, decoding_key, &validation)?)
}

impl Signer for LocalSigner {
    fn sign(&self, claims: &JwtClaims) -> anyhow::Result<String> {
        self.sign_with_typ(claims, "JWT")
    }

    fn sign_with_typ(&self, claims: &JwtClaims, typ: &str) -> anyhow::Result<String> {
        let mut header = Header::new(self.algorithm);
        header.kid = Some(self.kid.clone());
        header.typ = Some(typ.to_string());
        self.sign_header(claims, &header)
    }

    fn sign_with_typ_and_x5c(
        &self,
        claims: &JwtClaims,
        typ: &str,
        x5c: &[String],
    ) -> anyhow::Result<String> {
        validate_x5c_header(x5c)?;
        let mut header = Header::new(self.algorithm);
        header.kid = Some(self.kid.clone());
        header.typ = Some(typ.to_string());
        header.x5c = Some(x5c.to_vec());
        self.sign_header(claims, &header)
    }

    /// Verify the JWT signature and algorithm, require `exp` present, and reject
    /// tokens expired beyond the 60s leeway. `aud`, `iss`, `sub`, and `nbf`
    /// are not validated here. Callers MUST enforce audience/issuer binding
    /// via [`Signer::decode_with_aud`] where needed, and MUST NOT use this
    /// function to inspect expired tokens.
    fn decode_signature_only(&self, token: &str) -> anyhow::Result<TokenData<JwtClaims>> {
        let mut validation = Validation::new(self.algorithm);
        validation.validate_aud = false;
        Ok(decode(token, &self.decoding_key, &validation)?)
    }

    fn decode_signature_allow_expired(&self, token: &str) -> anyhow::Result<TokenData<JwtClaims>> {
        decode_signed_claims_ignoring_expiration(token, self.algorithm, &self.decoding_key)
    }

    fn decode_with_aud(
        &self,
        token: &str,
        expected_audience: &str,
    ) -> anyhow::Result<TokenData<JwtClaims>> {
        let mut validation = Validation::new(self.algorithm);
        validation.validate_aud = true;
        validation.aud = Some(HashSet::from([expected_audience.to_string()]));
        // validate_aud only checks an aud claim that is present; require it so
        // an aud-less token cannot satisfy a caller's audience binding.
        validation.set_required_spec_claims(&["exp", "aud"]);
        Ok(decode(token, &self.decoding_key, &validation)?)
    }

    fn algorithm(&self) -> &'static str {
        match self.algorithm {
            Algorithm::HS256 => "HS256",
            Algorithm::RS256 => "RS256",
            Algorithm::ES256 => "ES256",
            Algorithm::EdDSA => "EdDSA",
            _ => "unknown",
        }
    }
}

#[derive(Debug, Serialize)]
struct RemoteJwtHeader<'a> {
    alg: &'a str,
    kid: &'a str,
    typ: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    x5c: Option<&'a [String]>,
}

fn remote_sign_jwt_with_header<T: RemoteSignerTransport + ?Sized>(
    transport: &T,
    config: &RemoteSignerConfig,
    claims: &JwtClaims,
    typ: &str,
    x5c: Option<&[String]>,
) -> QidResult<String> {
    let header = RemoteJwtHeader {
        alg: config.algorithm.as_str(),
        kid: config.key_id.as_str(),
        typ,
        x5c,
    };
    let header_json = serde_json::to_vec(&header).map_err(|err| QidError::Crypto {
        message: format!("failed to serialize JWT header: {err}"),
    })?;
    let claims_json = serde_json::to_vec(claims).map_err(|err| QidError::Crypto {
        message: format!("failed to serialize JWT claims: {err}"),
    })?;
    let signing_input = format!(
        "{}.{}",
        base64_url_encode(&header_json),
        base64_url_encode(&claims_json)
    );
    let response = remote_sign(transport, config, signing_input.as_bytes().to_vec())?;
    Ok(format!(
        "{}.{}",
        signing_input,
        base64_url_encode(&response.signature)
    ))
}

/// Sign JWT claims with a configured remote signer and return a compact JWT.
pub fn remote_sign_jwt<T: RemoteSignerTransport>(
    transport: &T,
    config: &RemoteSignerConfig,
    claims: &JwtClaims,
    typ: &str,
) -> QidResult<String> {
    remote_sign_jwt_with_header(transport, config, claims, typ, None)
}

/// Sign JWT claims with a configured remote signer, embedding an `x5c`
/// chain while preserving the configured `alg`/`kid`.
pub fn remote_sign_jwt_with_x5c<T: RemoteSignerTransport>(
    transport: &T,
    config: &RemoteSignerConfig,
    claims: &JwtClaims,
    typ: &str,
    x5c: &[String],
) -> QidResult<String> {
    validate_x5c_header(x5c)?;
    remote_sign_jwt_with_header(transport, config, claims, typ, Some(x5c))
}

/// Remote JWT signer backed by a KMS/HSM/PKCS#11 transport and a pinned public JWK.
pub struct RemoteJwtSigner<T> {
    transport: T,
    config: RemoteSignerConfig,
    algorithm: Algorithm,
    decoding_key: DecodingKey,
}

impl<T> std::fmt::Debug for RemoteJwtSigner<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteJwtSigner")
            .field("key_id", &self.config.key_id)
            .field("algorithm", &self.config.algorithm)
            .finish_non_exhaustive()
    }
}

impl<T: RemoteSignerTransport> RemoteJwtSigner<T> {
    pub fn new(transport: T, config: RemoteSignerConfig, public_jwk: &Jwk) -> QidResult<Self> {
        validate_remote_jwk_binding(&config, public_jwk)?;
        let algorithm = algorithm_from_name(&config.algorithm)?;
        let decoding_key = decoding_key_from_jwk(public_jwk, algorithm)?;
        Ok(Self {
            transport,
            config,
            algorithm,
            decoding_key,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.config.key_id
    }
}

impl<T: RemoteSignerTransport + Send + Sync> Signer for RemoteJwtSigner<T> {
    fn sign(&self, claims: &JwtClaims) -> anyhow::Result<String> {
        self.sign_with_typ(claims, "JWT")
    }

    fn sign_with_typ(&self, claims: &JwtClaims, typ: &str) -> anyhow::Result<String> {
        remote_sign_jwt(&self.transport, &self.config, claims, typ)
            .map_err(|err| anyhow::anyhow!(err.message()))
    }

    fn sign_with_typ_and_x5c(
        &self,
        claims: &JwtClaims,
        typ: &str,
        x5c: &[String],
    ) -> anyhow::Result<String> {
        remote_sign_jwt_with_x5c(&self.transport, &self.config, claims, typ, x5c)
            .map_err(|err| anyhow::anyhow!(err.message()))
    }

    /// Verify the JWT signature and algorithm, require `exp` present, and reject
    /// tokens expired beyond the 60s leeway. `aud`, `iss`, `sub`, and `nbf`
    /// are not validated here. Callers MUST enforce audience/issuer binding
    /// via [`Signer::decode_with_aud`] where needed, and MUST NOT use this
    /// function to inspect expired tokens.
    fn decode_signature_only(&self, token: &str) -> anyhow::Result<TokenData<JwtClaims>> {
        let mut validation = Validation::new(self.algorithm);
        validation.validate_aud = false;
        Ok(decode(token, &self.decoding_key, &validation)?)
    }

    fn decode_signature_allow_expired(&self, token: &str) -> anyhow::Result<TokenData<JwtClaims>> {
        decode_signed_claims_ignoring_expiration(token, self.algorithm, &self.decoding_key)
    }

    fn decode_with_aud(
        &self,
        token: &str,
        expected_audience: &str,
    ) -> anyhow::Result<TokenData<JwtClaims>> {
        let mut validation = Validation::new(self.algorithm);
        validation.validate_aud = true;
        validation.aud = Some(HashSet::from([expected_audience.to_string()]));
        // validate_aud only checks an aud claim that is present; require it so
        // an aud-less token cannot satisfy a caller's audience binding.
        validation.set_required_spec_claims(&["exp", "aud"]);
        Ok(decode(token, &self.decoding_key, &validation)?)
    }

    fn algorithm(&self) -> &'static str {
        match self.algorithm {
            Algorithm::RS256 => "RS256",
            Algorithm::ES256 => "ES256",
            Algorithm::EdDSA => "EdDSA",
            _ => "unknown",
        }
    }
}

/// Build a JWT decoding key from an RSA, P-256, or Ed25519 public JWK.
///
/// The JWK must contain the key parameters required for the selected algorithm:
/// `n`/`e` for RS256, `x`/`y` for ES256, and `x` for EdDSA.
pub fn decoding_key_from_jwk(public_jwk: &Jwk, algorithm: Algorithm) -> QidResult<DecodingKey> {
    match algorithm {
        Algorithm::RS256 => {
            let n = public_jwk.n.as_deref().ok_or_else(|| QidError::Crypto {
                message: "RS256 public JWK is missing n".to_string(),
            })?;
            let e = public_jwk.e.as_deref().ok_or_else(|| QidError::Crypto {
                message: "RS256 public JWK is missing e".to_string(),
            })?;
            DecodingKey::from_rsa_components(n, e).map_err(|err| QidError::Crypto {
                message: format!("failed to build RS256 decoding key: {err}"),
            })
        }
        Algorithm::ES256 => {
            let x = public_jwk.x.as_deref().ok_or_else(|| QidError::Crypto {
                message: "ES256 public JWK is missing x".to_string(),
            })?;
            let y = public_jwk.y.as_deref().ok_or_else(|| QidError::Crypto {
                message: "ES256 public JWK is missing y".to_string(),
            })?;
            DecodingKey::from_ec_components(x, y).map_err(|err| QidError::Crypto {
                message: format!("failed to build ES256 decoding key: {err}"),
            })
        }
        Algorithm::EdDSA => {
            let x = public_jwk.x.as_deref().ok_or_else(|| QidError::Crypto {
                message: "EdDSA public JWK is missing x".to_string(),
            })?;
            DecodingKey::from_ed_components(x).map_err(|err| QidError::Crypto {
                message: format!("failed to build EdDSA decoding key: {err}"),
            })
        }
        _ => Err(QidError::Crypto {
            message: "remote JWT signer only supports RS256, ES256, or EdDSA".to_string(),
        }),
    }
}

/// Verify a JWT signature using the given JWK and algorithm.
///
/// NOTE: This function ONLY verifies the JWT signature. It does NOT validate
/// audience (`aud`), expiration (`exp`), issuer (`iss`), or any other standard
/// claims. Callers MUST validate all relevant claims after signature verification.
pub fn verify_jwt_signature_with_jwk(token: &str, public_jwk: &Jwk, alg: &str) -> QidResult<()> {
    let algorithm = algorithm_from_name(alg)?;
    let key = decoding_key_from_jwk(public_jwk, algorithm)?;
    // Strict duplicate-member pre-check before `jsonwebtoken` interprets the
    // token: its decoders accept duplicate members and would silently keep one
    // of the competing values. A token with duplicates must fail here even
    // when the signature is otherwise valid.
    qid_core::jwt::check_jwt_header(token).map_err(|error| QidError::Crypto {
        message: error.into_message(
            "JWT header base64 decode failed",
            "JWT header JSON parse failed",
        ),
    })?;
    if let Ok([_, payload_segment, _]) = qid_core::jwt::split_compact_jwt(token) {
        qid_core::jwt::decode_jwt_json_part(payload_segment).map_err(|error| QidError::Crypto {
            message: error.into_message(
                "JWT payload base64 decode failed",
                "JWT payload JSON parse failed",
            ),
        })?;
    }
    let mut validation = Validation::new(algorithm);
    validation.validate_aud = false;
    validation.validate_exp = false;
    validation.required_spec_claims.clear();
    decode::<serde_json::Value>(token, &key, &validation).map_err(|err| QidError::Crypto {
        message: format!("JWT signature verification failed: {err}"),
    })?;
    Ok(())
}

/// Verify a JWT signed by one of a client's registered JWKs.
///
/// Candidates are selected by the optional `kid` header, keys whose `alg`
/// cannot match the JWT are skipped, and each remaining key is tried until
/// one verifies. Every failure names `label` so the caller can report which
/// assertion failed.
pub fn verify_registered_jwk_signature(
    token: &str,
    header: &serde_json::Value,
    jwks: &serde_json::Value,
    label: &str,
) -> QidResult<()> {
    let alg = header
        .get("alg")
        .and_then(|value| value.as_str())
        .ok_or_else(|| QidError::Unauthorized {
            message: format!("{label} missing alg header"),
        })?;
    if !matches!(alg, "ES256" | "EdDSA" | "RS256") {
        return Err(QidError::Unauthorized {
            message: format!("{label} alg is not supported: {alg}"),
        });
    }
    let kid = header.get("kid").and_then(|value| value.as_str());
    let keys = jwks
        .get("keys")
        .and_then(|value| value.as_array())
        .ok_or_else(|| QidError::Unauthorized {
            message: format!("{label} client jwks is missing keys"),
        })?;
    let candidates = matching_jwk_candidates(keys, kid);
    if candidates.is_empty() {
        return Err(QidError::Unauthorized {
            message: format!("{label} kid is not registered for client"),
        });
    }
    let mut last_error = None;
    for candidate in candidates {
        let mut jwk_value = candidate.clone();
        if let Some(object) = jwk_value.as_object_mut() {
            object
                .entry("kid".to_string())
                .or_insert_with(|| serde_json::Value::String(String::new()));
        }
        let jwk: Jwk = match serde_json::from_value(jwk_value) {
            Ok(jwk) => jwk,
            Err(err) => {
                last_error = Some(format!("registered client JWK is invalid: {err}"));
                continue;
            }
        };
        if jwk.alg.as_deref().is_some_and(|jwk_alg| jwk_alg != alg) {
            last_error = Some("registered client JWK alg does not match JWT alg".to_string());
            continue;
        }
        match verify_jwt_signature_with_jwk(token, &jwk, alg) {
            Ok(()) => return Ok(()),
            Err(err) => last_error = Some(err.message().to_string()),
        }
    }
    Err(QidError::Unauthorized {
        message: format!(
            "{label} signature verification failed: {}",
            last_error.unwrap_or_else(|| "no usable client key".to_string())
        ),
    })
}

/// Verify a JWT signature and validate audience, expiration, and issuer claims.
///
/// This function:
/// 1. Verifies the JWT signature using the provided JWK and algorithm
/// 2. Validates the `aud` claim matches `expected_audience` (supports both string and array)
/// 3. Validates the `exp` claim is in the future
/// 4. Validates the `iss` claim matches `expected_issuer`
pub fn verify_jwt_signature_with_claims(
    token: &str,
    public_jwk: &Jwk,
    alg: &str,
    expected_audience: &str,
    expected_issuer: &str,
) -> QidResult<TokenData<JwtClaims>> {
    verify_jwt_signature_with_jwk(token, public_jwk, alg)?;

    let [header_part, payload_part, _] =
        qid_core::jwt::split_compact_jwt(token).map_err(|error| QidError::Crypto {
            message: match error {
                qid_core::jwt::JwtFormatError::NonBase64Url => {
                    "malformed JWT: non-base64url character".to_string()
                }
                qid_core::jwt::JwtFormatError::SegmentCount => {
                    "malformed JWT: expected 3 segments".to_string()
                }
            },
        })?;

    let payload: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(payload_part).map_err(|error| QidError::Crypto {
            message: error.into_message(
                "JWT payload base64 decode failed",
                "JWT payload JSON parse failed",
            ),
        })?;

    let aud_matches = match payload.get("aud") {
        Some(serde_json::Value::String(s)) => s == expected_audience,
        Some(serde_json::Value::Array(arr)) => {
            arr.iter().any(|v| v.as_str() == Some(expected_audience))
        }
        _ => false,
    };
    if !aud_matches {
        return Err(QidError::Crypto {
            message: format!("JWT aud claim does not match expected audience: {expected_audience}"),
        });
    }

    let exp = payload
        .get("exp")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| QidError::Crypto {
            message: "JWT missing or invalid exp claim".to_string(),
        })?;
    if exp < qid_core::util::now_seconds() {
        return Err(QidError::Crypto {
            message: "JWT has expired".to_string(),
        });
    }

    let iss = payload
        .get("iss")
        .and_then(|v| v.as_str())
        .ok_or_else(|| QidError::Crypto {
            message: "JWT missing iss claim".to_string(),
        })?;
    if iss != expected_issuer {
        return Err(QidError::Crypto {
            message: format!("JWT iss mismatch: expected '{expected_issuer}', got '{iss}'"),
        });
    }

    let claims: JwtClaims = serde_json::from_value(payload).map_err(|e| QidError::Crypto {
        message: format!("JWT claims deserialization failed: {e}"),
    })?;

    let header_value: serde_json::Value = qid_core::jwt::decode_jwt_json_part(header_part)
        .map_err(|error| QidError::Crypto {
            message: error.into_message(
                "JWT header base64 decode failed",
                "JWT header JSON parse failed",
            ),
        })?;
    let header: jsonwebtoken::Header =
        serde_json::from_value(header_value).map_err(|e| QidError::Crypto {
            message: format!("JWT header JSON parse failed: {e}"),
        })?;

    Ok(TokenData { header, claims })
}

/// Sign JSON payload as ES256 and embed the supplied public JWK in the header.
///
/// This is intended for proof-style JWTs where the verifier needs the public
/// key in-band. The private key must be a PKCS#8 P-256 PEM and must correspond
/// to `public_jwk`; this function signs the payload but does not prove that the
/// supplied public JWK matches the private key.
pub fn sign_es256_jwt_with_jwk_header(
    private_pem: &[u8],
    public_jwk: &Jwk,
    typ: &str,
    payload: &serde_json::Value,
) -> QidResult<String> {
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some(typ.to_string());
    header.jwk = Some(
        serde_json::from_value(serde_json::to_value(public_jwk).map_err(|err| {
            QidError::Crypto {
                message: format!("failed to serialize public JWK: {err}"),
            }
        })?)
        .map_err(|err| QidError::Crypto {
            message: format!("failed to convert public JWK: {err}"),
        })?,
    );
    use p256::pkcs8::DecodePrivateKey;
    let private_pem = std::str::from_utf8(private_pem).map_err(|err| QidError::Crypto {
        message: format!("failed to decode ES256 private key PEM: {err}"),
    })?;
    let key =
        p256::ecdsa::SigningKey::from_pkcs8_pem(private_pem).map_err(|err| QidError::Crypto {
            message: format!("failed to parse ES256 private key: {err}"),
        })?;
    encode_es256_deterministic(&header, payload, &key).map_err(|err| QidError::Crypto {
        message: format!("failed to sign ES256 JWT: {err}"),
    })
}

/// Encode an ES256 JWT using the deterministic nonce generation defined by RFC 6979.
fn encode_es256_deterministic<T: Serialize>(
    header: &Header,
    payload: &T,
    signing_key: &p256::ecdsa::SigningKey,
) -> anyhow::Result<String> {
    use p256::ecdsa::signature::Signer as _;

    let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header)?);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload)?);
    let signing_input = format!("{header}.{payload}");
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    ))
}

fn validate_remote_jwk_binding(config: &RemoteSignerConfig, public_jwk: &Jwk) -> QidResult<()> {
    if public_jwk.kid != config.key_id {
        return Err(QidError::Crypto {
            message: "remote signer public JWK kid does not match key id".to_string(),
        });
    }
    if public_jwk.alg.as_deref() != Some(config.algorithm.as_str()) {
        return Err(QidError::Crypto {
            message: "remote signer public JWK alg does not match signer algorithm".to_string(),
        });
    }
    match config.algorithm.as_str() {
        "RS256" if public_jwk.kty == "RSA" => Ok(()),
        "ES256" if public_jwk.kty == "EC" && public_jwk.crv.as_deref() == Some("P-256") => Ok(()),
        "EdDSA" if public_jwk.kty == "OKP" && public_jwk.crv.as_deref() == Some("Ed25519") => {
            Ok(())
        }
        _ => Err(QidError::Crypto {
            message: "remote signer public JWK type does not match signer algorithm".to_string(),
        }),
    }
}

fn algorithm_from_name(name: &str) -> QidResult<Algorithm> {
    match name {
        "RS256" => Ok(Algorithm::RS256),
        "ES256" => Ok(Algorithm::ES256),
        "EdDSA" => Ok(Algorithm::EdDSA),
        _ => Err(QidError::Crypto {
            message: format!("unsupported remote JWT algorithm: {name}"),
        }),
    }
}

#[cfg(test)]
mod tests;
