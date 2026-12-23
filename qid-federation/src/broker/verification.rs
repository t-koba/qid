use qid_core::error::QidError;

use super::error::broker_error;
use super::types::InboundIdentityProvider;

/// Verify an inbound ID token from an external OIDC provider.
///
/// Verifies the JWT signature against the provider's cached JWKS only
/// (RS256/RS384/RS512/ES256/ES384/EdDSA with `kid` match). Symmetric
/// `HS256/HS384/HS512` and any other `alg` are rejected fail-closed per
/// RFC 8725 §3.1: the header `alg` never selects an HMAC path and
/// `client_secret` (code-exchange credential) is never used as an HMAC key.
/// Validates `iss`, `aud`, and `exp` claims, then enforces the provider's
/// explicit audience trust policy (`expected_audience` plus `trusted_audiences`).
/// Returns the decoded JWT payload as a `serde_json::Value`.
/// Verify an inbound ID token against an explicit JWKS value.
///
/// Shares the exact checks of [`verify_inbound_idp_token`] (asymmetric `alg`
/// allowlist, `kid` match, `iss`/`aud`/`exp` plus per-provider audience trust)
/// but takes the JWKS directly so callers can supply a remotely fetched set.
/// Inline-provider verification stays on [`verify_inbound_idp_token`].
pub(crate) fn verify_inbound_idp_token_with_jwks(
    token: &str,
    jwks_value: &serde_json::Value,
    trusted_audiences: &[String],
    expected_issuer: &str,
    expected_audience: &str,
) -> Result<serde_json::Value, QidError> {
    verify_inbound_idp_token_inner(
        token,
        Some(jwks_value),
        trusted_audiences,
        expected_issuer,
        expected_audience,
    )
}

pub fn verify_inbound_idp_token(
    token: &str,
    provider: &InboundIdentityProvider,
    expected_issuer: &str,
    expected_audience: &str,
) -> Result<serde_json::Value, QidError> {
    // Keep algorithm validation ahead of the missing-JWKS error, matching the
    // fail-closed behavior of the original verifier.
    verify_inbound_idp_token_inner(
        token,
        provider.jwks.as_ref(),
        &provider.trusted_audiences,
        expected_issuer,
        expected_audience,
    )
}
fn verify_inbound_idp_token_inner(
    token: &str,
    jwks_value: Option<&serde_json::Value>,
    trusted_audiences: &[String],
    expected_issuer: &str,
    expected_audience: &str,
) -> Result<serde_json::Value, QidError> {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

    qid_core::jwt::check_jwt_header(token)
        .map_err(|e| broker_error("token_header_decode_failed", &format!("{e}")))?;
    // jsonwebtoken decodes claims with plain serde_json::from_slice, which
    // keeps the last duplicate member. Check the payload before any decoder
    // can select one of two competing values for the same claim.
    let [_, payload, _] = qid_core::jwt::split_compact_jwt(token)
        .map_err(|e| broker_error("token_payload_decode_failed", &format!("{e}")))?;
    qid_core::jwt::decode_jwt_json_part(payload)
        .map_err(|e| broker_error("token_payload_decode_failed", &format!("{e}")))?;
    let header = decode_header(token)
        .map_err(|e| broker_error("token_header_decode_failed", &format!("{e}")))?;

    let alg = header.alg;
    let kid = header.kid;

    let mut validation = Validation::new(alg);
    validation.set_issuer(&[expected_issuer]);
    validation.set_audience(&[expected_audience]);
    validation.validate_exp = true;
    validation.required_spec_claims = ["iss", "aud", "exp"]
        .iter()
        .map(|&s| s.to_string())
        .collect();

    // RFC 8725 §3.1: pin the operation to asymmetric JWKS verification.
    // The header `alg` selects only within this allowlist; symmetric algs
    // fail closed so a crafted header can never reroute verification to
    // `client_secret` (RS->HS key confusion, CVE-2015-9235 pattern).
    if matches!(alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512) {
        return Err(broker_error(
            "symmetric_alg_not_allowed",
            "Inbound ID tokens must use asymmetric JWKS algs; HMAC algs are rejected",
        ));
    }
    let key: DecodingKey = match alg {
        Algorithm::RS256
        | Algorithm::RS384
        | Algorithm::RS512
        | Algorithm::ES256
        | Algorithm::ES384
        | Algorithm::EdDSA => {
            let kid_str = kid.as_deref().ok_or_else(|| {
                broker_error(
                    "missing_kid",
                    "Asymmetric algorithm requires kid in JWT header",
                )
            })?;
            let jwks_value = jwks_value.ok_or_else(|| {
                broker_error(
                    "missing_jwks",
                    "Asymmetric algorithm requires provider.jwks to be populated",
                )
            })?;
            // Parse inbound JWKS tolerantly per RFC 7517 robustness: unknown
            // `kty`/`alg` entries (e.g. RFC 9964 `AKP`/`ML-DSA-*`) are
            // skipped instead of aborting the whole set, so a PQ key
            // alongside classical keys cannot break classical verification.
            // Unknown `kid` values still fail closed via `key_not_found`.
            let keys_value = jwks_value
                .get("keys")
                .and_then(|v| v.as_array())
                .ok_or_else(|| broker_error("invalid_jwks", "JWKS must contain a `keys` array"))?;
            let mut usable: Vec<jsonwebtoken::jwk::Jwk> = Vec::new();
            for entry in keys_value {
                if let Ok(jwk) = serde_json::from_value::<jsonwebtoken::jwk::Jwk>(entry.clone()) {
                    usable.push(jwk);
                }
            }
            let jwk = usable
                .iter()
                .find(|jwk| {
                    jwk.common
                        .key_id
                        .as_deref()
                        .is_some_and(|kid| kid == kid_str)
                })
                .ok_or_else(|| {
                    broker_error("key_not_found", &format!("No JWK matches kid {kid_str:?}"))
                })?;
            DecodingKey::from_jwk(jwk)
                .map_err(|e| broker_error("jwk_decode_failed", &format!("{e}")))?
        }
        other => {
            return Err(broker_error(
                "unsupported_algorithm",
                &format!("Unsupported JWT algorithm: {other:?}"),
            ));
        }
    };

    let token_data = decode::<serde_json::Value>(token, &key, &validation)
        .map_err(|e| broker_error("token_verification_failed", &format!("{e}")))?;

    let claims = token_data.claims;

    // Double-check exp (jsonwebtoken already validates it, but be explicit)
    if let Some(exp) = claims.get("exp").and_then(|v| v.as_i64()) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if exp <= now {
            return Err(broker_error("token_expired", "ID token has expired"));
        }
    } else {
        return Err(broker_error("missing_exp", "ID token is missing exp claim"));
    }

    // Explicit per-provider audience trust: `expected_audience` (the
    // configured `client_id` at the OIDC/social callbacks) is always trusted.
    // Every `aud` member must equal it or match this provider's
    // `trusted_audiences`. The jsonwebtoken audience membership check above is
    // kept unchanged; this rejects tokens that smuggle an untrusted extra
    // audience alongside the expected one. Malformed `aud` values fail closed.
    // `azp` is not required.
    enforce_inbound_audience_trust_with(&claims, trusted_audiences, expected_audience)?;

    Ok(claims)
}
/// Enforce the inbound OIDC audience trust policy on already-decoded claims
/// against an explicit trusted-audiences list.
fn enforce_inbound_audience_trust_with(
    claims: &serde_json::Value,
    trusted_audiences: &[String],
    expected_audience: &str,
) -> Result<(), QidError> {
    let audiences: Vec<&str> = match claims.get("aud") {
        Some(serde_json::Value::String(single)) => vec![single.as_str()],
        Some(serde_json::Value::Array(members)) => {
            let mut collected = Vec::with_capacity(members.len());
            for member in members {
                match member.as_str() {
                    Some(value) => collected.push(value),
                    None => {
                        return Err(broker_error(
                            "invalid_audience",
                            "ID token has a malformed aud member",
                        ));
                    }
                }
            }
            collected
        }
        _ => {
            return Err(broker_error(
                "invalid_audience",
                "ID token has a malformed aud claim",
            ));
        }
    };
    if audiences.iter().any(|value| value.trim().is_empty()) {
        return Err(broker_error(
            "invalid_audience",
            "ID token has an empty aud member",
        ));
    }
    if !audiences.contains(&expected_audience) {
        return Err(broker_error(
            "audience_mismatch",
            "ID token audience does not include the expected audience",
        ));
    }
    if audiences
        .iter()
        .any(|value| *value != expected_audience && !trusted_audiences.iter().any(|t| t == *value))
    {
        return Err(broker_error(
            "untrusted_audience",
            "ID token carries an audience that is not explicitly trusted for this provider",
        ));
    }
    Ok(())
}
