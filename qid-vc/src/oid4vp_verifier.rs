// OID4VP `dc+sd-jwt` verifier for qid-issued credentials.
//
// This is a pure cryptographic verifier for qid-issued OID4VCI `dc+sd-jwt`
// presentations. It takes an already-selected trusted realm signer/issuer,
// the expected `vct`, the matching persistent status record, the exact
// verifier audience/nonce, the requested claim names, a caller-configured
// size/freshness policy and `now`, and verifies a single SD-JWT presentation
// (`issuer-jwt~disclosure*~kb-jwt`) with a required Key Binding JWT. It
// intentionally performs no I/O, session or storage access: status lookup and
// trust selection happen before this call.
//
// The caller bounds parsing with `policy.max_presentation_bytes`; no other
// size/count/field-length cap exists here. This qid-issued VCT supports only
// `sub`, `email` and `name`, so a presentation carries at most three
// disclosures. Salts are qid's 128-bit random encoding (16 bytes as 22
// unpadded base64url characters) and digests are SHA-256 (32 bytes as 43
// unpadded base64url characters); both are validated as protocol facts.
//
// Errors are bounded and sanitized: they never echo the presentation,
// disclosures, salts, digests or claim values. Only caller-supplied requested
// claim names (each one of `sub`/`email`/`name`) may appear in a message.

use std::collections::{BTreeMap, HashSet};

use qid_core::{error::QidResult, models::VcCredentialStatusRecord};
use qid_crypto::{Jwk, jwt::verify_jwt_signature_with_jwk};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{bad_request, decode_base64url_json};

/// Caller-configured presentation size and freshness policy.
///
/// A later configuration slice will supply the documented deployment default;
/// tests construct this struct directly. The whole-presentation byte bound is
/// the only size cap: it limits all parsing, so no per-field length limit is
/// needed. Freshness uses `key_binding_max_age_seconds` for the past window
/// and `clock_skew_seconds` for future tolerance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DcSdJwtOid4VpPolicy {
    /// Maximum accepted `presentation.len()` in bytes.
    pub max_presentation_bytes: usize,
    /// Maximum age of the Key Binding JWT `iat` relative to `now`.
    pub key_binding_max_age_seconds: u64,
    /// Accepted future skew for Key Binding and issuer `iat`/`nbf`.
    pub clock_skew_seconds: u64,
}

/// Verified OID4VP `dc+sd-jwt` presentation.
///
/// Only the explicitly requested claims are returned in `verified_claims`;
/// salts, digests, undisclosed values, the status subject and any
/// unrequested `sub` never appear here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DcSdJwtOid4VpVerification {
    pub issuer: String,
    pub credential_id: String,
    pub expires_at: u64,
    pub status_endpoint: String,
    pub verified_claims: BTreeMap<String, Value>,
}

/// Claim names supported by this qid-issued VCT.
const SUPPORTED_CLAIM_NAMES: [&str; 3] = ["sub", "email", "name"];

/// 128-bit disclosure salt as 22 unpadded base64url characters.
const DISCLOSURE_SALT_B64_LEN: usize = 22;
/// SHA-256 digest as 43 unpadded base64url characters.
const SHA256_DIGEST_B64_LEN: usize = 43;

/// Verify one OID4VP `dc+sd-jwt` presentation with its required KB-JWT.
///
/// `presentation` is the exact SD-JWT serialization with the KB-JWT appended:
/// `<issuer-jwt>~<disclosure>~...~<kb-jwt>`. The `sd_hash` is computed over
/// the exact bytes preceding the final `~<kb-jwt>` (which must end with `~`),
/// per RFC 9901. All other inputs are already-selected trust: `signer` is the
/// trusted realm issuer key, `trusted_issuer` its `iss`, `expected_vct` the
/// deployment `vct`, and `status` the matching persistent status record.
#[allow(clippy::too_many_arguments)]
pub fn verify_dc_sd_jwt_oid4vp_presentation(
    signer: &dyn qid_core::jwt::Signer,
    trusted_issuer: &str,
    expected_vct: &str,
    status: &VcCredentialStatusRecord,
    presentation: &str,
    expected_audience: &str,
    expected_nonce: &str,
    requested_claims: &[String],
    policy: &DcSdJwtOid4VpPolicy,
    now_epoch_seconds: u64,
) -> QidResult<DcSdJwtOid4VpVerification> {
    validate_oid4vp_inputs(
        trusted_issuer,
        expected_vct,
        expected_audience,
        expected_nonce,
        requested_claims,
        presentation,
        policy,
    )?;
    let (issuer_jwt, disclosures, sd_part, kb_jwt) = parse_oid4vp_presentation(presentation)?;
    let issuer_payload = verify_dc_sd_jwt_issuer_jwt(
        signer,
        issuer_jwt,
        trusted_issuer,
        expected_vct,
        policy.clock_skew_seconds,
        now_epoch_seconds,
    )?;
    let holder_jwk = parse_dc_sd_jwt_holder_jwk(issuer_payload.get("cnf"))?;
    let (presented_status_id, presented_status_endpoint) =
        presented_credential_status(&issuer_payload)?;
    validate_dc_sd_jwt_status(
        status,
        trusted_issuer,
        presented_status_id,
        presented_status_endpoint,
        &issuer_payload,
        now_epoch_seconds,
    )?;
    let digest_set = validate_disclosure_digests(&issuer_payload)?;
    let disclosed = parse_disclosures(disclosures, &digest_set)?;
    bind_disclosed_subject(&disclosed, status)?;
    let verified_claims = collect_requested_claims(&disclosed, requested_claims)?;
    verify_dc_sd_jwt_kb_jwt(
        kb_jwt,
        &holder_jwk,
        &sd_part,
        expected_audience,
        expected_nonce,
        policy,
        now_epoch_seconds,
    )?;
    let expires_at = issuer_payload
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad_request("issuer credential has expired"))?;
    Ok(DcSdJwtOid4VpVerification {
        issuer: trusted_issuer.to_string(),
        credential_id: status.credential_id.clone(),
        expires_at,
        status_endpoint: status.status_list_uri.clone(),
        verified_claims,
    })
}

fn validate_oid4vp_inputs(
    trusted_issuer: &str,
    expected_vct: &str,
    expected_audience: &str,
    expected_nonce: &str,
    requested_claims: &[String],
    presentation: &str,
    policy: &DcSdJwtOid4VpPolicy,
) -> QidResult<()> {
    if trusted_issuer.is_empty()
        || expected_vct.is_empty()
        || expected_audience.is_empty()
        || expected_nonce.is_empty()
    {
        return Err(bad_request("OID4VP verifier input is malformed"));
    }
    if requested_claims.is_empty() || requested_claims.len() > SUPPORTED_CLAIM_NAMES.len() {
        return Err(bad_request("OID4VP requested claims are malformed"));
    }
    let mut seen_requested = HashSet::new();
    for name in requested_claims {
        if !is_supported_claim_name(name) {
            return Err(bad_request("OID4VP requested claims are malformed"));
        }
        if !seen_requested.insert(name.as_str()) {
            return Err(bad_request("OID4VP requested claims are malformed"));
        }
    }
    // The caller's whole-presentation bound limits all parsing below.
    if presentation.is_empty() || presentation.len() > policy.max_presentation_bytes {
        return Err(bad_request("OID4VP presentation is malformed"));
    }
    if presentation.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(bad_request("OID4VP presentation is malformed"));
    }
    Ok(())
}

fn parse_oid4vp_presentation(presentation: &str) -> QidResult<(&str, Vec<&str>, String, &str)> {
    // Presentation shape is `<issuer-jwt>~<d1>~...~<kb-jwt>`: split off the
    // trailing KB-JWT, then re-add the separator to recover the exact RFC
    // 9901 `sd_hash` input `<issuer-jwt>~<d1>~...~`.
    let (sd_prefix, kb_jwt) = presentation
        .rsplit_once('~')
        .ok_or_else(|| bad_request("OID4VP presentation is malformed"))?;
    if sd_prefix.is_empty() || kb_jwt.is_empty() || kb_jwt.contains('~') {
        return Err(bad_request("OID4VP presentation is malformed"));
    }
    if sd_prefix.starts_with('~') || sd_prefix.ends_with('~') || sd_prefix.contains("~~") {
        return Err(bad_request("OID4VP presentation is malformed"));
    }
    let mut sd_segments = sd_prefix.split('~');
    let issuer_jwt = sd_segments
        .next()
        .ok_or_else(|| bad_request("OID4VP presentation is malformed"))?;
    if issuer_jwt.is_empty() {
        return Err(bad_request("OID4VP presentation is malformed"));
    }
    let mut disclosures: Vec<&str> = Vec::new();
    for segment in sd_segments {
        if segment.is_empty() {
            return Err(bad_request("OID4VP presentation is malformed"));
        }
        disclosures.push(segment);
    }
    // Exact bytes hashed into the KB-JWT `sd_hash`, including the trailing
    // separator that `rsplit_once` consumed.
    let sd_part = format!("{sd_prefix}~");
    // This VCT supports only sub/email/name, hence at most three disclosures.
    if disclosures.is_empty() || disclosures.len() > SUPPORTED_CLAIM_NAMES.len() {
        return Err(bad_request("OID4VP presentation is malformed"));
    }
    Ok((issuer_jwt, disclosures, sd_part, kb_jwt))
}

fn presented_credential_status(issuer_payload: &Map<String, Value>) -> QidResult<(&str, &str)> {
    let qid_status_value = issuer_payload
        .get("qid_status")
        .and_then(Value::as_object)
        .ok_or_else(|| bad_request("credential status does not match presented credential"))?;
    let presented_status_id = qid_status_value
        .get("credential_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let presented_status_endpoint = qid_status_value
        .get("status_endpoint")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if presented_status_id.is_empty() || presented_status_endpoint.is_empty() {
        return Err(bad_request(
            "credential status does not match presented credential",
        ));
    }
    Ok((presented_status_id, presented_status_endpoint))
}

fn validate_disclosure_digests(issuer_payload: &Map<String, Value>) -> QidResult<HashSet<String>> {
    let sd_digests = issuer_payload
        .get("_sd")
        .and_then(Value::as_array)
        .ok_or_else(|| bad_request("credential disclosures are malformed"))?;
    let mut digest_set = HashSet::new();
    for digest in sd_digests {
        let digest = digest.as_str().unwrap_or_default();
        if !is_valid_sha256_digest(digest) {
            return Err(bad_request("credential disclosures are malformed"));
        }
        if !digest_set.insert(digest.to_string()) {
            return Err(bad_request("credential disclosures are malformed"));
        }
    }
    if digest_set.is_empty() || digest_set.len() > SUPPORTED_CLAIM_NAMES.len() {
        return Err(bad_request("credential disclosures are malformed"));
    }
    Ok(digest_set)
}

fn parse_disclosures(
    disclosures: Vec<&str>,
    digest_set: &HashSet<String>,
) -> QidResult<BTreeMap<String, Value>> {
    let mut disclosed: BTreeMap<String, Value> = BTreeMap::new();
    let mut seen_salts = HashSet::new();
    let mut seen_digests = HashSet::new();
    for disclosure in disclosures {
        if !is_base64url_nopad(disclosure) {
            return Err(bad_request("OID4VP presentation is malformed"));
        }
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            disclosure.as_bytes(),
        )
        .map_err(|_| bad_request("OID4VP presentation is malformed"))?;
        if decoded.is_empty() {
            return Err(bad_request("OID4VP presentation is malformed"));
        }
        let parsed: Value = qid_core::web::parse_strict_json_value(&decoded)
            .map_err(|_| bad_request("disclosure is malformed"))?;
        let triple = parsed
            .as_array()
            .filter(|array| array.len() == 3)
            .ok_or_else(|| bad_request("disclosure is malformed"))?;
        let salt = triple[0].as_str().unwrap_or_default();
        let name = triple[1].as_str().unwrap_or_default();
        if !is_valid_disclosure_salt(salt) || !is_supported_claim_name(name) {
            return Err(bad_request("disclosure is malformed"));
        }
        if !seen_salts.insert(salt.to_string()) {
            return Err(bad_request("disclosure is malformed"));
        }
        let digest = qid_core::util::sha256_base64url(disclosure.as_bytes());
        if !digest_set.contains(&digest) {
            return Err(bad_request("disclosure does not match credential"));
        }
        if !seen_digests.insert(digest) {
            return Err(bad_request("disclosure is malformed"));
        }
        if disclosed.contains_key(name) {
            return Err(bad_request("disclosure is malformed"));
        }
        disclosed.insert(name.to_string(), triple[2].clone());
    }
    Ok(disclosed)
}

fn bind_disclosed_subject(
    disclosed: &BTreeMap<String, Value>,
    status: &VcCredentialStatusRecord,
) -> QidResult<()> {
    // A disclosed `sub` is always bound to the status subject: reject an
    // empty string, a non-string value, or a mismatch. An absent `sub` is
    // allowed unless it was explicitly requested below.
    if let Some(sub_value) = disclosed.get("sub") {
        match sub_value {
            Value::String(disclosed_sub) if !disclosed_sub.is_empty() => {
                if !qid_core::util::constant_time_eq(disclosed_sub, &status.subject) {
                    return Err(bad_request("subject disclosure does not match status"));
                }
            }
            Value::String(_) => {
                return Err(bad_request("subject disclosure is missing"));
            }
            _ => {
                return Err(bad_request("subject disclosure does not match status"));
            }
        }
    }
    Ok(())
}

fn collect_requested_claims(
    disclosed: &BTreeMap<String, Value>,
    requested_claims: &[String],
) -> QidResult<BTreeMap<String, Value>> {
    let mut verified_claims = BTreeMap::new();
    for required in requested_claims {
        let Some(value) = disclosed.get(required) else {
            return Err(bad_request(format!(
                "Required claim is missing: {required}"
            )));
        };
        verified_claims.insert(required.clone(), value.clone());
    }
    Ok(verified_claims)
}

fn is_supported_claim_name(name: &str) -> bool {
    matches!(name, "sub" | "email" | "name")
}

fn is_base64url_nopad(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// qid's 128-bit disclosure salt: 16 bytes as 22 unpadded base64url chars.
fn is_valid_disclosure_salt(salt: &str) -> bool {
    if salt.len() != DISCLOSURE_SALT_B64_LEN || !is_base64url_nopad(salt) {
        return false;
    }
    match base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        salt.as_bytes(),
    ) {
        Ok(bytes) => bytes.len() == 16,
        Err(_) => false,
    }
}

/// SHA-256 digest as 43 unpadded base64url characters (32 bytes).
fn is_valid_sha256_digest(digest: &str) -> bool {
    if digest.len() != SHA256_DIGEST_B64_LEN || !is_base64url_nopad(digest) {
        return false;
    }
    match base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        digest.as_bytes(),
    ) {
        Ok(bytes) => bytes.len() == 32,
        Err(_) => false,
    }
}

fn verify_dc_sd_jwt_issuer_jwt(
    signer: &dyn qid_core::jwt::Signer,
    issuer_jwt: &str,
    trusted_issuer: &str,
    expected_vct: &str,
    clock_skew_seconds: u64,
    now_epoch_seconds: u64,
) -> QidResult<serde_json::Map<String, Value>> {
    let [header_part, payload_part, signature_part] = qid_core::jwt::split_compact_jwt(issuer_jwt)
        .map_err(|_| bad_request("OID4VP presentation is malformed"))?;
    if header_part.is_empty() || payload_part.is_empty() || signature_part.is_empty() {
        return Err(bad_request("OID4VP presentation is malformed"));
    }
    let header: Value = decode_base64url_json(header_part, "issuer JWT header")?;
    let header_object = header
        .as_object()
        .ok_or_else(|| bad_request("issuer credential is malformed"))?;
    if header_object.get("typ").and_then(Value::as_str) != Some("dc+sd-jwt") {
        return Err(bad_request("issuer credential type is not supported"));
    }
    let alg = header_object
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !crate::SUPPORTED_VC_ISSUER_SIGNING_ALGS.contains(&alg) {
        return Err(bad_request("issuer credential is malformed"));
    }
    // Verify the signature before trusting any payload claim. An unverified
    // JWT is never classified as expired based on its payload.
    signer
        .decode_signature_only(issuer_jwt)
        .map_err(|_| bad_request("invalid issuer credential signature"))?;
    let payload: Value = decode_base64url_json(payload_part, "issuer JWT payload")?;
    let payload_object = payload
        .as_object()
        .ok_or_else(|| bad_request("issuer credential is malformed"))?;
    let iss = payload_object
        .get("iss")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !qid_core::util::constant_time_eq(iss, trusted_issuer) {
        return Err(bad_request("credential issuer does not match"));
    }
    let vct = payload_object
        .get("vct")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !qid_core::util::constant_time_eq(vct, expected_vct) {
        return Err(bad_request("credential type does not match"));
    }
    let iat = payload_object
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad_request("issuer credential is malformed"))?;
    let nbf = payload_object
        .get("nbf")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad_request("issuer credential is malformed"))?;
    let exp = payload_object
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad_request("issuer credential is malformed"))?;
    if iat > now_epoch_seconds.saturating_add(clock_skew_seconds)
        || nbf > now_epoch_seconds.saturating_add(clock_skew_seconds)
    {
        return Err(bad_request("issuer credential is not yet valid"));
    }
    if exp <= now_epoch_seconds {
        return Err(bad_request("Credential has expired"));
    }
    if exp <= iat || exp <= nbf {
        return Err(bad_request("issuer credential is malformed"));
    }
    if payload_object.get("_sd_alg").and_then(Value::as_str) != Some("sha-256") {
        return Err(bad_request("credential disclosures are malformed"));
    }
    if !payload_object.get("_sd").is_some_and(|v| v.is_array()) {
        return Err(bad_request("credential disclosures are malformed"));
    }
    if !payload_object.get("cnf").is_some_and(|v| v.is_object()) {
        return Err(bad_request("credential holder key is malformed"));
    }
    if !payload_object
        .get("qid_status")
        .is_some_and(|v| v.is_object())
    {
        return Err(bad_request(
            "credential status does not match presented credential",
        ));
    }
    // Identity claims are selectively disclosed in this profile; a clear
    // `sub` would bypass holder binding checks below.
    if payload_object.contains_key("sub") {
        return Err(bad_request("issuer credential is malformed"));
    }
    Ok(payload_object.clone())
}

fn validate_dc_sd_jwt_status(
    status: &VcCredentialStatusRecord,
    trusted_issuer: &str,
    presented_status_id: &str,
    presented_status_endpoint: &str,
    issuer_payload: &serde_json::Map<String, Value>,
    now_epoch_seconds: u64,
) -> QidResult<()> {
    if !qid_core::util::constant_time_eq(&status.credential_id, presented_status_id)
        || !qid_core::util::constant_time_eq(&status.status_list_uri, presented_status_endpoint)
    {
        return Err(bad_request(
            "credential status does not match presented credential",
        ));
    }
    if !qid_core::util::constant_time_eq(&status.issuer, trusted_issuer) {
        return Err(bad_request(
            "credential status does not match presented credential",
        ));
    }
    let iat = issuer_payload
        .get("iat")
        .and_then(Value::as_u64)
        .unwrap_or_default();
    let exp = issuer_payload
        .get("exp")
        .and_then(Value::as_u64)
        .unwrap_or_default();
    if status.issued_at != iat || status.expires_at != exp {
        return Err(bad_request(
            "credential status does not match presented credential",
        ));
    }
    if status.subject.is_empty() {
        return Err(bad_request(
            "credential status does not match presented credential",
        ));
    }
    if status.revoked {
        return Err(bad_request("Credential has been revoked"));
    }
    if status.expires_at <= now_epoch_seconds {
        return Err(bad_request("Credential has expired"));
    }
    Ok(())
}

fn parse_dc_sd_jwt_holder_jwk(cnf: Option<&Value>) -> QidResult<Jwk> {
    let jwk_value = cnf
        .and_then(|cnf| cnf.get("jwk"))
        .ok_or_else(|| bad_request("credential holder key is malformed"))?;
    let object = jwk_value
        .as_object()
        .ok_or_else(|| bad_request("credential holder key is malformed"))?;
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "kty" | "crv" | "x" | "y" | "n" | "e" | "kid" | "use" | "alg"
        ) {
            return Err(bad_request("credential holder key is malformed"));
        }
    }
    if object.contains_key("d")
        || object.contains_key("p")
        || object.contains_key("q")
        || object.contains_key("dp")
        || object.contains_key("dq")
        || object.contains_key("qi")
    {
        return Err(bad_request("credential holder key is malformed"));
    }
    let kty = object
        .get("kty")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let non_empty = |name: &str| -> QidResult<String> {
        let value = object.get(name).and_then(Value::as_str).unwrap_or_default();
        if value.is_empty() || !is_base64url_nopad(value) {
            return Err(bad_request("credential holder key is malformed"));
        }
        Ok(value.to_string())
    };
    let absent = |name: &str| -> QidResult<()> {
        if object.get(name).is_some() {
            return Err(bad_request("credential holder key is malformed"));
        }
        Ok(())
    };
    let (kty, crv, x, y, n, e) = match kty {
        "EC" => {
            if object.get("crv").and_then(Value::as_str) != Some("P-256") {
                return Err(bad_request("credential holder key is malformed"));
            }
            absent("n")?;
            absent("e")?;
            (
                "EC".to_string(),
                Some("P-256".to_string()),
                Some(non_empty("x")?),
                Some(non_empty("y")?),
                None,
                None,
            )
        }
        "OKP" => {
            if object.get("crv").and_then(Value::as_str) != Some("Ed25519") {
                return Err(bad_request("credential holder key is malformed"));
            }
            absent("y")?;
            absent("n")?;
            absent("e")?;
            (
                "OKP".to_string(),
                Some("Ed25519".to_string()),
                Some(non_empty("x")?),
                None,
                None,
                None,
            )
        }
        "RSA" => {
            if object.contains_key("crv") {
                return Err(bad_request("credential holder key is malformed"));
            }
            absent("x")?;
            absent("y")?;
            (
                "RSA".to_string(),
                None,
                None,
                None,
                Some(non_empty("n")?),
                Some(non_empty("e")?),
            )
        }
        _ => return Err(bad_request("credential holder key is malformed")),
    };
    let kid = object
        .get("kid")
        .and_then(Value::as_str)
        .unwrap_or_default();
    Ok(Jwk {
        kty,
        crv,
        x,
        y,
        n,
        e,
        kid: kid.to_string(),
        use_: None,
        alg: None,
    })
}

fn verify_dc_sd_jwt_kb_jwt(
    kb_jwt: &str,
    holder_jwk: &Jwk,
    sd_part: &str,
    expected_audience: &str,
    expected_nonce: &str,
    policy: &DcSdJwtOid4VpPolicy,
    now_epoch_seconds: u64,
) -> QidResult<()> {
    let [header_part, payload_part, signature_part] = qid_core::jwt::split_compact_jwt(kb_jwt)
        .map_err(|_| bad_request("key binding JWT is malformed"))?;
    if header_part.is_empty() || payload_part.is_empty() || signature_part.is_empty() {
        return Err(bad_request("key binding JWT is malformed"));
    }
    let header: Value = decode_base64url_json(header_part, "key binding header")?;
    let header_object = header
        .as_object()
        .ok_or_else(|| bad_request("key binding JWT is malformed"))?;
    if header_object.get("typ").and_then(Value::as_str) != Some("kb+jwt") {
        return Err(bad_request("key binding type is not supported"));
    }
    let alg = header_object
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !crate::SUPPORTED_VC_ISSUER_SIGNING_ALGS.contains(&alg) {
        return Err(bad_request("key binding JWT is malformed"));
    }
    // Verify the signature before trusting `aud`, `nonce`, `iat` or `sd_hash`.
    verify_jwt_signature_with_jwk(kb_jwt, holder_jwk, alg)
        .map_err(|_| bad_request("key binding signature is invalid"))?;
    let payload: Value = decode_base64url_json(payload_part, "key binding payload")?;
    let payload_object = payload
        .as_object()
        .ok_or_else(|| bad_request("key binding JWT is malformed"))?;
    match payload_object.get("aud") {
        Some(Value::String(aud)) => {
            if !qid_core::util::constant_time_eq(aud, expected_audience) {
                return Err(bad_request("key binding audience does not match"));
            }
        }
        _ => return Err(bad_request("key binding audience does not match")),
    }
    match payload_object.get("nonce") {
        Some(Value::String(nonce)) => {
            if !qid_core::util::constant_time_eq(nonce, expected_nonce) {
                return Err(bad_request("key binding nonce does not match"));
            }
        }
        _ => return Err(bad_request("key binding nonce does not match")),
    }
    let iat = payload_object
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad_request("key binding JWT is malformed"))?;
    if iat > now_epoch_seconds.saturating_add(policy.clock_skew_seconds)
        || iat < now_epoch_seconds.saturating_sub(policy.key_binding_max_age_seconds)
    {
        return Err(bad_request("key binding is not fresh"));
    }
    let sd_hash = payload_object
        .get("sd_hash")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !is_valid_sha256_digest(sd_hash) {
        return Err(bad_request("key binding sd_hash does not match"));
    }
    let expected_sd_hash = qid_core::util::sha256_base64url(sd_part.as_bytes());
    if !qid_core::util::constant_time_eq(sd_hash, &expected_sd_hash) {
        return Err(bad_request("key binding sd_hash does not match"));
    }
    Ok(())
}

#[cfg(test)]
mod dc_sd_jwt_oid4vp_tests {
    use super::*;
    use qid_core::jwt::{Audience, JwtClaims, Signer};
    use qid_crypto::{LocalSigner, jwk::generate_es256};
    use std::collections::HashMap;

    struct Fixture {
        issuer_signer: LocalSigner,
        holder_private_pem: String,
        issuer: String,
        vct: String,
        status: VcCredentialStatusRecord,
        audience: String,
        nonce: String,
        now: u64,
        issuer_jwt: String,
        disclosures: Vec<String>,
        sd_part: String,
        kb_jwt: String,
        presentation: String,
    }

    fn test_policy() -> DcSdJwtOid4VpPolicy {
        DcSdJwtOid4VpPolicy {
            max_presentation_bytes: 32_768,
            key_binding_max_age_seconds: 300,
            clock_skew_seconds: 60,
        }
    }

    fn salt_for(label: &str) -> String {
        // Deterministic 128-bit test salt: first 16 bytes of SHA-256.
        let hash = qid_core::util::sha256(format!("test-salt-{label}-0001").as_bytes());
        qid_core::util::base64_url_encode(&hash[..16])
    }

    fn holder_cnf_jwk(holder: &Jwk) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("kty".to_string(), Value::String(holder.kty.clone()));
        if let Some(crv) = holder.crv.clone() {
            map.insert("crv".to_string(), Value::String(crv));
        }
        if let Some(x) = holder.x.clone() {
            map.insert("x".to_string(), Value::String(x));
        }
        if let Some(y) = holder.y.clone() {
            map.insert("y".to_string(), Value::String(y));
        }
        if let Some(n) = holder.n.clone() {
            map.insert("n".to_string(), Value::String(n));
        }
        if let Some(e) = holder.e.clone() {
            map.insert("e".to_string(), Value::String(e));
        }
        Value::Object(map)
    }

    fn build_fixture() -> Fixture {
        let now = qid_core::util::now_seconds();
        let issuer_key = generate_es256("test-issuer").expect("issuer key");
        let issuer_signer =
            LocalSigner::from_ec_pem("test-issuer", issuer_key.private_pem.as_bytes())
                .expect("issuer signer");
        let holder = generate_es256("test-holder").expect("holder key");
        let holder_signer = LocalSigner::from_ec_pem("test-holder", holder.private_pem.as_bytes())
            .expect("holder signer");
        let issuer = "https://id.example.com".to_string();
        let vct = "https://id.example.com/vc/v1/types/qid_identity/v1".to_string();
        let credential_id = format!("cred-{}", ulid::Ulid::new());
        let status_endpoint = format!("https://id.example.com/vc/v1/status/{credential_id}");
        let subject = "user-123".to_string();
        let issued_at = now;
        let expires_at = now + 3600;
        let claims: Vec<(String, Value)> = vec![
            ("sub".to_string(), Value::String(subject.clone())),
            (
                "email".to_string(),
                Value::String("user@example.com".to_string()),
            ),
            ("name".to_string(), Value::String("Test User".to_string())),
        ];
        let mut disclosures = Vec::new();
        let mut digests = Vec::new();
        for (name, value) in &claims {
            let salt = salt_for(name);
            let (disclosure, digest) =
                crate::issuer::rfc9901_object_disclosure(&salt, name, value).expect("disclosure");
            disclosures.push(disclosure);
            digests.push(digest);
        }
        disclosures.sort();
        digests.sort();
        let mut extra = HashMap::new();
        extra.insert("vct".to_string(), Value::String(vct.clone()));
        extra.insert(
            "cnf".to_string(),
            serde_json::json!({ "jwk": holder_cnf_jwk(&holder.public_jwk) }),
        );
        extra.insert(
            "qid_status".to_string(),
            serde_json::json!({
                "credential_id": credential_id,
                "status_endpoint": status_endpoint,
            }),
        );
        extra.insert("_sd_alg".to_string(), Value::String("sha-256".to_string()));
        extra.insert(
            "_sd".to_string(),
            Value::Array(digests.iter().map(|d| Value::String(d.clone())).collect()),
        );
        let issuer_claims = JwtClaims {
            iss: Some(issuer.clone()),
            sub: None,
            aud: None,
            exp: Some(expires_at as usize),
            nbf: Some(issued_at as usize),
            iat: Some(issued_at as usize),
            jti: None,
            extra,
        };
        let issuer_jwt = issuer_signer
            .sign_with_typ(&issuer_claims, "dc+sd-jwt")
            .expect("issuer jwt");
        let mut sd_part = issuer_jwt.clone();
        sd_part.push('~');
        for disclosure in &disclosures {
            sd_part.push_str(disclosure);
            sd_part.push('~');
        }
        let sd_hash = qid_core::util::sha256_base64url(sd_part.as_bytes());
        let audience = "https://verifier.example.com/cb".to_string();
        let nonce = "oid4vp-request-nonce-001".to_string();
        let mut kb_extra = HashMap::new();
        kb_extra.insert("nonce".to_string(), Value::String(nonce.clone()));
        kb_extra.insert("sd_hash".to_string(), Value::String(sd_hash));
        let kb_claims = JwtClaims {
            iss: None,
            sub: None,
            aud: Some(Audience::Single(audience.clone())),
            exp: None,
            nbf: None,
            iat: Some(now as usize),
            jti: None,
            extra: kb_extra,
        };
        let kb_jwt = holder_signer
            .sign_with_typ(&kb_claims, "kb+jwt")
            .expect("kb jwt");
        let presentation = format!("{sd_part}{kb_jwt}");
        let status = VcCredentialStatusRecord {
            credential_id: credential_id.clone(),
            realm_id: "test".to_string(),
            subject: subject.clone(),
            issuer: issuer.clone(),
            status_list_uri: status_endpoint.clone(),
            issued_at,
            expires_at,
            revoked: false,
            revocation_reason: None,
            revoked_at: None,
            status_list_index: None,
        };
        Fixture {
            issuer_signer,
            holder_private_pem: holder.private_pem.clone(),
            issuer,
            vct,
            status,
            audience,
            nonce,
            now,
            issuer_jwt,
            disclosures,
            sd_part,
            kb_jwt,
            presentation,
        }
    }

    fn requested(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    fn rebuild_kb(
        holder_private_pem: &str,
        audience: &str,
        nonce: &str,
        iat: u64,
        sd_hash: &str,
        typ: &str,
    ) -> String {
        use p256::ecdsa::signature::Signer as _;
        use p256::pkcs8::DecodePrivateKey;
        let header = serde_json::json!({ "alg": "ES256", "typ": typ });
        let payload = serde_json::json!({
            "aud": audience,
            "nonce": nonce,
            "iat": iat,
            "sd_hash": sd_hash,
        });
        let header_b64 = qid_core::util::base64_url_encode(
            serde_json::to_vec(&header).expect("header").as_slice(),
        );
        let payload_b64 = qid_core::util::base64_url_encode(
            serde_json::to_vec(&payload).expect("payload").as_slice(),
        );
        let signing_input = format!("{header_b64}.{payload_b64}");
        let key = p256::ecdsa::SigningKey::from_pkcs8_pem(holder_private_pem).expect("key");
        let signature: p256::ecdsa::Signature = key.sign(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            qid_core::util::base64_url_encode(signature.to_bytes().as_slice())
        )
    }

    #[test]
    fn accepts_valid_presentation_with_only_requested_claims() {
        let fixture = build_fixture();
        let policy = test_policy();
        let verification = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &fixture.presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        )
        .expect("valid presentation must verify");
        assert_eq!(verification.issuer, fixture.issuer);
        assert_eq!(verification.credential_id, fixture.status.credential_id);
        assert_eq!(verification.expires_at, fixture.status.expires_at);
        assert_eq!(verification.status_endpoint, fixture.status.status_list_uri);
        assert_eq!(verification.verified_claims.len(), 1);
        assert_eq!(
            verification.verified_claims.get("email"),
            Some(&Value::String("user@example.com".to_string()))
        );
        // Only requested claims are returned; disclosed sub was validated
        // but must not be returned when unrequested.
        assert!(!verification.verified_claims.contains_key("sub"));
        assert!(!verification.verified_claims.contains_key("name"));
        // No status subject is exposed outside explicitly requested claims.
        let json = serde_json::to_value(&verification).expect("serializes");
        assert!(json.get("subject").is_none(), "subject field must be gone");
        assert!(!json.to_string().contains(&fixture.status.subject));
    }

    fn disclosure_claim_name(disclosure: &str) -> String {
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            disclosure.as_bytes(),
        )
        .expect("decode");
        let parsed: Value = serde_json::from_slice(&decoded).expect("json");
        parsed.as_array().expect("array")[1]
            .as_str()
            .expect("name")
            .to_string()
    }

    fn selective_presentation(fixture: &Fixture, keep: &[&str]) -> String {
        let kept: Vec<String> = fixture
            .disclosures
            .iter()
            .filter(|d| keep.contains(&disclosure_claim_name(d).as_str()))
            .cloned()
            .collect();
        assert!(
            !kept.is_empty(),
            "selective presentation must keep disclosures"
        );
        let mut sd_part = format!("{}~", fixture.issuer_jwt);
        for disclosure in &kept {
            sd_part.push_str(disclosure);
            sd_part.push('~');
        }
        let sd_hash = qid_core::util::sha256_base64url(sd_part.as_bytes());
        let kb_jwt = rebuild_kb(
            &fixture.holder_private_pem,
            &fixture.audience,
            &fixture.nonce,
            fixture.now,
            &sd_hash,
            "kb+jwt",
        );
        format!("{sd_part}{kb_jwt}")
    }

    #[test]
    fn accepts_email_only_disclosure_for_email_only_request() {
        // Selective disclosure: only `email` is disclosed and only `email`
        // is requested; absent `sub` must be allowed.
        let fixture = build_fixture();
        let policy = test_policy();
        let presentation = selective_presentation(&fixture, &["email"]);
        let verification = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        )
        .expect("email-only disclosure must verify for email-only request");
        assert_eq!(verification.verified_claims.len(), 1);
        assert_eq!(
            verification.verified_claims.get("email"),
            Some(&Value::String("user@example.com".to_string()))
        );
        assert!(!verification.verified_claims.contains_key("sub"));
        let json = serde_json::to_value(&verification).expect("serializes");
        assert!(json.get("subject").is_none());
        assert!(!json.to_string().contains(&fixture.status.subject));
    }

    #[test]
    fn returns_subject_only_when_explicitly_requested() {
        let fixture = build_fixture();
        let policy = test_policy();
        let verification = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &fixture.presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["sub"]),
            &policy,
            fixture.now,
        )
        .expect("requested subject must verify");
        assert_eq!(verification.verified_claims.len(), 1);
        assert_eq!(
            verification.verified_claims.get("sub"),
            Some(&Value::String(fixture.status.subject.clone()))
        );
        let result = serde_json::to_value(&verification).expect("serializes");
        assert!(result.get("subject").is_none());
    }

    #[test]
    fn rejects_disclosed_mismatched_sub_even_when_unrequested() {
        // A disclosed `sub` that does not match status must fail even when
        // only `email` was requested.
        let fixture = build_fixture();
        let policy = test_policy();
        let mut mismatched = fixture.status.clone();
        mismatched.subject = "someone-else".to_string();
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &mismatched,
            &fixture.presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err(), "mismatched disclosed sub must fail");
        let message = result.expect_err("must fail").to_string();
        assert!(!message.contains("user-123"));
        assert!(!message.contains("someone-else"));
    }

    #[test]
    fn rejects_malformed_presentations() {
        let fixture = build_fixture();
        let policy = test_policy();
        let requested = requested(&["email"]);
        for presentation in [
            String::new(),
            "not-a-presentation".to_string(),
            format!("{}~", fixture.issuer_jwt),
            format!("{}~~{}", fixture.issuer_jwt, fixture.kb_jwt),
            format!("{}~ ~{}", fixture.issuer_jwt, fixture.kb_jwt),
            format!("{}~{}~", fixture.issuer_jwt, "!!!not-base64!!!"),
            // Disclosure decodes but is not a [salt, name, value] triple.
            {
                let bad = qid_core::util::base64_url_encode(b"{}");
                format!("{}~{}~{}", fixture.issuer_jwt, bad, fixture.kb_jwt)
            },
        ] {
            let result = verify_dc_sd_jwt_oid4vp_presentation(
                &fixture.issuer_signer,
                &fixture.issuer,
                &fixture.vct,
                &fixture.status,
                &presentation,
                &fixture.audience,
                &fixture.nonce,
                &requested,
                &policy,
                fixture.now,
            );
            assert!(result.is_err(), "must reject {presentation:?}");
            let message = result.expect_err("must fail").to_string();
            assert!(
                !message.contains(&fixture.issuer_jwt),
                "error must not echo credential"
            );
        }
    }

    #[test]
    fn rejects_invalid_issuer_signature() {
        let fixture = build_fixture();
        let policy = test_policy();
        let other_key = generate_es256("other-issuer").expect("key");
        let other_signer =
            LocalSigner::from_ec_pem("other-issuer", other_key.private_pem.as_bytes())
                .expect("signer");
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &other_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &fixture.presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
        // Tampered issuer JWT with the trusted signer must also fail.
        let mut tampered = fixture.presentation.clone();
        tampered.replace_range(10..11, "A");
        let tampered_result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &tampered,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(tampered_result.is_err());
    }

    #[test]
    fn does_not_classify_unverified_issuer_as_expired() {
        // An unverified issuer JWT must fail as an invalid signature even
        // when its payload claims to be expired.
        let fixture = build_fixture();
        let policy = test_policy();
        let other_key = generate_es256("other-issuer").expect("key");
        let other_signer =
            LocalSigner::from_ec_pem("other-issuer", other_key.private_pem.as_bytes())
                .expect("signer");
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &other_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &fixture.presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.status.expires_at + 1,
        );
        assert!(result.is_err());
        let message = result.expect_err("must fail").to_string();
        assert!(
            message.contains("invalid issuer credential signature"),
            "unverified JWT must not be classified as expired, got: {message}"
        );
    }

    #[test]
    fn rejects_expired_credential() {
        let fixture = build_fixture();
        let policy = test_policy();
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &fixture.presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.status.expires_at + 1,
        );
        assert!(result.is_err());
    }

    #[test]
    fn rejects_revoked_status() {
        let fixture = build_fixture();
        let policy = test_policy();
        let mut revoked = fixture.status.clone();
        revoked.revoked = true;
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &revoked,
            &fixture.presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
        assert!(
            result
                .expect_err("must fail")
                .to_string()
                .contains("revoked")
        );
    }

    #[test]
    fn rejects_disclosure_mismatch() {
        let fixture = build_fixture();
        let policy = test_policy();
        let forged_value = Value::String("attacker@example.com".to_string());
        let (forged, _) =
            crate::issuer::rfc9901_object_disclosure(&salt_for("email-x"), "email", &forged_value)
                .expect("forged disclosure");
        let forged_presentation = format!("{}~{}~{}", fixture.issuer_jwt, forged, fixture.kb_jwt);
        // sd_hash is now wrong too, but disclosure membership must fail first
        // or at least the presentation must fail without leaking the value.
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &forged_presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
        let message = result.expect_err("must fail").to_string();
        assert!(!message.contains("attacker@example.com"));
    }

    #[test]
    fn rejects_missing_sub_disclosure() {
        let fixture = build_fixture();
        let policy = test_policy();
        // Keep only email/name; recompute sd_hash and re-sign KB so the only
        // failure is the missing explicitly requested `sub`.
        let kept: Vec<String> = fixture
            .disclosures
            .iter()
            .filter(|d| {
                let decoded = base64::Engine::decode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    d.as_bytes(),
                )
                .expect("decode");
                let parsed: Value = serde_json::from_slice(&decoded).expect("json");
                parsed.as_array().expect("array")[1] != Value::String("sub".to_string())
            })
            .cloned()
            .collect();
        assert!(!kept.is_empty());
        let mut sd_part = format!("{}~", fixture.issuer_jwt);
        for disclosure in &kept {
            sd_part.push_str(disclosure);
            sd_part.push('~');
        }
        let sd_hash = qid_core::util::sha256_base64url(sd_part.as_bytes());
        let kb_jwt = rebuild_kb(
            &fixture.holder_private_pem,
            &fixture.audience,
            &fixture.nonce,
            fixture.now,
            &sd_hash,
            "kb+jwt",
        );
        let presentation = format!("{sd_part}{kb_jwt}");
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["sub"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err(), "requested-but-missing sub must fail");
    }

    #[test]
    fn rejects_mismatched_sub() {
        let fixture = build_fixture();
        let policy = test_policy();
        let mut mismatched = fixture.status.clone();
        mismatched.subject = "someone-else".to_string();
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &mismatched,
            &fixture.presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["sub"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
        let message = result.expect_err("must fail").to_string();
        assert!(!message.contains("user-123"));
        assert!(!message.contains("someone-else"));
    }

    #[test]
    fn rejects_wrong_holder_key_signature() {
        let fixture = build_fixture();
        let policy = test_policy();
        let attacker = generate_es256("attacker-holder").expect("key");
        let sd_hash = qid_core::util::sha256_base64url(fixture.sd_part.as_bytes());
        let kb_jwt = rebuild_kb(
            &attacker.private_pem,
            &fixture.audience,
            &fixture.nonce,
            fixture.now,
            &sd_hash,
            "kb+jwt",
        );
        let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
    }

    #[test]
    fn verifies_signature_before_trusting_kb_claims() {
        // A KB-JWT with both an invalid signature and a wrong audience must
        // fail as an invalid signature, proving claims are not trusted first.
        let fixture = build_fixture();
        let policy = test_policy();
        let attacker = generate_es256("attacker-holder").expect("key");
        let sd_hash = qid_core::util::sha256_base64url(fixture.sd_part.as_bytes());
        let kb_jwt = rebuild_kb(
            &attacker.private_pem,
            "https://other-verifier.example.com/cb",
            &fixture.nonce,
            fixture.now,
            &sd_hash,
            "kb+jwt",
        );
        let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
        let message = result.expect_err("must fail").to_string();
        assert!(
            message.contains("key binding signature is invalid"),
            "KB claims must not be trusted before signature, got: {message}"
        );
    }

    #[test]
    fn rejects_wrong_sd_hash() {
        let fixture = build_fixture();
        let policy = test_policy();
        let wrong_hash = qid_core::util::sha256_base64url(b"wrong-sd-part");
        let kb_jwt = rebuild_kb(
            &fixture.holder_private_pem,
            &fixture.audience,
            &fixture.nonce,
            fixture.now,
            &wrong_hash,
            "kb+jwt",
        );
        let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
    }

    #[test]
    fn rejects_wrong_audience() {
        let fixture = build_fixture();
        let policy = test_policy();
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &fixture.presentation,
            "https://other-verifier.example.com/cb",
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
    }

    #[test]
    fn rejects_wrong_nonce() {
        let fixture = build_fixture();
        let policy = test_policy();
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &fixture.presentation,
            &fixture.audience,
            "wrong-nonce",
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
    }

    #[test]
    fn rejects_stale_key_binding() {
        let fixture = build_fixture();
        let policy = test_policy();
        let sd_hash = qid_core::util::sha256_base64url(fixture.sd_part.as_bytes());
        let stale_iat = fixture.now.saturating_sub(1000);
        let kb_jwt = rebuild_kb(
            &fixture.holder_private_pem,
            &fixture.audience,
            &fixture.nonce,
            stale_iat,
            &sd_hash,
            "kb+jwt",
        );
        let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
    }

    #[test]
    fn enforces_configured_freshness_boundary() {
        let fixture = build_fixture();
        let policy = DcSdJwtOid4VpPolicy {
            max_presentation_bytes: 32_768,
            key_binding_max_age_seconds: 120,
            clock_skew_seconds: 30,
        };
        let sd_hash = qid_core::util::sha256_base64url(fixture.sd_part.as_bytes());
        // Boundary passes: exactly max age old and exactly skew in the future.
        for iat in [
            fixture.now.saturating_sub(120),
            fixture.now.saturating_add(30),
        ] {
            let kb_jwt = rebuild_kb(
                &fixture.holder_private_pem,
                &fixture.audience,
                &fixture.nonce,
                iat,
                &sd_hash,
                "kb+jwt",
            );
            let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
            let result = verify_dc_sd_jwt_oid4vp_presentation(
                &fixture.issuer_signer,
                &fixture.issuer,
                &fixture.vct,
                &fixture.status,
                &presentation,
                &fixture.audience,
                &fixture.nonce,
                &requested(&["email"]),
                &policy,
                fixture.now,
            );
            assert!(result.is_ok(), "freshness boundary iat={iat} must verify");
        }
        // Just outside the configured window fails.
        for iat in [
            fixture.now.saturating_sub(121),
            fixture.now.saturating_add(31),
        ] {
            let kb_jwt = rebuild_kb(
                &fixture.holder_private_pem,
                &fixture.audience,
                &fixture.nonce,
                iat,
                &sd_hash,
                "kb+jwt",
            );
            let presentation = format!("{}{}", fixture.sd_part, kb_jwt);
            let result = verify_dc_sd_jwt_oid4vp_presentation(
                &fixture.issuer_signer,
                &fixture.issuer,
                &fixture.vct,
                &fixture.status,
                &presentation,
                &fixture.audience,
                &fixture.nonce,
                &requested(&["email"]),
                &policy,
                fixture.now,
            );
            assert!(result.is_err(), "stale/future iat={iat} must fail");
        }
    }

    #[test]
    fn rejects_duplicate_requested_claims() {
        let fixture = build_fixture();
        let policy = test_policy();
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &fixture.presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email", "email"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
    }

    #[test]
    fn rejects_unsupported_requested_claim() {
        let fixture = build_fixture();
        let policy = test_policy();
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &fixture.presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email", "phone_number"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
        let message = result.expect_err("must fail").to_string();
        assert!(!message.contains("user@example.com"));
        assert!(!message.contains(&fixture.presentation));
        for disclosure in &fixture.disclosures {
            assert!(!message.contains(disclosure));
        }
    }

    #[test]
    fn rejects_presentation_exceeding_policy_byte_bound() {
        let fixture = build_fixture();
        let exact = DcSdJwtOid4VpPolicy {
            max_presentation_bytes: fixture.presentation.len(),
            key_binding_max_age_seconds: 300,
            clock_skew_seconds: 60,
        };
        let ok = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &fixture.presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &exact,
            fixture.now,
        );
        assert!(ok.is_ok(), "exact byte bound must verify");
        let tight = DcSdJwtOid4VpPolicy {
            max_presentation_bytes: fixture.presentation.len().saturating_sub(1),
            key_binding_max_age_seconds: 300,
            clock_skew_seconds: 60,
        };
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &fixture.presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["email"]),
            &tight,
            fixture.now,
        );
        assert!(result.is_err());
        let message = result.expect_err("must fail").to_string();
        assert!(!message.contains(&fixture.presentation));
    }

    #[test]
    fn rejects_missing_requested_claim_without_leaking_values() {
        let fixture = build_fixture();
        let policy = test_policy();
        // `sub` is disclosed but not requested here; requesting an unsupported
        // name must fail without leaking values. Use a supported-but-undisclosed
        // case via a presentation missing `name`? Instead request `name` after
        // removing it from the presentation.
        let kept: Vec<String> = fixture
            .disclosures
            .iter()
            .filter(|d| {
                let decoded = base64::Engine::decode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    d.as_bytes(),
                )
                .expect("decode");
                let parsed: Value = serde_json::from_slice(&decoded).expect("json");
                parsed.as_array().expect("array")[1] != Value::String("name".to_string())
            })
            .cloned()
            .collect();
        let mut sd_part = format!("{}~", fixture.issuer_jwt);
        for disclosure in &kept {
            sd_part.push_str(disclosure);
            sd_part.push('~');
        }
        let sd_hash = qid_core::util::sha256_base64url(sd_part.as_bytes());
        let kb_jwt = rebuild_kb(
            &fixture.holder_private_pem,
            &fixture.audience,
            &fixture.nonce,
            fixture.now,
            &sd_hash,
            "kb+jwt",
        );
        let presentation = format!("{sd_part}{kb_jwt}");
        let result = verify_dc_sd_jwt_oid4vp_presentation(
            &fixture.issuer_signer,
            &fixture.issuer,
            &fixture.vct,
            &fixture.status,
            &presentation,
            &fixture.audience,
            &fixture.nonce,
            &requested(&["name"]),
            &policy,
            fixture.now,
        );
        assert!(result.is_err());
        let message = result.expect_err("must fail").to_string();
        assert!(!message.contains("Test User"));
        assert!(!message.contains(&fixture.presentation));
    }
}
