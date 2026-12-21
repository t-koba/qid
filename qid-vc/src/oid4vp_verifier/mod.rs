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
mod tests;
