//! Signed agent verification (draft-hardt-aauth-headers-00 section 5,
//! AAuth Protocol 11.3 profile). Private child module of [`super`]; the
//! scoped public API is re-exported from the parent so external paths are
//! unchanged.

use axum::{
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json},
};
use base64::Engine as _;
use sha2::Digest as _;

// ---------------------------------------------------------------------------
// Signed agent requests (draft-hardt-aauth-headers-00 section 5, applied to
// the AAuth Protocol 11.3 profile). The Person Server's signed `/person-token`
// and polling endpoints resolve the realm and issuer from the request Host
// (`realm_for_host` in the parent module) before calling this verifier.
//
// Wire format (minimal profile, documented here because the draft is not
// vendored):
//
// - `Signature-Key: hwk=<base64url>` where the payload is the UTF-8 JSON of
//   the agent's public JWK (an object). Only the `hwk` scheme is supported;
//   any other scheme or shape is `invalid_key`.
// - `Signature-Input: <label>=("c1" "c2" ...);created=<unix>;...` with exactly
//   one label. Covered components must be exactly `@method`, `@authority`,
//   `@path`, `signature-key` in any order (no duplicates, no `@signature-params`
//   entry, no extras); `POST /person-token` additionally covers
//   `content-digest` (exactly those five, in any order). `created` is a
//   required non-negative integer; `alg`, when
//   present, must name the key's algorithm. Unknown parameters are ignored.
//   Anything structurally malformed (including a missing `created`) is
//   `invalid_request`, not a cryptographic failure.
// - `Signature: <label>=:<base64>:` with exactly one entry naming the same
//   label. Both standard and URL-safe base64 are accepted; undecodable or
//   mislabeled values are `invalid_request`.
// - The signature base joins one line per covered component (in `Signature-Input`
//   order) plus a final `@signature-params` line whose value is the verbatim
//   `(...)` inner list and parameters from `Signature-Input`:
//
//   ```text
//   "@method": GET
//   "@authority": ps.example.com
//   "@path": /resource
//   "signature-key": hwk=<...>
//   "@signature-params": ("@method" "@authority" "@path" "signature-key");created=1700000000;alg="EdDSA"
//   ```
//
//   `@method` is uppercased, `@authority` is the lowercased request Host,
//   `@path` is the request URI path. Lines join with `\n` and no trailing newline.
// - Failures are HTTP 401 with an `AAuth-Error` Dictionary header carrying the
//   machine code (and `required_input` / `supported_algorithms` parameters where
//   the profile defines them). Nothing about the enrollment, the key, or the
//   expected values is ever echoed in errors.
// ---------------------------------------------------------------------------

/// Seconds a signature `created` timestamp may drift from server time.
pub const AAUTH_SIGNATURE_FRESHNESS_WINDOW_SECONDS: u64 = 60;

/// Covered components every agent signature must carry, in any order.
const AAUTH_REQUIRED_COMPONENTS: [&str; 4] = ["@method", "@authority", "@path", "signature-key"];
/// Covered components a `POST /person-token` signature must carry, in any
/// order: the base four plus the `content-digest` of the raw JSON body.
const AAUTH_REQUIRED_POST_COMPONENTS: [&str; 5] = [
    "@method",
    "@authority",
    "@path",
    "content-digest",
    "signature-key",
];
/// Algorithms this profile verifies.
const AAUTH_SUPPORTED_ALGORITHMS: [&str; 2] = ["EdDSA", "ES256"];
/// `AAuth-Error` parameters attached to `invalid_input` failures.
const AAUTH_REQUIRED_INPUT_PARAM: &str =
    r#"required_input=("@method" "@authority" "@path" "signature-key")"#;
/// `AAuth-Error` parameters attached to `unsupported_algorithm` failures.
const AAUTH_SUPPORTED_ALGORITHMS_PARAM: &str = r#"supported_algorithms=("EdDSA" "ES256")"#;

/// Typed AAuth failure for a signed agent request. Every variant denies with
/// HTTP 401; [`AauthVerifyError::code`] is the `error` value carried by the
/// `AAuth-Error` response header and the JSON body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AauthVerifyError {
    /// A required header is absent or a header is structurally malformed.
    InvalidRequest,
    /// The covered-component set is not exactly the required four.
    InvalidInput,
    /// Stale `created`, bad signature, or replayed signature.
    InvalidSignature,
    /// No supported algorithm for the presented key or `alg` parameter.
    UnsupportedAlgorithm,
    /// Unparsable, private-bearing, unusable, or algorithm-mismatched key.
    InvalidKey,
    /// No enrollment holds the presented key.
    UnknownKey,
}

impl AauthVerifyError {
    /// Machine code carried by the `AAuth-Error` header and body.
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidInput => "invalid_input",
            Self::InvalidSignature => "invalid_signature",
            Self::UnsupportedAlgorithm => "unsupported_algorithm",
            Self::InvalidKey => "invalid_key",
            Self::UnknownKey => "unknown_key",
        }
    }

    /// Value for the `AAuth-Error` response header (RFC 8941 Dictionary).
    pub fn header_value(self) -> String {
        match self {
            Self::InvalidInput => {
                format!(r#"error="invalid_input", {AAUTH_REQUIRED_INPUT_PARAM}"#)
            }
            Self::UnsupportedAlgorithm => {
                format!(r#"error="unsupported_algorithm", {AAUTH_SUPPORTED_ALGORITHMS_PARAM}"#)
            }
            _ => format!(r#"error="{}""#, self.code()),
        }
    }

    /// Axum denial: 401 with the `AAuth-Error` header and a body carrying
    /// only the error code. Never includes enrollment data, key material, or
    /// expected values.
    pub fn denial_response(self) -> axum::response::Response {
        let mut headers = axum::http::HeaderMap::new();
        if let Ok(value) = axum::http::HeaderValue::from_str(&self.header_value()) {
            headers.insert("aauth-error", value);
        }
        (
            StatusCode::UNAUTHORIZED,
            headers,
            Json(serde_json::json!({ "error": self.code() })),
        )
            .into_response()
    }
}

/// The request parts a signed agent verification needs. Build with
/// [`extract_signed_request`] or directly in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AauthSignedRequest {
    /// HTTP method as sent (uppercased when covered).
    pub method: String,
    /// Lowercased request Host.
    pub authority: String,
    /// Request URI path.
    pub path: String,
    /// Raw `Signature-Key` header value.
    pub signature_key: String,
    /// Raw `Signature-Input` header value.
    pub signature_input: String,
    /// Raw `Signature` header value.
    pub signature: String,
    /// Raw `Content-Digest` header value when present (`POST /person-token`
    /// requires `sha-256=:base64(SHA-256(body)):`; `GET` poll leaves this
    /// empty).
    pub content_digest: Option<String>,
}

fn single_header(headers: &HeaderMap, name: &str) -> Result<String, AauthVerifyError> {
    let mut values = headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let Some(first) = values.next() else {
        return Err(AauthVerifyError::InvalidRequest);
    };
    let mut merged = first.to_owned();
    for rest in values {
        merged.push_str(", ");
        merged.push_str(rest);
    }
    Ok(merged)
}

/// Collect the request parts for verification. Missing or non-ASCII headers
/// (including `Host`) are `invalid_request`; repeated headers merge with
/// `", "`, which the single-label parsers below then reject.
pub fn extract_signed_request(
    method: &str,
    path: &str,
    headers: &HeaderMap,
) -> Result<AauthSignedRequest, AauthVerifyError> {
    if method.trim().is_empty() || path.trim().is_empty() {
        return Err(AauthVerifyError::InvalidRequest);
    }
    let authority = single_header(headers, "host")?.to_ascii_lowercase();
    Ok(AauthSignedRequest {
        method: method.to_owned(),
        authority,
        path: path.to_owned(),
        signature_key: single_header(headers, "signature-key")?,
        signature_input: single_header(headers, "signature-input")?,
        signature: single_header(headers, "signature")?,
        content_digest: single_header(headers, "content-digest").ok(),
    })
}

/// One parsed `Signature-Input` item: label, covered components in order,
/// `created`, optional `alg`, and the verbatim `(...)` inner list plus
/// parameters reused for the `@signature-params` line.
struct ParsedSignatureInput {
    label: String,
    components: Vec<String>,
    created: u64,
    alg: Option<String>,
    params_text: String,
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Split on top-level commas: commas inside quotes or parentheses do not split.
fn split_top_level(value: &str) -> Result<Vec<String>, AauthVerifyError> {
    let mut items = Vec::new();
    let mut depth = 0i32;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0;
    for (index, byte) in value.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b'(' if !in_quotes => depth += 1,
            b')' if !in_quotes => {
                depth -= 1;
                if depth < 0 {
                    return Err(AauthVerifyError::InvalidRequest);
                }
            }
            b',' if !in_quotes && depth == 0 => {
                items.push(value[start..index].trim().to_owned());
                start = index + 1;
            }
            _ => {}
        }
    }
    if in_quotes || escaped || depth != 0 {
        return Err(AauthVerifyError::InvalidRequest);
    }
    items.push(value[start..].trim().to_owned());
    Ok(items)
}

/// Unquote one `"..."` item, resolving only `\"` and `\\`.
fn unquote(item: &str) -> Result<String, AauthVerifyError> {
    let inner = item
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or(AauthVerifyError::InvalidRequest)?;
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    for byte in inner.bytes() {
        if escaped {
            match byte {
                b'"' | b'\\' => out.push(byte as char),
                _ => return Err(AauthVerifyError::InvalidRequest),
            }
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else {
            out.push(byte as char);
        }
    }
    if escaped {
        return Err(AauthVerifyError::InvalidRequest);
    }
    Ok(out)
}

/// Split `;key=value` parameters, respecting quoted values. Duplicate keys and
/// malformed parameters are `invalid_request`; unknown keys are ignored.
fn parse_params(remainder: &str) -> Result<(Option<u64>, Option<String>), AauthVerifyError> {
    let mut created = None;
    let mut alg = None;
    let mut rest = remainder.trim();
    while let Some(params) = rest.strip_prefix(';') {
        let params = params.trim_start();
        // Parameter key runs to `=`; the value runs to the next top-level `;`.
        let equals = params.find('=').ok_or(AauthVerifyError::InvalidRequest)?;
        let key = params[..equals].trim();
        if !is_token(key) {
            return Err(AauthVerifyError::InvalidRequest);
        }
        let mut value = params[equals + 1..].trim_start();
        if value.is_empty() {
            return Err(AauthVerifyError::InvalidRequest);
        }
        let parsed;
        if let Some(quoted) = value.strip_prefix('"') {
            let mut escaped = false;
            let mut end = None;
            for (index, byte) in quoted.bytes().enumerate() {
                if escaped {
                    if !matches!(byte, b'"' | b'\\') {
                        return Err(AauthVerifyError::InvalidRequest);
                    }
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    end = Some(index);
                    break;
                }
            }
            let end = end.ok_or(AauthVerifyError::InvalidRequest)?;
            parsed = unquote(&value[..end + 2])?;
            // Leave a leading `;` for the next loop iteration, which strips it.
            value = value[end + 2..].trim_start();
            if value.is_empty() || value.starts_with(';') {
                rest = value;
            } else {
                return Err(AauthVerifyError::InvalidRequest);
            }
        } else {
            let end = value.find(';').unwrap_or(value.len());
            parsed = value[..end].trim_end().to_owned();
            if !is_token(&parsed) {
                return Err(AauthVerifyError::InvalidRequest);
            }
            // Leave a leading `;` for the next loop iteration, which strips it.
            rest = value[end..].trim_start();
        }
        match key {
            "created" => {
                if created.is_some() {
                    return Err(AauthVerifyError::InvalidRequest);
                }
                if parsed.is_empty() || !parsed.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(AauthVerifyError::InvalidRequest);
                }
                created = Some(
                    parsed
                        .parse::<u64>()
                        .map_err(|_| AauthVerifyError::InvalidRequest)?,
                );
            }
            "alg" => {
                if alg.is_some() {
                    return Err(AauthVerifyError::InvalidRequest);
                }
                alg = Some(parsed);
            }
            _ => {}
        }
    }
    if !rest.is_empty() {
        return Err(AauthVerifyError::InvalidRequest);
    }
    Ok((created, alg))
}

fn parse_signature_input(value: &str) -> Result<ParsedSignatureInput, AauthVerifyError> {
    let items = split_top_level(value)?;
    if items.len() != 1 {
        // The minimal profile allows exactly one signature label.
        return Err(AauthVerifyError::InvalidRequest);
    }
    let item = items[0].trim();
    let (label, rest) = item
        .split_once('=')
        .ok_or(AauthVerifyError::InvalidRequest)?;
    let label = label.trim();
    if !is_token(label) {
        return Err(AauthVerifyError::InvalidRequest);
    }
    let rest = rest.trim_start();
    if !rest.starts_with('(') {
        return Err(AauthVerifyError::InvalidRequest);
    }
    // Find the matching close parenthesis, honoring quotes and escapes.
    let mut in_quotes = false;
    let mut escaped = false;
    let mut depth = 0i32;
    let mut close = None;
    for (index, byte) in rest.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b'(' if !in_quotes => depth += 1,
            b')' if !in_quotes => {
                depth -= 1;
                if depth == 0 {
                    close = Some(index);
                    break;
                }
                if depth < 0 {
                    return Err(AauthVerifyError::InvalidRequest);
                }
            }
            _ => {}
        }
    }
    let close = close.ok_or(AauthVerifyError::InvalidRequest)?;
    let inner = &rest[1..close];
    let mut components = Vec::new();
    for part in inner.split_whitespace() {
        components.push(unquote(part)?);
    }
    if components.is_empty() {
        return Err(AauthVerifyError::InvalidRequest);
    }
    let tail = rest[close + 1..].trim_start();
    let (created, alg) = parse_params(tail)?;
    let created = created.ok_or(AauthVerifyError::InvalidRequest)?;
    Ok(ParsedSignatureInput {
        label: label.to_owned(),
        components,
        created,
        alg,
        params_text: rest.trim_end().to_owned(),
    })
}

/// Covered components must be exactly the base four, in any order, with no
/// duplicates and no extras (including no `@signature-params` entry).
fn check_components(components: &[String]) -> Result<(), AauthVerifyError> {
    if components.len() != AAUTH_REQUIRED_COMPONENTS.len() {
        return Err(AauthVerifyError::InvalidInput);
    }
    let mut presented = components.to_vec();
    presented.sort();
    let mut required: Vec<String> = AAUTH_REQUIRED_COMPONENTS
        .iter()
        .map(ToString::to_string)
        .collect();
    required.sort();
    if presented != required {
        return Err(AauthVerifyError::InvalidInput);
    }
    Ok(())
}

/// Covered components a `POST /person-token` signature must carry: exactly
/// the base four plus `content-digest`, in any order, with no duplicates and
/// no extras (including no `@signature-params` entry).
fn check_post_components(components: &[String]) -> Result<(), AauthVerifyError> {
    if components.len() != AAUTH_REQUIRED_POST_COMPONENTS.len() {
        return Err(AauthVerifyError::InvalidInput);
    }
    let mut presented = components.to_vec();
    presented.sort();
    let mut required: Vec<String> = AAUTH_REQUIRED_POST_COMPONENTS
        .iter()
        .map(ToString::to_string)
        .collect();
    required.sort();
    if presented != required {
        return Err(AauthVerifyError::InvalidInput);
    }
    Ok(())
}

/// Decode the inline JWK from a `hwk=<base64url>` `Signature-Key` value. Any
/// other scheme or shape is `invalid_key`: only `hwk` is supported in this
/// minimal profile.
fn parse_signature_key(value: &str) -> Result<serde_json::Value, AauthVerifyError> {
    let payload = value
        .strip_prefix("hwk=")
        .ok_or(AauthVerifyError::InvalidKey)?;
    if payload.is_empty() {
        return Err(AauthVerifyError::InvalidKey);
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload))
        .map_err(|_| AauthVerifyError::InvalidKey)?;
    let key: serde_json::Value =
        serde_json::from_slice(&decoded).map_err(|_| AauthVerifyError::InvalidKey)?;
    if !key.is_object() || !qid_core::aauth::is_enrollment_public_key_jwk(&key) {
        return Err(AauthVerifyError::InvalidKey);
    }
    Ok(key)
}

/// Algorithm for a presented key: OKP/Ed25519 maps to EdDSA, EC/P-256 to
/// ES256, everything else (RSA, oct, other curves) is unsupported. A key or
/// `Signature-Input` `alg` that disagrees with the key type is `invalid_key`.
fn key_algorithm(
    key: &serde_json::Value,
    input_alg: Option<&str>,
) -> Result<&'static str, AauthVerifyError> {
    let kty = key
        .get("kty")
        .and_then(serde_json::Value::as_str)
        .ok_or(AauthVerifyError::InvalidKey)?;
    let crv = key.get("crv").and_then(serde_json::Value::as_str);
    let determined = match (kty, crv) {
        ("OKP", Some("Ed25519")) => "EdDSA",
        ("EC", Some("P-256")) => "ES256",
        _ => return Err(AauthVerifyError::UnsupportedAlgorithm),
    };
    if key
        .get("alg")
        .is_some_and(|alg| alg.as_str() != Some(determined))
    {
        return Err(AauthVerifyError::InvalidKey);
    }
    if input_alg.is_some_and(|alg| alg != determined) {
        return Err(AauthVerifyError::InvalidKey);
    }
    Ok(determined)
}

/// Decode the single `Signature` entry for `label`. Structural problems are
/// `invalid_request`; a well-formed but non-matching signature fails later as
/// `invalid_signature`.
fn parse_signature(value: &str, label: &str) -> Result<Vec<u8>, AauthVerifyError> {
    let items = split_top_level(value)?;
    let mut found = None;
    for item in &items {
        let (name, rest) = item
            .split_once('=')
            .ok_or(AauthVerifyError::InvalidRequest)?;
        if name.trim() != label {
            // The minimal profile carries exactly one signature.
            return Err(AauthVerifyError::InvalidRequest);
        }
        if found.is_some() {
            return Err(AauthVerifyError::InvalidRequest);
        }
        let encoded = rest
            .trim()
            .strip_prefix(':')
            .and_then(|rest| rest.strip_suffix(':'))
            .filter(|inner| !inner.contains(':'))
            .ok_or(AauthVerifyError::InvalidRequest)?;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded))
            .map_err(|_| AauthVerifyError::InvalidRequest)?;
        found = Some(decoded);
    }
    found.ok_or(AauthVerifyError::InvalidRequest)
}

pub(super) fn signature_base(
    request: &AauthSignedRequest,
    components: &[String],
    params_text: &str,
) -> Vec<u8> {
    let mut lines = Vec::with_capacity(components.len() + 1);
    for component in components {
        let value = match component.as_str() {
            "@method" => request.method.to_ascii_uppercase(),
            "@authority" => request.authority.clone(),
            "@path" => request.path.clone(),
            "content-digest" => request.content_digest.clone().unwrap_or_default(),
            "signature-key" => request.signature_key.clone(),
            _ => String::new(),
        };
        lines.push(format!("\"{component}\": {value}"));
    }
    lines.push(format!("\"@signature-params\": {params_text}"));
    lines.join("\n").into_bytes()
}

/// Verify a signed agent request against its enrollment.
///
/// `realm`/`issuer` are the step-1 Host mapping the caller resolved; `now` is
/// server time in unix seconds. Returns the verified [`qid_core::aauth::AgentEnrollment`] or a
/// typed failure in §5.4 order: missing headers are the caller's
/// `invalid_request` (see [`extract_signed_request`); then missing covered
/// components (`invalid_input`), stale `created` (`invalid_signature`),
/// unsupported algorithm, unparsable key (`invalid_key`), unknown key, bad
/// signature, and replayed signatures. Retrieval and storage problems
/// fail closed as `invalid_key` without detail.
///
/// Replay protection is storage-backed: after a successful signature check
/// the (realm, issuer, key thumbprint, SHA-256 of the canonical replay-key
/// material) tuple is recorded with `created + 60s` expiry, and an
/// already-recorded tuple (or any storage error) fails closed with
/// `invalid_signature`. ES256 high-S malleations canonicalize to the low-S
/// form (see `canonical_replay_digest`), so a flipped `s` collides.
/// Handles sharing one store therefore share replay state across instances.
pub async fn verify_agent_request<R>(
    repo: &R,
    realm: &qid_core::tenant::RealmId,
    issuer: &str,
    request: &AauthSignedRequest,
    now: u64,
) -> Result<qid_core::aauth::AgentEnrollment, AauthVerifyError>
where
    R: qid_storage::prelude::Repository,
{
    let (enrollment, pending) = verify_signature(repo, realm, issuer, request, now, false).await?;
    record_pending(repo, &pending, now).await?;
    Ok(enrollment)
}

/// Pending storage-backed replay record for a verified `POST /person-token`
/// request.
///
/// Produced by [`verify_agent_post_request`] without touching storage; the
/// caller records it with [`record_verified_post_request`] only after the
/// presented `Content-Digest` has been compared against the raw body bytes.
/// A digest failure therefore never consumes the replay entry, while a
/// recording failure (including a replayed signature) still fails closed as
/// `invalid_signature`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAauthPostReplay {
    realm_id: String,
    issuer: String,
    thumbprint: String,
    signature_digest: [u8; 32],
    expires_at: u64,
}

/// Verify a signed `POST /person-token` agent request against its enrollment
/// without recording the replay entry.
///
/// Behaves like [`verify_agent_request`] except the covered-component set must
/// be exactly `@method`, `@authority`, `@path`, `content-digest`,
/// `signature-key` (any order) and the `Content-Digest` header must be
/// present. A missing digest header is `invalid_request`; a wrong component
/// set is `invalid_input`. The caller must compare the presented digest
/// against the raw body bytes (see `verify_content_digest`) and, only on
/// success, record the returned [`PendingAauthPostReplay`] with
/// [`record_verified_post_request`]; recording maps any storage error or an
/// already-recorded tuple to `invalid_signature`.
pub async fn verify_agent_post_request<R>(
    repo: &R,
    realm: &qid_core::tenant::RealmId,
    issuer: &str,
    request: &AauthSignedRequest,
    now: u64,
) -> Result<(qid_core::aauth::AgentEnrollment, PendingAauthPostReplay), AauthVerifyError>
where
    R: qid_storage::prelude::Repository,
{
    verify_signature(repo, realm, issuer, request, now, true).await
}

/// Record a [`PendingAauthPostReplay`] produced by
/// [`verify_agent_post_request`].
///
/// Call only after the presented `Content-Digest` has been verified against
/// the raw body bytes. An already-recorded tuple (a replay) or any storage
/// error fails closed as `invalid_signature`.
pub async fn record_verified_post_request<R>(
    repo: &R,
    pending: &PendingAauthPostReplay,
    now: u64,
) -> Result<(), AauthVerifyError>
where
    R: qid_storage::prelude::Repository,
{
    record_pending(repo, pending, now).await
}

/// Compare a presented `Content-Digest` header against the raw body bytes.
///
/// The header must be exactly `sha-256=:base64(SHA-256(body)):`; a malformed
/// shape is `invalid_request`. A well-formed but non-matching digest (bad
/// base64 or a different hash) is `invalid_signature`, compared in constant
/// time over the decoded bytes.
pub(super) fn verify_content_digest(presented: &str, body: &[u8]) -> Result<(), AauthVerifyError> {
    let encoded = presented
        .strip_prefix("sha-256=:")
        .and_then(|rest| rest.strip_suffix(':'))
        .filter(|inner| !inner.is_empty() && !inner.contains(':'))
        .ok_or(AauthVerifyError::InvalidRequest)?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded))
        .map_err(|_| AauthVerifyError::InvalidSignature)?;
    let expected = sha2::Sha256::digest(body);
    if decoded.len() != expected.len() || !qid_core::util::constant_time_eq(&decoded, &expected[..])
    {
        return Err(AauthVerifyError::InvalidSignature);
    }
    Ok(())
}

/// P-256 curve order `n`, big-endian (SEC 2).
const P256_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// `n/2` for the P-256 order, big-endian. Signatures with `s` above this are
/// high-S; replacing `s` with `n - s` yields the canonical low-S form.
pub(super) const P256_ORDER_HALF: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

/// Replay-key material for a verified signature, canonicalized per algorithm.
///
/// The file/SQL `record_aauth_replay_signature` keys on the SHA-256 of this
/// material, so malleated-but-verifying encodings must map to one key. For
/// ES256 the verifier (`qid_crypto::jwk::verify_es256_signature`, via
/// `p256` with `NORMALIZE_S = false`) accepts both `(r, s)` and `(r, n - s)`,
/// which hash differently as raw bytes. Parse the raw 64-byte `r || s`; when
/// `s > n/2`, hash the canonical `r || (n - s)` instead. Acceptance
/// semantics are unchanged (both encodings still verify); only the replay
/// key is canonicalized, and only here (the global `qid_crypto` verify is
/// untouched).
///
/// EdDSA needs no canonicalization: `qid_crypto::jwk::verify_ed25519_signature`
/// (via `ed25519-dalek` 3.0.0 without `legacy_compatibility`) rejects every
/// non-canonical encoding before verification --- `InternalSignature::from_bytes`
/// requires `s` in `[0, L)` via `Scalar::from_canonical_bytes`, and
/// `RCompute` compares the recomputed compressed `R` byte-for-byte, rejecting
/// non-canonical `R` --- so no second verifying encoding exists whose hash
/// could diverge.
fn canonical_replay_digest(alg: &str, raw: &[u8]) -> [u8; 32] {
    if alg == "ES256" && raw.len() == 64 {
        let (r, s) = raw.split_at(32);
        if s > P256_ORDER_HALF.as_slice() {
            // `n - s` with borrow, big-endian.
            let mut low = [0u8; 32];
            let mut borrow: i16 = 0;
            for i in (0..32).rev() {
                let diff = P256_ORDER[i] as i16 - s[i] as i16 - borrow;
                if diff < 0 {
                    low[i] = (diff + 256) as u8;
                    borrow = 1;
                } else {
                    low[i] = diff as u8;
                    borrow = 0;
                }
            }
            let mut canonical = [0u8; 64];
            canonical[..32].copy_from_slice(r);
            canonical[32..].copy_from_slice(&low);
            return sha2::Sha256::digest(canonical).into();
        }
    }
    sha2::Sha256::digest(raw).into()
}

async fn verify_signature<R>(
    repo: &R,
    realm: &qid_core::tenant::RealmId,
    issuer: &str,
    request: &AauthSignedRequest,
    now: u64,
    require_digest: bool,
) -> Result<(qid_core::aauth::AgentEnrollment, PendingAauthPostReplay), AauthVerifyError>
where
    R: qid_storage::prelude::Repository,
{
    let input = parse_signature_input(&request.signature_input)?;
    if require_digest {
        if request.content_digest.is_none() {
            return Err(AauthVerifyError::InvalidRequest);
        }
        check_post_components(&input.components)?;
    } else {
        check_components(&input.components)?;
    }
    if (now as i128 - input.created as i128).abs()
        > AAUTH_SIGNATURE_FRESHNESS_WINDOW_SECONDS as i128
    {
        return Err(AauthVerifyError::InvalidSignature);
    }
    if input
        .alg
        .as_deref()
        .is_some_and(|alg| !AAUTH_SUPPORTED_ALGORITHMS.contains(&alg))
    {
        return Err(AauthVerifyError::UnsupportedAlgorithm);
    }
    let presented = parse_signature_key(&request.signature_key)?;
    let alg = key_algorithm(&presented, input.alg.as_deref())?;
    let thumbprint =
        qid_core::aauth::jwk_thumbprint(&presented).ok_or(AauthVerifyError::InvalidKey)?;
    let enrollment = repo
        .aauth_agent_enrollment_by_thumbprint(realm, issuer, &thumbprint)
        .await
        .map_err(|_| AauthVerifyError::InvalidKey)?
        .ok_or(AauthVerifyError::UnknownKey)?;
    if !enrollment.is_usable_at(now) {
        return Err(AauthVerifyError::InvalidKey);
    }
    // The thumbprint equality above already binds the presented key to the
    // enrolled one; still verify with the enrolled JWK, never the presented copy.
    let base = signature_base(request, &input.components, &input.params_text);
    let raw = parse_signature(&request.signature, &input.label)?;
    let verified = match alg {
        "EdDSA" => {
            qid_crypto::jwk::verify_ed25519_signature(&enrollment.public_key_jwk, &base, &raw)
        }
        _ => qid_crypto::jwk::verify_es256_signature(&enrollment.public_key_jwk, &base, &raw),
    };
    if verified.is_err() {
        return Err(AauthVerifyError::InvalidSignature);
    }
    // Storage-backed replay guard: the draft describes caching
    // `(key thumbprint, created)` pairs, but that key would reject distinct
    // requests an agent signs within the same second; the signature covers
    // method, authority, path, and parameters, so distinct requests have
    // distinct signatures while a replayed capture is byte-identical (both
    // profile algorithms sign deterministically), which preserves the replay
    // protection the record exists for. The digest is over canonical
    // replay-key material (see `canonical_replay_digest`), so an
    // ES256 high-S malleation collides with its low-S form.
    let signature_digest = canonical_replay_digest(alg, &raw);
    let expires_at = input
        .created
        .saturating_add(AAUTH_SIGNATURE_FRESHNESS_WINDOW_SECONDS);
    Ok((
        enrollment,
        PendingAauthPostReplay {
            realm_id: realm.as_str().to_owned(),
            issuer: issuer.to_owned(),
            thumbprint,
            signature_digest,
            expires_at,
        },
    ))
}

async fn record_pending<R>(
    repo: &R,
    pending: &PendingAauthPostReplay,
    now: u64,
) -> Result<(), AauthVerifyError>
where
    R: qid_storage::prelude::Repository,
{
    let fresh = repo
        .record_aauth_replay_signature(
            &pending.realm_id,
            &pending.issuer,
            &pending.thumbprint,
            &pending.signature_digest,
            pending.expires_at,
            now,
        )
        .await
        .map_err(|_| AauthVerifyError::InvalidSignature)?;
    if !fresh {
        return Err(AauthVerifyError::InvalidSignature);
    }
    Ok(())
}
