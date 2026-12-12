//! Minimal AAuth Person Server discovery (draft-hardt-oauth-aauth-protocol-11, steps 1-2).
//!
//! Paths follow draft-hardt-oauth-aauth-protocol-11 section 11.2 (metadata
//! documents at well-known URLs; the Person Server document is
//! `aauth-person.json`) and section 11.4 (JWKS discovery), as published in
//! OpenID AAuth Protocol 1.0 draft 00. Only discovery is served: no
//! authorization, token, or enrollment endpoints are advertised, and
//! absent endpoints are how a Person Server says it does not offer them.

use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json},
};
use qid_core::{config::person_server_host_key, state::SharedState};
use sha2::Digest as _;
use std::sync::Arc;

/// Person Server Metadata path (draft §11.2.2 / §15.3 well-known registration).
pub const PERSON_SERVER_METADATA_PATH: &str = "/.well-known/aauth-person.json";
/// Person Server JWKS path on the Person Server host (draft §11.4).
pub const PERSON_SERVER_JWKS_PATH: &str = "/.well-known/jwks.json";

/// Routes serving the minimal Person Server discovery surface.
pub fn routes<R: qid_storage::prelude::Repository>() -> Router<Arc<SharedState<R>>> {
    Router::new()
        .route(
            PERSON_SERVER_METADATA_PATH,
            axum::routing::get(person_server_metadata::<R>),
        )
        .route(
            PERSON_SERVER_JWKS_PATH,
            axum::routing::get(person_server_jwks::<R>),
        )
}

/// Realm whose configured Person Server issuer matches the request Host.
fn realm_for_host<'a, R>(
    state: &'a SharedState<R>,
    host: Option<&str>,
) -> Option<&'a qid_core::config::RealmConfig> {
    let host = host?;
    let (req_host, req_port) = split_host_header(host)?;
    state.config.realms.iter().find(|realm| {
        let Some(issuer) = realm.protocols.aauth.person_server_issuer.as_deref() else {
            return false;
        };
        let Some((issuer_host, issuer_port)) = person_server_host_key(issuer) else {
            return false;
        };
        req_host == issuer_host && req_port == issuer_port
    })
}

/// Split a Host header value into lowercased host plus effective port.
///
/// Handles `host`, `host:port`, and bracketed IPv6 (`[::1]`, `[::1]:8443`).
/// An absent port means the default HTTPS port 443.
fn split_host_header(value: &str) -> Option<(String, u16)> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    // Drop any trailing dot on the hostname form.
    if let Some(stripped) = value.strip_prefix('[') {
        let (host, rest) = stripped.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = if let Some(port) = rest.strip_prefix(':') {
            port.parse::<u16>().ok()?
        } else if rest.is_empty() {
            443
        } else {
            return None;
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    // Non-bracketed form: at most one colon separating an optional port.
    if value.chars().filter(|c| *c == ':').count() > 1 {
        return None;
    }
    match value.split_once(':') {
        Some((host, port)) => {
            if host.is_empty() {
                return None;
            }
            Some((host.to_ascii_lowercase(), port.parse::<u16>().ok()?))
        }
        None => Some((value.to_ascii_lowercase(), 443)),
    }
}

fn host_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

fn not_found() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({"error": "not_found"})),
    )
}

async fn person_server_metadata<R: qid_storage::prelude::Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(realm) = realm_for_host(&state, host_header(&headers).as_deref()) else {
        return not_found().into_response();
    };
    let Some(issuer) = realm.protocols.aauth.normalized_person_server_issuer() else {
        return not_found().into_response();
    };
    // Configured identifiers have no trailing slash (draft 11.1.1).
    let jwks_uri = format!("{issuer}{PERSON_SERVER_JWKS_PATH}");
    // Minimal direct profile: only `issuer` and `jwks_uri`. No
    // authorization/token endpoints exist yet, so none are advertised.
    Json(serde_json::json!({
        "issuer": issuer,
        "jwks_uri": jwks_uri,
    }))
    .into_response()
}

async fn person_server_jwks<R: qid_storage::prelude::Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(_) = realm_for_host(&state, host_header(&headers).as_deref()) else {
        return not_found().into_response();
    };
    // Serve the realm signer keys through the existing JWKS machinery.
    Json(state.jwks.clone()).into_response()
}

#[cfg(test)]
mod host_tests {
    use super::split_host_header;

    #[test]
    fn host_header_matching_is_case_insensitive_with_default_port_equivalence() {
        assert_eq!(
            split_host_header("PS.EXAMPLE.COM"),
            Some(("ps.example.com".to_string(), 443))
        );
        assert_eq!(
            split_host_header("ps.example.com:443"),
            Some(("ps.example.com".to_string(), 443))
        );
        assert_eq!(
            split_host_header("ps.example.com:8443"),
            Some(("ps.example.com".to_string(), 8443))
        );
    }
}

// ---------------------------------------------------------------------------
// Signed agent requests (draft-hardt-aauth-headers-00 section 5, applied to
// the AAuth Protocol 11.3 profile). Verifier library only: no endpoints yet.
// Step 5 will resolve the realm/issuer from the request Host (see
// [`realm_for_host`]) and call [`verify_agent_request`].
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
//   entry, no extras). `created` is a required non-negative integer; `alg`, when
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

use base64::Engine as _;
use std::collections::HashMap;

/// Seconds a signature `created` timestamp may drift from server time.
pub const AAUTH_SIGNATURE_FRESHNESS_WINDOW_SECONDS: u64 = 60;
/// Hard cap on replay-cache entries. At capacity (after pruning) new
/// verifications fail closed with `invalid_signature` rather than evicting
/// live entries.
pub const AAUTH_REPLAY_CACHE_CAPACITY: usize = 10_000;

/// Covered components every agent signature must carry, in any order.
const AAUTH_REQUIRED_COMPONENTS: [&str; 4] = ["@method", "@authority", "@path", "signature-key"];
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
    })
}

/// Bounded replay guard over recently seen `(key thumbprint, signature)`
/// pairs, keyed by the SHA-256 digest of the signature bytes. The draft
/// describes caching `(key thumbprint, created)` pairs, but that key would
/// reject distinct requests an agent signs within the same second; the
/// signature covers method, authority, path, and parameters, so distinct
/// requests have distinct signatures while a replayed capture is
/// byte-identical (both profile algorithms sign deterministically), which
/// preserves the replay protection the cache exists for. Entries expire
/// `created + window`; verification after a successful signature check
/// inserts and rejects duplicates. `std::sync::Mutex` (never held across
/// `.await`) keeps clones of the verifier or axum state shareable.
#[derive(Debug, Default)]
pub struct AauthReplayCache {
    entries: std::sync::Mutex<HashMap<(String, [u8; 32]), u64>>,
}

impl AauthReplayCache {
    /// Empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    fn check_and_insert(
        &self,
        thumbprint: &str,
        signature_digest: [u8; 32],
        created: u64,
        now: u64,
    ) -> Result<(), AauthVerifyError> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| AauthVerifyError::InvalidSignature)?;
        entries.retain(|_, expires_at| *expires_at >= now);
        let seen = (thumbprint.to_owned(), signature_digest);
        if entries.contains_key(&seen) {
            return Err(AauthVerifyError::InvalidSignature);
        }
        if entries.len() >= AAUTH_REPLAY_CACHE_CAPACITY {
            return Err(AauthVerifyError::InvalidSignature);
        }
        entries.insert(
            seen,
            created.saturating_add(AAUTH_SIGNATURE_FRESHNESS_WINDOW_SECONDS),
        );
        Ok(())
    }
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

fn signature_base(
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
/// server time in unix seconds. Returns the verified [`AgentEnrollment`] or a
/// typed failure in §5.4 order: missing headers are the caller's
/// `invalid_request` (see [`extract_signed_request`); then missing covered
/// components (`invalid_input`), stale `created` (`invalid_signature`),
/// unsupported algorithm, unparsable key (`invalid_key`), unknown key, bad
/// signature, and replayed signatures. Retrieval and storage problems
/// fail closed as `invalid_key` without detail.
pub async fn verify_agent_request<R>(
    repo: &R,
    realm: &qid_core::tenant::RealmId,
    issuer: &str,
    request: &AauthSignedRequest,
    replay: &AauthReplayCache,
    now: u64,
) -> Result<qid_core::aauth::AgentEnrollment, AauthVerifyError>
where
    R: qid_storage::prelude::Repository,
{
    let input = parse_signature_input(&request.signature_input)?;
    check_components(&input.components)?;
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
    let signature_digest = sha2::Sha256::digest(&raw).into();
    replay.check_and_insert(&thumbprint, signature_digest, input.created, now)?;
    Ok(enrollment)
}

#[cfg(test)]
mod agent_verify_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use qid_core::models::{AuditEvent, User};
    use qid_storage::SqlRepository;
    use qid_storage::prelude::{CiamRepository, RealmRepository, UserRepository};

    const ISSUER: &str = "https://ps.example.com";
    const NOW: u64 = 1_700_000_000;

    struct Fixture {
        repo: SqlRepository,
        realm: qid_core::tenant::RealmId,
    }

    fn audit(id: &str, action: &str) -> AuditEvent {
        AuditEvent {
            id: id.into(),
            realm_id: Some("r".into()),
            actor: "admin".into(),
            action: format!("aauth.agent_enrollment.{action}"),
            target_type: "user".into(),
            target_id: "owner".into(),
            reason: String::new(),
            metadata_json: serde_json::json!({}),
            created_at: NOW,
            previous_hash: None,
            event_hash: None,
        }
    }

    async fn fixture() -> Fixture {
        let dir = std::env::temp_dir().join(format!("qid_aauth_verify_{}", ulid::Ulid::new()));
        std::fs::create_dir(&dir).expect("isolated verifier fixture");
        let repo = SqlRepository::connect(&format!("sqlite:{}", dir.join("v.db").display()))
            .await
            .expect("connect verifier fixture");
        repo.migrate().await.expect("migrate verifier fixture");
        repo.create_realm(&"tenant".into(), &"r".into(), "https://r.example.org", None)
            .await
            .expect("realm");
        repo.create_user(&User {
            id: "owner".into(),
            realm_id: "r".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("user");
        Fixture {
            repo,
            realm: qid_core::tenant::RealmId::from("r"),
        }
    }

    async fn enroll(
        fixture: &Fixture,
        agent: &str,
        public_jwk: serde_json::Value,
        created: u64,
        expires: u64,
    ) {
        fixture
            .repo
            .put_aauth_agent_enrollment(
                &qid_core::aauth::AgentEnrollment {
                    realm_id: "r".into(),
                    person_server_issuer: ISSUER.into(),
                    agent_id: agent.into(),
                    user_id: "owner".into(),
                    public_key_jwk: public_jwk,
                    created_at_epoch_seconds: created,
                    expires_at_epoch_seconds: expires,
                    revoked_at_epoch_seconds: None,
                },
                &audit(&format!("put-{agent}"), "put"),
            )
            .await
            .expect("enroll");
    }

    fn ed_keys() -> (serde_json::Value, String) {
        let generated = qid_crypto::jwk::generate_eddsa("test-ed").unwrap();
        (
            serde_json::to_value(&generated.public_jwk).unwrap(),
            generated.private_pem,
        )
    }

    fn ec_keys() -> (serde_json::Value, String) {
        let generated = qid_crypto::jwk::generate_es256("test-ec").unwrap();
        (
            serde_json::to_value(&generated.public_jwk).unwrap(),
            generated.private_pem,
        )
    }

    fn ed_sign(private_pem: &str, message: &[u8]) -> Vec<u8> {
        use ed25519_dalek::pkcs8::DecodePrivateKey as _;
        let signing = ed25519_dalek::SigningKey::from_pkcs8_pem(private_pem).expect("ed test key");
        use ed25519_dalek::Signer as _;
        let signature: ed25519_dalek::Signature = signing.sign(message);
        signature.to_bytes().to_vec()
    }

    fn ec_sign(private_pem: &str, message: &[u8]) -> Vec<u8> {
        use p256::pkcs8::DecodePrivateKey as _;
        let signing = p256::ecdsa::SigningKey::from_pkcs8_pem(private_pem).expect("ec test key");
        use p256::ecdsa::signature::Signer as _;
        let signature: p256::ecdsa::Signature = signing.sign(message);
        signature.to_bytes().to_vec()
    }

    fn hwk(public_jwk: &serde_json::Value) -> String {
        use base64::Engine as _;
        format!(
            "hwk={}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(public_jwk).unwrap())
        )
    }

    fn input(label: &str, components: &[&str], created: u64, alg: Option<&str>) -> String {
        let mut out = format!(
            "{label}=({})",
            components
                .iter()
                .map(|name| format!("\"{name}\""))
                .collect::<Vec<_>>()
                .join(" ")
        );
        out.push_str(&format!(";created={created}"));
        if let Some(alg) = alg {
            out.push_str(&format!(";alg=\"{alg}\""));
        }
        out
    }

    fn sig(label: &str, raw: &[u8]) -> String {
        use base64::Engine as _;
        format!(
            "{label}=:{}:",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }

    /// Hand-rolled signature base from the documented format (independent of
    /// [`signature_base`): pins the wire encoding the signer must produce.
    fn hand_base(
        method: &str,
        authority: &str,
        path: &str,
        key: &str,
        params_text: &str,
        order: &[&str],
    ) -> Vec<u8> {
        let mut lines = Vec::new();
        for component in order {
            let value = match *component {
                "@method" => method.to_ascii_uppercase(),
                "@authority" => authority.to_ascii_lowercase(),
                "@path" => path.to_owned(),
                "signature-key" => key.to_owned(),
                _ => unreachable!("test covered set"),
            };
            lines.push(format!("\"{component}\": {value}"));
        }
        lines.push(format!("\"@signature-params\": {params_text}"));
        lines.join("\n").into_bytes()
    }

    #[allow(clippy::too_many_arguments)]
    fn signed_request(
        method: &str,
        authority: &str,
        path: &str,
        public_jwk: &serde_json::Value,
        sign: impl Fn(&[u8]) -> Vec<u8>,
        label: &str,
        components: &[&str],
        created: u64,
        alg: Option<&str>,
    ) -> AauthSignedRequest {
        let key = hwk(public_jwk);
        let signature_input = input(label, components, created, alg);
        let params_text = signature_input[signature_input.find('(').unwrap()..].to_owned();
        let base = hand_base(method, authority, path, &key, &params_text, components);
        AauthSignedRequest {
            method: method.to_owned(),
            authority: authority.to_ascii_lowercase(),
            path: path.to_owned(),
            signature_key: key,
            signature_input,
            signature: sig(label, &sign(&base)),
        }
    }

    async fn verify(
        fixture: &Fixture,
        request: &AauthSignedRequest,
        replay: &AauthReplayCache,
        now: u64,
    ) -> Result<qid_core::aauth::AgentEnrollment, AauthVerifyError> {
        verify_agent_request(&fixture.repo, &fixture.realm, ISSUER, request, replay, now).await
    }

    fn components() -> [&'static str; 4] {
        ["@method", "@authority", "@path", "signature-key"]
    }

    #[test]
    fn golden_signature_base_shape() {
        let request = AauthSignedRequest {
            method: "get".into(),
            authority: "ps.example.com".into(),
            path: "/resource".into(),
            signature_key: "hwk=KEY".into(),
            signature_input: String::new(),
            signature: String::new(),
        };
        let params = "(\"@method\" \"@authority\" \"@path\" \"signature-key\");created=1700000000;alg=\"EdDSA\"";
        let base = signature_base(&request, &components().map(str::to_owned), params);
        assert_eq!(
            String::from_utf8(base).unwrap(),
            "\"@method\": GET\n\
             \"@authority\": ps.example.com\n\
             \"@path\": /resource\n\
             \"signature-key\": hwk=KEY\n\
             \"@signature-params\": (\"@method\" \"@authority\" \"@path\" \"signature-key\");created=1700000000;alg=\"EdDSA\""
        );
    }

    #[tokio::test]
    async fn valid_ed25519_verifies_and_returns_enrollment() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        let enrollment = verify(&fixture, &request, &AauthReplayCache::new(), NOW)
            .await
            .expect("valid ed25519");
        assert_eq!(enrollment.agent_id, "aauth:alice@example.com");
    }

    #[tokio::test]
    async fn valid_es256_verifies() {
        let fixture = fixture().await;
        let (public_jwk, private) = ec_keys();
        enroll(
            &fixture,
            "aauth:bob@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ec_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("ES256"),
        );
        let enrollment = verify(&fixture, &request, &AauthReplayCache::new(), NOW)
            .await
            .expect("valid es256");
        assert_eq!(enrollment.agent_id, "aauth:bob@example.com");
    }

    #[tokio::test]
    async fn tampered_components_rejected() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let base_request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        for mut tampered in [
            base_request.clone(),
            base_request.clone(),
            base_request.clone(),
        ] {
            tampered.path = "/other".into();
            assert_eq!(
                verify(&fixture, &tampered, &AauthReplayCache::new(), NOW).await,
                Err(AauthVerifyError::InvalidSignature)
            );
            tampered = base_request.clone();
            tampered.method = "POST".into();
            assert_eq!(
                verify(&fixture, &tampered, &AauthReplayCache::new(), NOW).await,
                Err(AauthVerifyError::InvalidSignature)
            );
            tampered = base_request.clone();
            tampered.authority = "evil.example.com".into();
            assert_eq!(
                verify(&fixture, &tampered, &AauthReplayCache::new(), NOW).await,
                Err(AauthVerifyError::InvalidSignature)
            );
        }
    }

    #[tokio::test]
    async fn wrong_private_key_and_unknown_key() {
        let fixture = fixture().await;
        let (public_jwk, _) = ed_keys();
        let (_, other_private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        // Presented key is enrolled, but the signature comes from another key.
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&other_private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        assert_eq!(
            verify(&fixture, &request, &AauthReplayCache::new(), NOW).await,
            Err(AauthVerifyError::InvalidSignature)
        );
        // A valid signature from an unenrolled key is unknown_key, not a
        // signature failure.
        let (stranger_jwk, stranger_private) = ed_keys();
        let stranger = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &stranger_jwk,
            |base| ed_sign(&stranger_private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        assert_eq!(
            verify(&fixture, &stranger, &AauthReplayCache::new(), NOW).await,
            Err(AauthVerifyError::UnknownKey)
        );
    }

    #[tokio::test]
    async fn unusable_enrollments_rejected_without_disclosure() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        // Revoked after enrollment.
        enroll(
            &fixture,
            "aauth:revoked@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        fixture
            .repo
            .revoke_aauth_agent_enrollment(
                &fixture.realm,
                ISSUER,
                "aauth:revoked@example.com",
                NOW - 10,
                &audit("revoke", "revoke"),
            )
            .await
            .expect("revoke");
        // Already expired and not yet valid enrollments. All three share
        // the key, so thumbprint lookup finds the smallest agent_id and
        // usability fails there; exercise each state directly by looking
        // the enrollment up through the repository instead.
        enroll(
            &fixture,
            "aauth:old@example.com",
            public_jwk.clone(),
            NOW - 200,
            NOW - 10,
        )
        .await;
        enroll(
            &fixture,
            "aauth:future@example.com",
            public_jwk.clone(),
            NOW + 100,
            NOW + 3600,
        )
        .await;
        for agent in [
            "aauth:revoked@example.com",
            "aauth:old@example.com",
            "aauth:future@example.com",
        ] {
            let enrollment = fixture
                .repo
                .aauth_agent_enrollment(&fixture.realm, ISSUER, agent)
                .await
                .expect("lookup")
                .expect("enrolled");
            assert!(!enrollment.is_usable_at(NOW), "{agent}");
        }
        // End to end: the revoked binding denies as invalid_key with no state
        // disclosure, using a dedicated key so lookup is unambiguous.
        let (solo_jwk, solo_private) = ed_keys();
        enroll(
            &fixture,
            "aauth:solo@example.com",
            solo_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        fixture
            .repo
            .revoke_aauth_agent_enrollment(
                &fixture.realm,
                ISSUER,
                "aauth:solo@example.com",
                NOW - 10,
                &AuditEvent {
                    target_id: "owner".into(),
                    ..audit("revoke-solo", "revoke")
                },
            )
            .await
            .expect("revoke solo");
        let _ = private;
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &solo_jwk,
            |base| ed_sign(&solo_private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        assert_eq!(
            verify(&fixture, &request, &AauthReplayCache::new(), NOW).await,
            Err(AauthVerifyError::InvalidKey)
        );
    }

    #[tokio::test]
    async fn stale_created_rejected_at_window_edges() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 7200,
        )
        .await;
        for created in [NOW - 61, NOW + 61] {
            let request = signed_request(
                "GET",
                "ps.example.com",
                "/resource",
                &public_jwk,
                |base| ed_sign(&private, base),
                "sig1",
                &components(),
                created,
                Some("EdDSA"),
            );
            assert_eq!(
                verify(&fixture, &request, &AauthReplayCache::new(), NOW).await,
                Err(AauthVerifyError::InvalidSignature),
                "created={created}"
            );
        }
        for created in [NOW - 60, NOW, NOW + 60] {
            let request = signed_request(
                "GET",
                "ps.example.com",
                "/resource",
                &public_jwk,
                |base| ed_sign(&private, base),
                "sig1",
                &components(),
                created,
                Some("EdDSA"),
            );
            verify(&fixture, &request, &AauthReplayCache::new(), NOW)
                .await
                .expect("fresh");
        }
    }

    #[tokio::test]
    async fn replayed_pair_rejected() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let replay = AauthReplayCache::new();
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        verify(&fixture, &request, &replay, NOW)
            .await
            .expect("first");
        assert_eq!(
            verify(&fixture, &request, &replay, NOW).await,
            Err(AauthVerifyError::InvalidSignature)
        );
        // A distinct request signed in the same second (different path,
        // hence a different signature) is not a replay.
        let other_path = signed_request(
            "GET",
            "ps.example.com",
            "/other-resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        verify(&fixture, &other_path, &replay, NOW)
            .await
            .expect("distinct same-second request");
        // A new timestamp is a new pair and verifies.
        let again = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW + 1,
            Some("EdDSA"),
        );
        verify(&fixture, &again, &replay, NOW + 1)
            .await
            .expect("fresh pair");
    }

    #[tokio::test]
    async fn component_set_problems_are_invalid_input() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        for covered in [
            vec!["@method", "@authority", "@path"],
            vec!["@method", "@authority", "@path", "signature-key", "@query"],
            vec!["@method", "@authority", "@path", "@signature-params"],
            vec!["@method", "@method", "@path", "signature-key"],
            vec!["@METHOD", "@authority", "@path", "signature-key"],
        ] {
            // Sign a valid base, then swap in the bad component list: the
            // component gate fires before the signature is ever checked.
            let mut request = signed_request(
                "GET",
                "ps.example.com",
                "/resource",
                &public_jwk,
                |base| ed_sign(&private, base),
                "sig1",
                &components(),
                NOW,
                Some("EdDSA"),
            );
            request.signature_input = input("sig1", &covered, NOW, Some("EdDSA"));
            assert_eq!(
                verify(&fixture, &request, &AauthReplayCache::new(), NOW).await,
                Err(AauthVerifyError::InvalidInput),
                "{covered:?}"
            );
        }
        assert_eq!(
            AauthVerifyError::InvalidInput.header_value(),
            r#"error="invalid_input", required_input=("@method" "@authority" "@path" "signature-key")"#
        );
    }

    #[tokio::test]
    async fn missing_headers_are_invalid_request() {
        let headers = HeaderMap::new();
        assert_eq!(
            extract_signed_request("GET", "/resource", &headers),
            Err(AauthVerifyError::InvalidRequest)
        );
        let mut headers = HeaderMap::new();
        headers.insert("host", "ps.example.com".parse().unwrap());
        headers.insert("signature-key", "hwk=abc".parse().unwrap());
        assert_eq!(
            extract_signed_request("GET", "/resource", &headers),
            Err(AauthVerifyError::InvalidRequest)
        );
        // Repeated Signature-Input values merge into two labels.
        let mut headers = HeaderMap::new();
        headers.insert("host", "ps.example.com".parse().unwrap());
        headers.insert("signature-key", "hwk=abc".parse().unwrap());
        headers.append(
            "signature-input",
            "sig1=(\"@method\");created=1".parse().unwrap(),
        );
        headers.append(
            "signature-input",
            "sig2=(\"@method\");created=1".parse().unwrap(),
        );
        headers.insert("signature", "sig1=:abc:".parse().unwrap());
        let request = extract_signed_request("GET", "/resource", &headers).expect("parts");
        let fixture = fixture().await;
        assert_eq!(
            verify(&fixture, &request, &AauthReplayCache::new(), NOW).await,
            Err(AauthVerifyError::InvalidRequest)
        );
    }

    #[tokio::test]
    async fn private_presented_key_is_invalid_key() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        // The presented hwk carries private material; the signature itself is
        // genuinely from the enrolled key, so only the key gate can fire.
        let mut presented = public_jwk.clone();
        presented.as_object_mut().expect("object").insert(
            "d".into(),
            serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        );
        let signed = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        let request = AauthSignedRequest {
            signature_key: hwk(&presented),
            ..signed
        };
        assert_eq!(
            verify(&fixture, &request, &AauthReplayCache::new(), NOW).await,
            Err(AauthVerifyError::InvalidKey)
        );
    }

    #[tokio::test]
    async fn rsa_key_is_unsupported_algorithm() {
        let fixture = fixture().await;
        let rsa = serde_json::json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
        });
        enroll(
            &fixture,
            "aauth:rsa@example.com",
            rsa.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let mut request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &rsa,
            |_| vec![0u8; 64],
            "sig1",
            &components(),
            NOW,
            None,
        );
        // Even with a well-formed RSA enrollment behind it, the profile
        // rejects the key type before touching the signature.
        assert_eq!(
            verify(&fixture, &request, &AauthReplayCache::new(), NOW).await,
            Err(AauthVerifyError::UnsupportedAlgorithm)
        );
        assert_eq!(
            AauthVerifyError::UnsupportedAlgorithm.header_value(),
            r#"error="unsupported_algorithm", supported_algorithms=("EdDSA" "ES256")"#
        );
        // Non-hwk schemes never reach algorithm selection.
        request.signature_key = "keyid=rsa-1".into();
        assert_eq!(
            verify(&fixture, &request, &AauthReplayCache::new(), NOW).await,
            Err(AauthVerifyError::InvalidKey)
        );
    }

    #[tokio::test]
    async fn algorithm_disagreements() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        // Unknown `alg` parameter names an unsupported algorithm.
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("RS256"),
        );
        assert_eq!(
            verify(&fixture, &request, &AauthReplayCache::new(), NOW).await,
            Err(AauthVerifyError::UnsupportedAlgorithm)
        );
        // Supported but wrong `alg` parameter disagrees with the key.
        let request = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("ES256"),
        );
        assert_eq!(
            verify(&fixture, &request, &AauthReplayCache::new(), NOW).await,
            Err(AauthVerifyError::InvalidKey)
        );
        // A JWK `alg` that disagrees with the key type is an invalid key.
        let mut mismatched = public_jwk.clone();
        mismatched
            .as_object_mut()
            .expect("object")
            .insert("alg".into(), serde_json::json!("ES256"));
        let signed = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            None,
        );
        let request = AauthSignedRequest {
            signature_key: hwk(&mismatched),
            ..signed
        };
        assert_eq!(
            verify(&fixture, &request, &AauthReplayCache::new(), NOW).await,
            Err(AauthVerifyError::InvalidKey)
        );
    }

    #[tokio::test]
    async fn malformed_inputs_are_invalid_request() {
        let fixture = fixture().await;
        let (public_jwk, private) = ed_keys();
        enroll(
            &fixture,
            "aauth:alice@example.com",
            public_jwk.clone(),
            NOW - 100,
            NOW + 3600,
        )
        .await;
        let template = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| ed_sign(&private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        );
        // Two labels, missing created, non-integer created, bad signature
        // shape, and a signature for another label all fail before crypto.
        let cases = [
            (
                "sig1=(\"@method\");created=1, sig2=(\"@method\");created=1".to_owned(),
                template.signature.clone(),
            ),
            (
                "sig1=(\"@method\" \"@authority\" \"@path\" \"signature-key\")".to_owned(),
                template.signature.clone(),
            ),
            (
                "sig1=(\"@method\" \"@authority\" \"@path\" \"signature-key\");created=yesterday"
                    .to_owned(),
                template.signature.clone(),
            ),
            (
                template.signature_input.clone(),
                "sig1=not-base64!!".to_owned(),
            ),
            (template.signature_input.clone(), sig("other", &[0u8; 64])),
        ];
        for (signature_input, signature) in cases {
            let request = AauthSignedRequest {
                signature_input: signature_input.clone(),
                signature,
                ..template.clone()
            };
            assert_eq!(
                verify(&fixture, &request, &AauthReplayCache::new(), NOW).await,
                Err(AauthVerifyError::InvalidRequest),
                "{request:?}"
            );
        }
    }

    #[tokio::test]
    async fn denial_responses_carry_only_the_code() {
        for error in [
            AauthVerifyError::InvalidRequest,
            AauthVerifyError::InvalidInput,
            AauthVerifyError::InvalidSignature,
            AauthVerifyError::UnsupportedAlgorithm,
            AauthVerifyError::InvalidKey,
            AauthVerifyError::UnknownKey,
        ] {
            let response = error.denial_response();
            assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
            let header = response
                .headers()
                .get("aauth-error")
                .expect("aauth-error")
                .to_str()
                .expect("ascii")
                .to_owned();
            assert!(
                header.contains(&format!("error=\"{}\"", error.code())),
                "{header}"
            );
            let body = http_body_util::BodyExt::collect(response.into_body())
                .await
                .expect("body")
                .to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            assert_eq!(json, serde_json::json!({ "error": error.code() }));
        }
    }
}
