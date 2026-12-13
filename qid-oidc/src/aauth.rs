//! AAuth Person Server (draft-hardt-oauth-aauth-protocol-11, steps 1-2, 5b-5c).
//!
//! Paths follow draft-hardt-oauth-aauth-protocol-11 section 11.2 (metadata
//! documents at well-known URLs; the Person Server document is
//! `aauth-person.json`) and section 11.4 (JWKS discovery), as published in
//! OpenID AAuth Protocol 1.0 draft 00. Discovery advertises `issuer` and
//! `jwks_uri`, plus `person_token_endpoint` only when person-token issuance
//! is operational (subject secret configured and a real signer present).
//! Step 5b adds internal person-token consent interactions (signed agent
//! polling plus browser-session user decisions); step 5c issues person-token
//! JWTs on the active-grant path.

use axum::{
    Extension, Form, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Json, Response},
};
use qid_core::{
    config::{normalize_person_server_origin, person_server_host_key},
    state::SharedState,
};
use rand::RngCore as _;
use sha2::Digest as _;
use std::sync::Arc;

/// Person Server Metadata path (draft §11.2.2 / §15.3 well-known registration).
pub const PERSON_SERVER_METADATA_PATH: &str = "/.well-known/aauth-person.json";
/// Person Server JWKS path on the Person Server host (draft §11.4).
pub const PERSON_SERVER_JWKS_PATH: &str = "/.well-known/jwks.json";

/// Person-token request path (step 5b agent entrypoint).
///
/// The CSRF layer exempts exactly this path (see `is_csrf_exempt_path` in
/// qid-http, kept in sync with this constant): the agent request is
/// signature-authenticated and never a browser-cookie flow. The
/// interaction and consent paths below stay under CSRF protection.
pub const PERSON_TOKEN_PATH: &str = "/person-token";
/// Browser-session interaction decision paths (never CSRF-exempt).
pub const PERSON_TOKEN_INTERACTION_PATH: &str = "/person-token/interaction";
/// No-JS sign-in form endpoint (never CSRF-exempt).
///
/// Plain `application/x-www-form-urlencoded` `{email, password, return_to}`
/// posting to the Person Server host. It authenticates through the shared
/// password-login core (`qid_session::api::password`) so the host-only
/// session cookie issuance is identical to the JSON password API, then
/// `303` redirects to the validated same-host `return_to`.
pub const PERSON_TOKEN_FORM_SIGNIN_PATH: &str = "/person-token/interaction/signin";
/// No-JS push-completion form endpoint (never CSRF-exempt).
///
/// Plain `application/x-www-form-urlencoded` `{challenge_id, user_id,
/// return_to}` posting to the Person Server host. It resumes the
/// password-push challenge the sign-in form started (same
/// `qid_session::push` cores as the JSON `push/complete` API), completing
/// the host-only session cookie issuance identically and `303` redirecting
/// to the validated same-host `return_to` once the device has approved.
/// The challenge identifier travels only in the form body (never the URL);
/// the server-issued binding travels only in the `HttpOnly` push cookie,
/// so a challenge cannot be swapped across users or browsers.
pub const PERSON_TOKEN_FORM_PUSH_PATH: &str = "/person-token/interaction/signin/push";
/// No-JS consent decision form endpoint (never CSRF-exempt).
///
/// Plain `application/x-www-form-urlencoded` `{code, decision}` posting to
/// the Person Server host. It invokes the same decide core as the JSON
/// handler below, then `303` redirects back to the interaction URL, which
/// renders the decided state for HTML clients.
pub const PERSON_TOKEN_FORM_DECIDE_PATH: &str = "/person-token/interaction/decide";
/// Signed agent polling path template (never CSRF-exempt).
pub const PERSON_TOKEN_PENDING_PATH: &str = "/person-token/pending/:id";
/// Browser-session consent listing path (never CSRF-exempt).
pub const PERSON_TOKEN_CONSENTS_PATH: &str = "/person-token/consents";
/// Browser-session consent revocation path (never CSRF-exempt).
pub const PERSON_TOKEN_CONSENT_REVOKE_PATH: &str = "/person-token/consents/revoke";

/// Routes serving the Person Server discovery and consent surfaces.
///
/// Discovery advertises `issuer` and `jwks_uri`, plus `person_token_endpoint`
/// only when issuance is operational; the 5b consent endpoints exist
/// internally and are not advertised. Every route is served
/// on the Person Server host only. Signature verification replays are
/// recorded in shared storage, so replicas sharing the store share replay
/// state (see [`verify_agent_request`]).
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
        .route(
            PERSON_TOKEN_PATH,
            axum::routing::post(post_person_token::<R>),
        )
        .route(
            PERSON_TOKEN_INTERACTION_PATH,
            axum::routing::get(get_person_token_interaction::<R>)
                .post(post_person_token_interaction::<R>),
        )
        .route(
            PERSON_TOKEN_FORM_SIGNIN_PATH,
            axum::routing::post(post_person_token_interaction_signin::<R>),
        )
        .route(
            PERSON_TOKEN_FORM_PUSH_PATH,
            axum::routing::post(post_person_token_interaction_push::<R>),
        )
        .route(
            PERSON_TOKEN_FORM_DECIDE_PATH,
            axum::routing::post(post_person_token_interaction_decide::<R>),
        )
        .route(
            PERSON_TOKEN_PENDING_PATH,
            axum::routing::get(poll_person_token::<R>),
        )
        .route(
            PERSON_TOKEN_CONSENTS_PATH,
            axum::routing::get(list_person_token_consents::<R>),
        )
        .route(
            PERSON_TOKEN_CONSENT_REVOKE_PATH,
            axum::routing::post(revoke_person_token_consent::<R>),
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
    // Direct profile: always `issuer` and `jwks_uri`, plus
    // `person_token_endpoint` only when issuance is operational (a subject
    // secret is configured for the realm and the signer holds a key).
    let mut metadata = serde_json::Map::new();
    metadata.insert(
        "issuer".to_owned(),
        serde_json::Value::String(issuer.clone()),
    );
    metadata.insert("jwks_uri".to_owned(), serde_json::Value::String(jwks_uri));
    if state.aauth_subject_secret(&realm.id).is_some() && state.signer.algorithm() != "none" {
        metadata.insert(
            "person_token_endpoint".to_owned(),
            serde_json::Value::String(format!("{issuer}{PERSON_TOKEN_PATH}")),
        );
    }
    Json(serde_json::Value::Object(metadata)).into_response()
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

use base64::Engine as _;
use std::collections::HashMap;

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
fn verify_content_digest(presented: &str, body: &[u8]) -> Result<(), AauthVerifyError> {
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
const P256_ORDER_HALF: [u8; 32] = [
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

// ---------------------------------------------------------------------------
// Person-token consent interactions (step 5b).
//
// The agent asks for a person token with a signed `POST /person-token`.
// Without an active consent grant, the Person Server records a pending
// interaction and tells the agent out of band (via the `AAuth-Requirement`
// header) where the user can see the user code and decide. The user
// approves or denies from a browser session; the agent polls the signed
// `GET /person-token/pending/:id` endpoint until the decision lands.
// Consents can be listed and revoked from the same browser session.
//
// Discovery advertises `issuer` and `jwks_uri`, plus `person_token_endpoint`
// only when issuance is operational; the consent endpoints above exist
// internally and stay unadvertised. A signed request that reaches an active
// grant is issued a person-token JWT (step 5c).
//
// Error bodies are `application/problem+json` (`{error, detail?, status?}`)
// except for signature verification failures, which keep the §5.4
// `AAuth-Error` denial shape, and the poll `denied` body below.
// ---------------------------------------------------------------------------

/// Problem response: `application/problem+json` with the machine `error`,
/// an optional human `detail`, and the numeric `status`.
fn problem(status: StatusCode, error: &str, detail: Option<&str>) -> Response {
    let mut body = serde_json::Map::new();
    body.insert(
        "error".to_owned(),
        serde_json::Value::String(error.to_owned()),
    );
    if let Some(detail) = detail {
        body.insert(
            "detail".to_owned(),
            serde_json::Value::String(detail.to_owned()),
        );
    }
    body.insert(
        "status".to_owned(),
        serde_json::Value::from(status.as_u16()),
    );
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        )],
        Json(serde_json::Value::Object(body)),
    )
        .into_response()
}

/// Build a response header value without panicking: inputs here are ULIDs,
/// normalized origins, and generated codes, so construction cannot fail, but
/// a failure still closes as a server problem instead of panicking.
fn header_value(value: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(value).ok()
}

/// `Cache-Control: no-store` for responses that carry consent material.
fn no_store_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers
}

/// Require an active browser session for `realm`.
///
/// Mirrors `qid_resource::session_auth` locally: the session cookie named by
/// the realm's `browser_session.cookie_name` must identify a stored session
/// that is still active (`qid_session::session_is_active`) and bound to the
/// same realm. Anything else is a 401 problem with no disclosure.
async fn active_session<R>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    realm: &qid_core::config::RealmConfig,
) -> Result<qid_core::models::Session, Response>
where
    R: qid_storage::prelude::Repository,
{
    let denied = || {
        problem(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            Some("authentication required"),
        )
    };
    let cookie = qid_http::extract_cookie(headers, &realm.sessions.browser.cookie_name);
    let Some(cookie) = cookie else {
        return Err(denied());
    };
    let session = state
        .repo
        .get_session(&cookie)
        .await
        .map_err(|_| problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None))?;
    let Some(session) = session else {
        return Err(denied());
    };
    if session.realm_id != realm.id {
        return Err(denied());
    }
    if !qid_session::session_is_active(&session, qid_core::util::now_seconds()) {
        return Err(denied());
    }
    Ok(session)
}

/// Resolve the Person Server realm, issuer, and realm id for a request, or
/// answer 404 when the host maps to no realm or the realm disables the
/// surface. Callers match on the `Result` and return the response directly.
fn person_token_scope<R>(
    state: &SharedState<R>,
    headers: &HeaderMap,
) -> Option<(
    qid_core::config::RealmConfig,
    String,
    qid_core::tenant::RealmId,
)>
where
    R: qid_storage::prelude::Repository,
{
    let realm = realm_for_host(state, host_header(headers).as_deref())?;
    let issuer = realm.protocols.aauth.normalized_person_server_issuer()?;
    Some((
        realm.clone(),
        issuer,
        qid_core::tenant::RealmId::from(realm.id.as_str()),
    ))
}

/// Crockford base-32 alphabet (no `I`, `L`, `O`, or `U`).
const INTERACTION_CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Domain separator for interaction code hashes.
const INTERACTION_CODE_HASH_LABEL: &str = "aauth-person-token-code-v1";

/// Generate a fresh interaction user code: 16 Crockford symbols derived
/// from 10 `OsRng` bytes (80 bits as sixteen 5-bit groups), returned as the
/// grouped display form (`XXXX-XXXX-XXXX-XXXX`) and the normalized form.
fn generate_interaction_code() -> (String, String) {
    let mut bytes = [0u8; 10];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut symbols = String::with_capacity(16);
    let mut accumulator: u32 = 0;
    let mut held: u32 = 0;
    for byte in bytes {
        accumulator = (accumulator << 8) | u32::from(byte);
        held += 8;
        while held >= 5 {
            held -= 5;
            let index = ((accumulator >> held) & 31) as usize;
            symbols.push(INTERACTION_CODE_ALPHABET[index] as char);
        }
    }
    debug_assert_eq!(held, 0);
    debug_assert_eq!(symbols.len(), 16);
    let grouped = format!(
        "{}-{}-{}-{}",
        &symbols[0..4],
        &symbols[4..8],
        &symbols[8..12],
        &symbols[12..16]
    );
    (grouped, symbols)
}

/// Normalize a user-entered interaction code: trim, drop `-`/space
/// separators, uppercase, and fold the visually ambiguous Crockford inputs
/// (`I`/`L` to `1`, `O` to `0`). Anything that is not then 16 Crockford
/// symbols is rejected.
fn normalize_interaction_code(raw: &str) -> Option<String> {
    let mut normalized = String::with_capacity(16);
    for character in raw.trim().chars() {
        if character == '-' || character == ' ' {
            continue;
        }
        normalized.push(match character.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        });
    }
    if normalized.len() != 16 {
        return None;
    }
    if !normalized
        .bytes()
        .all(|byte| INTERACTION_CODE_ALPHABET.contains(&byte))
    {
        return None;
    }
    Some(normalized)
}

/// Opaque lookup key for an interaction code: the SHA-256 of the
/// domain-separated normalized code, base64url without padding. The raw
/// code is never stored.
fn interaction_code_hash(normalized: &str) -> String {
    qid_core::util::sha256_base64url(format!("{INTERACTION_CODE_HASH_LABEL}:{normalized}"))
}

/// Escape `"` and `\` for the quoted-string parameters of the
/// `AAuth-Requirement` header.
fn escape_header_quoted(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if character == '"' || character == '\\' {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

/// Signed agent entrypoint: open a consent interaction for `resource`, or
/// report the active grant state.
///
/// Verification runs first: any signature failure answers with the §5.4
/// denial. The JSON body must be an object with a canonical
/// `normalize_person_server_origin` `resource`; the `mission_s256`,
/// `upstream_token`, and `subagent_token` fields must be absent or null,
/// unknown fields are rejected, `capabilities` must be an array of strings
/// when present, and `justification` is accepted and ignored. An active
/// grant for the exact (realm, issuer, agent, key, user, resource) tuple is
/// issued a person-token JWT (`200` with `person_token` and `expires_in`,
/// draft sections 7.1.2 and 11.6.3); without one the agent must name the
/// `interaction` capability, otherwise the user is unreachable (`403`).
/// Otherwise a pending interaction is stored and the agent is told where to
/// send the user and which code to show them (`202` with `Location`,
/// `Retry-After`, and `AAuth-Requirement`).
async fn post_person_token<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let now = qid_core::util::now_seconds();
    let signed = match extract_signed_request("POST", PERSON_TOKEN_PATH, &headers) {
        Ok(signed) => signed,
        Err(error) => return error.denial_response(),
    };
    let (enrollment, pending) = match verify_agent_post_request(
        state.repo.as_ref(),
        &realm_id,
        &issuer,
        &signed,
        now,
    )
    .await
    {
        Ok(verified) => verified,
        Err(error) => return error.denial_response(),
    };
    // The signature covers the presented digest; the digest must equal the
    // raw body bytes before anything is parsed or acted on, and before the
    // replay entry is recorded, so a wrong-body capture never consumes the
    // genuine request's replay slot.
    if let Err(error) =
        verify_content_digest(signed.content_digest.as_deref().unwrap_or_default(), &body)
    {
        return error.denial_response();
    }
    if let Err(error) = record_verified_post_request(state.repo.as_ref(), &pending, now).await {
        return error.denial_response();
    }
    let invalid = |detail: &str| problem(StatusCode::BAD_REQUEST, "invalid_request", Some(detail));
    let value: serde_json::Value = match qid_core::web::parse_json_object(&body) {
        Ok(value) => value,
        Err(_) => return invalid("invalid JSON body"),
    };
    let Some(object) = value.as_object() else {
        return invalid("body must be a JSON object");
    };
    for key in object.keys() {
        match key.as_str() {
            "resource" | "capabilities" | "justification" | "mission_s256" | "upstream_token"
            | "subagent_token" => {}
            _ => return invalid("unknown field"),
        }
    }
    for key in ["mission_s256", "upstream_token", "subagent_token"] {
        if object.get(key).is_some_and(|value| !value.is_null()) {
            return invalid("field is not supported");
        }
    }
    let Some(resource_raw) = object.get("resource").and_then(|value| value.as_str()) else {
        return invalid("resource is required");
    };
    let Some(resource) = normalize_person_server_origin(resource_raw) else {
        return invalid("invalid resource origin");
    };
    let capabilities: Option<Vec<String>> = match object.get("capabilities") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Array(items)) => {
            let mut capabilities = Vec::with_capacity(items.len());
            for item in items {
                let Some(capability) = item.as_str() else {
                    return invalid("capabilities must be strings");
                };
                capabilities.push(capability.to_owned());
            }
            Some(capabilities)
        }
        Some(_) => return invalid("capabilities must be an array"),
    };
    // `justification` is accepted and ignored.
    let Some(thumbprint) = qid_core::aauth::jwk_thumbprint(&enrollment.public_key_jwk) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
    };
    let grant = match state
        .repo
        .aauth_person_token_consent_grant(
            &realm_id,
            &issuer,
            &enrollment.agent_id,
            &thumbprint,
            &enrollment.user_id,
            &resource,
            now,
        )
        .await
    {
        Ok(grant) => grant,
        Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };
    if let Some(grant) = grant {
        // Active-grant issuance (step 5c, draft sections 7.1.2 and 11.6.3):
        // the token lives at most one hour and never outlives the agent
        // enrollment or the consent grant.
        let exp = now
            .saturating_add(3600)
            .min(enrollment.expires_at_epoch_seconds)
            .min(grant.expires_at);
        if exp > now {
            let secret = match state.aauth_subject_secret(&realm.id) {
                Some(secret) => secret,
                None => {
                    return problem(
                        StatusCode::NOT_IMPLEMENTED,
                        "unsupported",
                        Some("person-token issuance is not configured"),
                    );
                }
            };
            if state.signer.algorithm() == "none" {
                return problem(
                    StatusCode::NOT_IMPLEMENTED,
                    "unsupported",
                    Some("person-token issuance is not configured"),
                );
            }
            let Some(sub) = qid_core::aauth::pairwise_subject_for_issuer(
                secret,
                &issuer,
                &enrollment.user_id,
                &resource,
            ) else {
                return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
            };
            // The enrolled JWK is validated public-only at enrollment time;
            // strip a private `d` member defensively if one ever arrives here.
            let mut cnf_jwk = enrollment.public_key_jwk.clone();
            if let Some(object) = cnf_jwk.as_object_mut() {
                object.remove("d");
            }
            let mut extra = std::collections::HashMap::new();
            extra.insert(
                "dwk".to_owned(),
                serde_json::Value::String("aauth-person.json".to_owned()),
            );
            extra.insert("cnf".to_owned(), serde_json::json!({ "jwk": cnf_jwk }));
            let claims = qid_core::jwt::JwtClaims {
                iss: Some(issuer.clone()),
                sub: Some(sub),
                aud: Some(qid_core::jwt::Audience::Single(resource.clone())),
                exp: Some(exp as usize),
                nbf: None,
                iat: Some(now as usize),
                jti: Some(ulid::Ulid::new().to_string()),
                extra,
            };
            let token = match state.signer.sign_with_typ(&claims, "aa-person+jwt") {
                Ok(token) => token,
                Err(_) => {
                    return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
                }
            };
            let headers = no_store_headers();
            return (
                StatusCode::OK,
                headers,
                Json(serde_json::json!({
                    "person_token": token,
                    "expires_in": exp - now,
                })),
            )
                .into_response();
        }
    }
    if !capabilities
        .as_ref()
        .is_some_and(|capabilities| capabilities.iter().any(|item| item == "interaction"))
    {
        return problem(
            StatusCode::FORBIDDEN,
            "user_unreachable",
            Some("user interaction is required"),
        );
    }
    let (grouped, normalized) = generate_interaction_code();
    let expires_at = now
        .saturating_add(qid_core::aauth::AAUTH_PERSON_TOKEN_INTERACTION_TTL_SECONDS)
        .min(enrollment.expires_at_epoch_seconds);
    let interaction = qid_core::aauth::PersonTokenInteraction {
        id: ulid::Ulid::new().to_string(),
        code_hash: interaction_code_hash(&normalized),
        realm_id: realm.id.clone(),
        person_server_issuer: issuer.clone(),
        agent_id: enrollment.agent_id.clone(),
        agent_key_thumbprint: thumbprint,
        user_id: enrollment.user_id.clone(),
        resource,
        status: qid_core::aauth::PersonTokenInteractionStatus::Pending,
        created_at: now,
        expires_at,
        decided_at: None,
    };
    if state
        .repo
        .put_aauth_person_token_interaction(&interaction)
        .await
        .is_err()
    {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
    }
    let requirement = format!(
        "requirement=interaction; url=\"{}\"; code=\"{}\"",
        escape_header_quoted(&format!("{issuer}/person-token/interaction")),
        escape_header_quoted(&grouped),
    );
    let mut response_headers = no_store_headers();
    response_headers.insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    let Some(location) = header_value(&format!("/person-token/pending/{}", interaction.id)) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
    };
    response_headers.insert(header::LOCATION, location);
    let Some(requirement) = header_value(&requirement) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
    };
    response_headers.insert("aauth-requirement", requirement);
    (
        StatusCode::ACCEPTED,
        response_headers,
        Json(serde_json::json!({
            "status": "pending",
            "expires_at": interaction.expires_at,
        })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Browser consent pages (step 5b user interaction on the Person Server host).
//
// A real browser redirected to the Person Server host has no session there:
// the session cookie is host-only, so a main-host session never crosses
// over. The pages below close that gap without JavaScript so they work under
// the production `script-src 'none'` CSP and with plain form posts. The
// single Axum router already serves every host (Person Server scope is the
// per-handler `realm_for_host` match). Sign-in posts
// `application/x-www-form-urlencoded` credentials to a Person Server form
// endpoint that reuses the shared password-login core
// (`qid_session::api::password::authenticate_password_login` plus
// `establish_session`), so the host-only session cookie issuance is
// identical to the JSON password API. Consent posts approve/deny forms to a
// form decide endpoint that invokes the same decide core as the JSON
// handler. CSRF needs no token: like every other browser-cookie route, the
// interaction and form paths stay under the Origin/Referer same-origin CSRF
// layer, and the forms are same-origin POSTs. The JSON contracts are
// unchanged for API clients.
// ---------------------------------------------------------------------------

/// Whether the client prefers the browser pages: any `Accept` entry naming
/// `text/html`. API clients send no such entry and keep the JSON contract.
fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.to_ascii_lowercase().contains("text/html"))
}

/// Same-host relative return targets only: reject absolute URLs,
/// protocol-relative URLs, and anything that could escape the host or break
/// out of the page. There is no existing `return_to` semantic to reuse (the
/// password API takes `{email, password}` only), so this check is the whole
/// rule: safe targets navigate, anything else falls back.
fn is_safe_return_path(target: &str) -> bool {
    if target.is_empty() || !target.starts_with('/') || target.starts_with("//") {
        return false;
    }
    if target.contains(['\\', '"', '\'', '<', '>', ':', ' ', '\t']) {
        return false;
    }
    !target.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

/// Post-login target for the browser pages: the validated `return_to` query
/// value, else the interaction URL for the presented `code` (or the bare
/// interaction path when no code was given). Always a relative path.
fn interaction_return_target(query: &HashMap<String, String>) -> String {
    if let Some(candidate) = query.get("return_to")
        && is_safe_return_path(candidate)
    {
        return candidate.clone();
    }
    match query.get("code") {
        Some(code) => format!(
            "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
            urlencoding::encode(code)
        ),
        None => PERSON_TOKEN_INTERACTION_PATH.to_owned(),
    }
}

/// HTML envelope for the browser pages: `text/html` with `no-store`, like
/// the JSON consent responses.
fn html_response(status: StatusCode, page: String) -> Response {
    let mut headers = no_store_headers();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    (status, headers, page).into_response()
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Generic error page mirroring the JSON problem body: the machine `error`
/// and optional human `detail`, nothing else.
fn html_error_page(error: &str, detail: Option<&str>) -> String {
    let detail = detail
        .map(|detail| format!("<p>{}</p>", html_escape(detail)))
        .unwrap_or_default();
    format!(
        "<!doctype html><html><body><h1>Person-token request</h1><p>{}</p>{detail}</body></html>",
        html_escape(error),
    )
}

/// Sign-in page for browsers without a session on this host: a plain
/// `POST` form (no JavaScript) to the Person Server form endpoint on this
/// same host (whose `Set-Cookie` stays host-only: no `Domain` is ever set).
/// Success `303` redirects to the server-validated relative return target.
/// No interaction details are embedded: validity is checked only after
/// login. Credentials travel in the form body only, never in the URL.
fn signin_page(form_action: &str, return_to: &str, error: Option<&str>) -> String {
    let message = error
        .map(|message| format!("<p>{}</p>", html_escape(message)))
        .unwrap_or_default();
    format!(
        r#"<!doctype html><html><body><h1>Sign in to continue</h1><p>This person-token request needs a signed-in user on this host. Sign in below; you will return to your request afterwards.</p>{message}<form method="post" action="{}"><label>Email <input name="email" type="email" autocomplete="username"/></label> <label>Password <input name="password" type="password" autocomplete="current-password"/></label> <input type="hidden" name="return_to" value="{}"/><button>Sign in</button></form></body></html>"#,
        html_escape(form_action),
        html_escape(return_to),
    )
}

/// Push-approval pending page for no-JS browsers (Person Server host only).
///
/// Rendered as the `202` body of the form sign-in when the password is
/// valid but a push device is enrolled, and re-rendered by the
/// push-completion form while the device has not approved yet. It shows the
/// display-only transaction number the device delivery also carries so the
/// holder can match the login on the device, plus the expiry, and a plain
/// `POST` completion form. The challenge identifier travels only as hidden
/// form fields in the body (never the URL); the server-issued binding
/// travels only in the `HttpOnly` push cookie set with this page, so the
/// completion request binds the same browser, user, and challenge the JSON
/// `push/complete` API binds via its `{user_id, challenge_id}` body plus
/// binding cookie. No `<script>` is emitted, so the page works under
/// `script-src 'none'`.
fn push_pending_page(
    return_to: &str,
    challenge_id: &str,
    user_id: &str,
    transaction_number: &str,
    expires_at: u64,
    status: Option<&str>,
) -> String {
    let status = status
        .map(|message| format!("<p>{}</p>", html_escape(message)))
        .unwrap_or_default();
    format!(
        r#"<!doctype html><html><body><h1>Approve sign-in on your device</h1><p>A push approval was sent to your device. Transaction number <b>{}</b> expires at {}.</p>{}<form method="post" action="{}"><input type="hidden" name="challenge_id" value="{}"/><input type="hidden" name="user_id" value="{}"/><input type="hidden" name="return_to" value="{}"/><button>I have approved</button></form></body></html>"#,
        html_escape(transaction_number),
        expires_at,
        status,
        html_escape(PERSON_TOKEN_FORM_PUSH_PATH),
        html_escape(challenge_id),
        html_escape(user_id),
        html_escape(return_to),
    )
}

/// Terminal push page without a completion form (expired, denied, or
/// already used): same no-JS envelope as [`push_pending_page`] so holders
/// see why no session was created, still with no session cookie and no
/// script. The holder signs in again to start a fresh challenge.
fn push_terminal_page(transaction_number: &str, expires_at: u64, status: &str) -> String {
    format!(
        r#"<!doctype html><html><body><h1>Push approval</h1><p>Transaction number <b>{}</b> expires at {}.</p><p>{}</p><p>Sign in again to start a new approval.</p></body></html>"#,
        html_escape(transaction_number),
        expires_at,
        html_escape(status),
    )
}

/// Consent page for the bound user: the same fields the JSON lookup returns
/// (agent, resource, interaction id, expiry) with plain approve/deny forms
/// (no JavaScript) posting to the form decide endpoint. After the decision
/// the completion view says how the token reaches the agent: the agent polls
/// `GET /person-token/pending/:id` and then calls `POST /person-token` to be
/// issued the token. The browser itself never receives a token.
fn consent_page(
    agent_id: &str,
    resource: &str,
    interaction_id: &str,
    code: &str,
    expires_at: u64,
) -> String {
    format!(
        r#"<!doctype html><html><body><h1>Approve person-token access?</h1><p>Agent <b>{}</b> requests access to resource <b>{}</b>.</p><p>Interaction <b>{}</b> expires at {}.</p><form method="post" action="{}"><input type="hidden" name="code" value="{}"/><input type="hidden" name="decision" value="approve"/><button>Approve</button></form> <form method="post" action="{}"><input type="hidden" name="code" value="{}"/><input type="hidden" name="decision" value="deny"/><button>Deny</button></form></body></html>"#,
        html_escape(agent_id),
        html_escape(resource),
        html_escape(interaction_id),
        expires_at,
        html_escape(PERSON_TOKEN_FORM_DECIDE_PATH),
        html_escape(code),
        html_escape(PERSON_TOKEN_FORM_DECIDE_PATH),
        html_escape(code),
    )
}

/// Decided completion view for HTML clients after the form decide `303`.
///
/// The JSON lookup keeps its `410 invalid_code` contract for decided
/// interactions; only the browser page renders this state. It states how the
/// agent observes the outcome: the agent polls
/// `GET /person-token/pending/:id` and then calls `POST /person-token` when
/// approved, and sees the denial when polling when denied.
fn decided_page(agent_id: &str, resource: &str, interaction_id: &str, approved: bool) -> String {
    let pending_path = format!("/person-token/pending/{interaction_id}");
    let message = if approved {
        format!(
            "Approved. The agent polls GET {} and then calls POST /person-token to receive its token.",
            html_escape(&pending_path)
        )
    } else {
        format!(
            "Denied. The agent sees the denial when it polls GET {}.",
            html_escape(&pending_path)
        )
    };
    format!(
        "<!doctype html><html><body><h1>Person-token request decided</h1><p>Agent <b>{}</b> for resource <b>{}</b>.</p><p>Interaction <b>{}</b>.</p><p>{}</p></body></html>",
        html_escape(agent_id),
        html_escape(resource),
        html_escape(interaction_id),
        message,
    )
}

/// Browser-session interaction lookup by user code.
///
/// Requires an active same-realm session first (401 otherwise). The `code`
/// query parameter normalizes as [`normalize_interaction_code`]; anything
/// else is `410 invalid_code`, as are unknown codes, codes bound to another
/// user, and non-pending interactions. A pending interaction past its expiry
/// is `408 expired`.
///
/// Browsers asking for HTML (`Accept: text/html`) get no-JS pages instead of
/// JSON (working under `script-src 'none'`): without a session, a `401`
/// sign-in page with a plain `POST` form to the form sign-in endpoint that
/// `303` redirects to the interaction; with a session, a `200` consent page
/// with plain approve/deny forms posting to the form decide endpoint, and
/// the decided completion state after the redirect. The JSON contract is
/// unchanged for other clients.
async fn get_person_token_interaction<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let html = wants_html(&headers);
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => {
            if !html {
                return response;
            }
            // No interaction lookup without a session: the sign-in page
            // carries no agent, resource, or validity details.
            return html_response(
                StatusCode::UNAUTHORIZED,
                signin_page(
                    PERSON_TOKEN_FORM_SIGNIN_PATH,
                    &interaction_return_target(&query),
                    None,
                ),
            );
        }
    };
    let now = qid_core::util::now_seconds();
    let invalid_code = || {
        if html {
            html_response(StatusCode::GONE, html_error_page("invalid_code", None))
        } else {
            problem(StatusCode::GONE, "invalid_code", None)
        }
    };
    let server_error = || {
        if html {
            html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                html_error_page("server_error", None),
            )
        } else {
            problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
        }
    };
    let Some(code_raw) = query.get("code") else {
        return invalid_code();
    };
    let Some(normalized) = normalize_interaction_code(code_raw) else {
        return invalid_code();
    };
    let interaction = match state
        .repo
        .aauth_person_token_interaction_by_code_hash(
            &realm_id,
            &issuer,
            &interaction_code_hash(&normalized),
        )
        .await
    {
        Ok(Some(interaction)) => interaction,
        Ok(None) => return invalid_code(),
        Err(_) => return server_error(),
    };
    if interaction.user_id != session.user_id {
        return invalid_code();
    }
    if interaction.status != qid_core::aauth::PersonTokenInteractionStatus::Pending {
        if html {
            use qid_core::aauth::PersonTokenInteractionStatus as Status;
            match interaction.status {
                Status::Approved => {
                    return html_response(
                        StatusCode::OK,
                        decided_page(
                            &interaction.agent_id,
                            &interaction.resource,
                            &interaction.id,
                            true,
                        ),
                    );
                }
                Status::Denied => {
                    return html_response(
                        StatusCode::OK,
                        decided_page(
                            &interaction.agent_id,
                            &interaction.resource,
                            &interaction.id,
                            false,
                        ),
                    );
                }
                _ => return invalid_code(),
            }
        }
        return invalid_code();
    }
    if now >= interaction.expires_at {
        if html {
            return html_response(
                StatusCode::REQUEST_TIMEOUT,
                html_error_page("expired", Some("interaction expired")),
            );
        }
        return problem(
            StatusCode::REQUEST_TIMEOUT,
            "expired",
            Some("interaction expired"),
        );
    }
    if html {
        return html_response(
            StatusCode::OK,
            consent_page(
                &interaction.agent_id,
                &interaction.resource,
                &interaction.id,
                code_raw,
                interaction.expires_at,
            ),
        );
    }
    (
        StatusCode::OK,
        no_store_headers(),
        Json(serde_json::json!({
            "interaction_id": interaction.id,
            "agent_id": interaction.agent_id,
            "resource": interaction.resource,
            "status": "pending",
            "created_at": interaction.created_at,
            "expires_at": interaction.expires_at,
        })),
    )
        .into_response()
}

/// Shared decide core behind the JSON and form decision endpoints.
///
/// Resolves the code, validates the decision, and commits the decision
/// atomically with its audit event through the single storage call. Both
/// surfaces invoke this one function so the decision semantics cannot drift;
/// only the success rendering differs (JSON body vs `303` redirect). The
/// error triple mirrors the JSON problem contract (`status`, `error`,
/// `detail`) so the form handler renders the same statuses as HTML.
struct DecideSuccess {
    interaction_id: String,
    agent_id: String,
    resource: String,
    expires_at: u64,
    grant_expires_at: Option<u64>,
    approved: bool,
    code_raw: String,
}

async fn decide_interaction_core<R>(
    state: &SharedState<R>,
    realm: &qid_core::config::RealmConfig,
    issuer: &str,
    realm_id: &qid_core::tenant::RealmId,
    session: &qid_core::models::Session,
    code_raw: &str,
    decision_raw: &str,
) -> Result<DecideSuccess, (StatusCode, &'static str, Option<String>)>
where
    R: qid_storage::prelude::Repository,
{
    use qid_core::aauth::{
        PersonTokenConsentDecision, PersonTokenConsentDecisionOutcome, PersonTokenInteractionStatus,
    };
    let invalid_code = || (StatusCode::GONE, "invalid_code", None::<String>);
    let Some(normalized) = normalize_interaction_code(code_raw) else {
        return Err(invalid_code());
    };
    let decision = match decision_raw {
        "approve" => PersonTokenConsentDecision::Approve,
        "deny" => PersonTokenConsentDecision::Deny,
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("decision must be approve or deny".to_string()),
            ));
        }
    };
    let now = qid_core::util::now_seconds();
    let code_hash = interaction_code_hash(&normalized);
    let interaction = match state
        .repo
        .aauth_person_token_interaction_by_code_hash(realm_id, issuer, &code_hash)
        .await
    {
        Ok(Some(interaction)) => interaction,
        Ok(None) => return Err(invalid_code()),
        Err(_) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                None::<String>,
            ));
        }
    };
    if interaction.user_id != session.user_id {
        return Err((
            StatusCode::FORBIDDEN,
            "invalid_code",
            Some("code is not bound to this session".to_string()),
        ));
    }
    let action = match decision {
        PersonTokenConsentDecision::Approve => "aauth.person_token_consent.granted",
        PersonTokenConsentDecision::Deny => "aauth.person_token_consent.denied",
    };
    let audit = qid_core::models::AuditEvent {
        id: ulid::Ulid::new().to_string(),
        realm_id: Some(realm.id.clone()),
        actor: session.user_id.clone(),
        action: action.to_owned(),
        target_type: "user".to_owned(),
        target_id: session.user_id.clone(),
        reason: String::new(),
        metadata_json: serde_json::json!({
            "agent_id": interaction.agent_id,
            "resource": interaction.resource,
            "interaction_id": interaction.id,
        }),
        created_at: now,
        previous_hash: None,
        event_hash: None,
    };
    match state
        .repo
        .decide_aauth_person_token_interaction(
            realm_id,
            issuer,
            &code_hash,
            &session.user_id,
            decision,
            now,
            &audit,
        )
        .await
    {
        Err(_) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            None::<String>,
        )),
        Ok(PersonTokenConsentDecisionOutcome::Decided { interaction, grant }) => {
            let approved = interaction.status == PersonTokenInteractionStatus::Approved;
            Ok(DecideSuccess {
                interaction_id: interaction.id.clone(),
                agent_id: interaction.agent_id.clone(),
                resource: interaction.resource.clone(),
                expires_at: interaction.expires_at,
                grant_expires_at: grant.map(|grant| grant.expires_at),
                approved,
                code_raw: code_raw.to_owned(),
            })
        }
        Ok(PersonTokenConsentDecisionOutcome::UserMismatch) => Err((
            StatusCode::FORBIDDEN,
            "invalid_code",
            Some("code is not bound to this session".to_string()),
        )),
        Ok(PersonTokenConsentDecisionOutcome::NotFound) => Err(invalid_code()),
        Ok(PersonTokenConsentDecisionOutcome::Unavailable(existing)) => match existing.status {
            PersonTokenInteractionStatus::Approved
            | PersonTokenInteractionStatus::Denied
            | PersonTokenInteractionStatus::Superseded => Err(invalid_code()),
            _ => Err((
                StatusCode::CONFLICT,
                "interaction_unavailable",
                Some("interaction can no longer be decided".to_string()),
            )),
        },
    }
}

/// No-JS sign-in form endpoint: plain `POST` with form-encoded credentials.
///
/// Reuses the shared password-login core and cookie issuance with the JSON
/// password API, under the same session and CSRF checks as every other
/// browser-cookie route (the interaction paths stay under the
/// Origin/Referer same-origin layer; this form endpoint passes through it
/// unchanged). Success sets the host-only session cookie and `303`
/// redirects to the validated same-host `return_to` (never the credentials).
/// Failures re-render the sign-in page with a generic message at the same
/// status the password API would answer, without echoing credentials.
async fn post_person_token_interaction_signin<R>(
    State(state): State<Arc<SharedState<R>>>,
    Extension(limiter): Extension<Arc<qid_session::PasswordAttemptLimiter>>,
    headers: HeaderMap,
    Form(fields): Form<HashMap<String, String>>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, _issuer, _realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let target = fields
        .get("return_to")
        .filter(|candidate| is_safe_return_path(candidate))
        .cloned()
        .unwrap_or_else(|| PERSON_TOKEN_INTERACTION_PATH.to_owned());
    let render_failure = |status: StatusCode, message: &str| {
        html_response(
            status,
            signin_page(PERSON_TOKEN_FORM_SIGNIN_PATH, &target, Some(message)),
        )
    };
    let (email, password) = match (fields.get("email"), fields.get("password")) {
        (Some(email), Some(password)) if !email.is_empty() && !password.is_empty() => {
            (email.clone(), password.clone())
        }
        _ => return render_failure(StatusCode::BAD_REQUEST, "Sign-in failed."),
    };
    let auth_result = match qid_session::api::password::authenticate_password_login(
        &state, &realm.id, &email, &password, &limiter,
    )
    .await
    {
        Ok(auth_result) => auth_result,
        Err(error) => {
            let status =
                StatusCode::from_u16(error.status_code()).unwrap_or(StatusCode::UNAUTHORIZED);
            // Mirror the password API status without enumerating users or
            // echoing the submitted credentials.
            let message = match status {
                StatusCode::TOO_MANY_REQUESTS => "Too many sign-in attempts; try again later.",
                StatusCode::UNAUTHORIZED => "Sign-in failed.",
                _ => "Sign-in failed.",
            };
            let status = if status == StatusCode::UNAUTHORIZED
                || status == StatusCode::TOO_MANY_REQUESTS
                || status == StatusCode::BAD_REQUEST
            {
                status
            } else {
                StatusCode::UNAUTHORIZED
            };
            // Server-side failures (storage/config) keep a generic 500 page
            // rather than the sign-in form so operators can distinguish them.
            if error.status_code() >= 500 {
                return html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    html_error_page("server_error", None),
                );
            }
            return render_failure(status, message);
        }
    };
    // A password login that still needs a push approval cannot finish
    // here. Mirror the JSON password API push branch (`push::start`):
    // start a challenge with the same `qid_session::push` cores
    // (`prepare` + `send`), bind it to this browser with the same
    // `HttpOnly` push cookie, and render a no-JS approval-pending page
    // instead of a session.
    let needs_push = match qid_session::auth::push_factor_satisfied(
        state.repo.as_ref(),
        &realm.id.clone().into(),
        &auth_result.user.id,
        &auth_result.amr,
    )
    .await
    {
        Ok(needs) => !needs,
        Err(_) => {
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                html_error_page("server_error", None),
            );
        }
    };
    if needs_push {
        // Same fail-closed cookie guard as the JSON `push::start`: the
        // push binding must never collide with a browser-session name.
        if state
            .plan
            .realms
            .iter()
            .any(|r| r.browser_session.cookie_name == qid_session::push::PASSWORD_PUSH_COOKIE)
        {
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                html_error_page("server_error", None),
            );
        }
        let binding = qid_session::push::secret();
        let pending = match qid_session::push::prepare(
            &state,
            &realm.id,
            &auth_result.user.id,
            qid_session::push::password_push_verifier(&binding),
        )
        .await
        {
            Ok(pending) => pending,
            Err(error) => {
                // Mirror the password API surface generically: provider or
                // quota failures must not enumerate enrollment or delivery
                // state beyond the existing generic sign-in message.
                if error.status_code() >= 500 {
                    return html_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        html_error_page("server_error", None),
                    );
                }
                return render_failure(StatusCode::UNAUTHORIZED, "Sign-in failed.");
            }
        };
        let challenge = match pending.send(&state).await {
            Ok(challenge) => challenge,
            Err(error) => {
                if error.status_code() >= 500 {
                    return html_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        html_error_page("server_error", None),
                    );
                }
                return render_failure(StatusCode::UNAUTHORIZED, "Sign-in failed.");
            }
        };
        let ttl = challenge.expires_at.saturating_sub(challenge.created_at);
        let cookie = match HeaderValue::from_str(&format!(
            "{}={}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={}",
            qid_session::push::PASSWORD_PUSH_COOKIE,
            binding,
            ttl
        )) {
            Ok(cookie) => cookie,
            Err(_) => {
                return html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    html_error_page("server_error", None),
                );
            }
        };
        let page = push_pending_page(
            &target,
            &challenge.id,
            &challenge.user_id,
            &qid_session::push::transaction_number(&challenge),
            challenge.expires_at,
            Some("Approve on your device, then press the button below."),
        );
        let mut headers_out = no_store_headers();
        headers_out.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers_out.insert(header::SET_COOKIE, cookie);
        return (StatusCode::ACCEPTED, headers_out, page).into_response();
    }
    let established = match qid_session::api::password::establish_session(
        &state,
        &realm.id,
        &headers,
        auth_result,
    )
    .await
    {
        Ok(response) => response,
        Err(_) => {
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                html_error_page("server_error", None),
            );
        }
    };
    let set_cookie = established.headers().get(header::SET_COOKIE).cloned();
    let mut headers_out = no_store_headers();
    if let Some(cookie) = set_cookie {
        headers_out.insert(header::SET_COOKIE, cookie);
    }
    let location = HeaderValue::from_str(&target)
        .unwrap_or_else(|_| HeaderValue::from_static(PERSON_TOKEN_INTERACTION_PATH));
    headers_out.insert(header::LOCATION, location);
    (StatusCode::SEE_OTHER, headers_out).into_response()
}

/// No-JS push-completion form endpoint: plain `POST` with form-encoded
/// `{challenge_id, user_id, return_to}` plus the `HttpOnly` push binding
/// cookie the sign-in form set.
///
/// It resumes the challenge the sign-in form started through the same
/// `qid_session::push` cores as the JSON `push/complete` API
/// (`complete_password`) and the same `establish_session` cookie issuance
/// as every password login, under the same session and CSRF checks as
/// every other browser-cookie route (same-origin form POSTs pass through
/// the Origin/Referer layer unchanged). When the device has approved, it
/// sets the host-only session cookie, clears the push binding cookie, and
/// `303` redirects to the validated same-host `return_to`. While the
/// device has not approved yet it re-renders the approval-pending page
/// with a status line at `202` and no session cookie; expired, denied, or
/// already-used challenges render the terminal page (no completion form,
/// no session cookie). Failures that cannot name a holder-bound challenge
/// (missing/invalid binding, unknown challenge, realm or user mismatch)
/// answer the generic `401` HTML error, exactly as the JSON API answers
/// `401 invalid` without distinguishing them. Credentials never appear in
/// the URL: the challenge identifier travels only in the form body.
/// Challenge binding equivalence with the JSON API: the JSON body carries
/// `{user_id, challenge_id}` and the binding cookie carries the
/// server-issued secret whose verifier is stored in the challenge; the
/// form carries the identical `{user_id, challenge_id}` as server-issued
/// hidden fields shown only to the credential holder plus the identical
/// cookie. Swapping either hidden field or the cookie fails the atomic
/// `redeem_push_login` browser-binding, owner, expiry, decision, and
/// one-use checks, just as swapping the JSON fields or cookie does.
async fn post_person_token_interaction_push<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Form(fields): Form<HashMap<String, String>>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    use qid_core::models::PushDecision;

    let Some((realm, _issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let target = fields
        .get("return_to")
        .filter(|candidate| is_safe_return_path(candidate))
        .cloned()
        .unwrap_or_else(|| PERSON_TOKEN_INTERACTION_PATH.to_owned());
    let unauthorized = || {
        html_response(
            StatusCode::UNAUTHORIZED,
            html_error_page("unauthorized", None),
        )
    };
    let server_error = || {
        html_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            html_error_page("server_error", None),
        )
    };
    let (challenge_id, user_id) = match (fields.get("challenge_id"), fields.get("user_id")) {
        (Some(challenge_id), Some(user_id)) if !challenge_id.is_empty() && !user_id.is_empty() => {
            (challenge_id.clone(), user_id.clone())
        }
        _ => {
            return html_response(
                StatusCode::BAD_REQUEST,
                html_error_page("invalid_request", None),
            );
        }
    };
    // Same fail-closed cookie guard as the JSON push completion.
    if state
        .plan
        .realms
        .iter()
        .any(|r| r.browser_session.cookie_name == qid_session::push::PASSWORD_PUSH_COOKIE)
    {
        return server_error();
    }
    let binding = qid_http::extract_cookie(&headers, qid_session::push::PASSWORD_PUSH_COOKIE)
        .filter(|value| qid_session::push::valid_binding_format(value));
    let Some(binding) = binding else {
        return unauthorized();
    };
    let challenge = match state
        .repo
        .get_push_login(&realm_id, &user_id, &challenge_id)
        .await
    {
        Ok(Some(challenge)) => challenge,
        Ok(None) => return unauthorized(),
        Err(_) => return server_error(),
    };
    // The storage key already scopes by realm and user, but the loaded
    // record must still name this realm and user: a swapped hidden field
    // must not complete another user's challenge.
    if challenge.realm_id != realm.id || challenge.user_id != user_id {
        return unauthorized();
    }
    let verifier = qid_session::push::password_push_verifier(&binding);
    if !qid_core::util::constant_time_eq(
        verifier.as_bytes(),
        challenge.browser_binding_verifier.as_bytes(),
    ) {
        return unauthorized();
    }
    let transaction = qid_session::push::transaction_number(&challenge);
    let now = qid_core::util::now_seconds();
    if challenge.consumed_at.is_some() {
        return html_response(
            StatusCode::GONE,
            push_terminal_page(
                &transaction,
                challenge.expires_at,
                "This approval has already been used.",
            ),
        );
    }
    if now >= challenge.expires_at {
        return html_response(
            StatusCode::GONE,
            push_terminal_page(
                &transaction,
                challenge.expires_at,
                "This approval has expired.",
            ),
        );
    }
    if challenge.decision == Some(PushDecision::Deny) {
        return html_response(
            StatusCode::FORBIDDEN,
            push_terminal_page(
                &transaction,
                challenge.expires_at,
                "The sign-in was denied on your device.",
            ),
        );
    }
    if challenge.decision != Some(PushDecision::Approve) {
        // Still pending (no decision yet): no session cookie, keep the
        // push binding cookie the browser already holds.
        return html_response(
            StatusCode::ACCEPTED,
            push_pending_page(
                &target,
                &challenge.id,
                &challenge.user_id,
                &transaction,
                challenge.expires_at,
                Some(
                    "Still waiting for your approval. Approve on your device, then press the button again.",
                ),
            ),
        );
    }
    // Approved: the same atomic redeem as the JSON API (owner, expiry,
    // decision, browser binding, and one-use checked in storage). Only
    // this server-issued challenge plus atomic device approval may
    // produce pwd+push AMR.
    let auth_result =
        match qid_session::push::complete_password(&state, &challenge, &verifier).await {
            Ok(auth_result) => auth_result,
            Err(error) => {
                if error.status_code() >= 500 {
                    return server_error();
                }
                return html_response(
                    StatusCode::GONE,
                    push_terminal_page(
                        &transaction,
                        challenge.expires_at,
                        "This approval is no longer valid.",
                    ),
                );
            }
        };
    let established = match qid_session::api::password::establish_session(
        &state,
        &realm.id,
        &headers,
        auth_result,
    )
    .await
    {
        Ok(response) => response,
        Err(_) => return server_error(),
    };
    let set_cookie = established.headers().get(header::SET_COOKIE).cloned();
    let mut headers_out = no_store_headers();
    if let Some(cookie) = set_cookie {
        headers_out.insert(header::SET_COOKIE, cookie);
    }
    // Clear the one-use push binding, mirroring the JSON completion.
    if let Ok(clear) = HeaderValue::from_str(&format!(
        "{}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0",
        qid_session::push::PASSWORD_PUSH_COOKIE
    )) {
        headers_out.append(header::SET_COOKIE, clear);
    }
    let location = HeaderValue::from_str(&target)
        .unwrap_or_else(|_| HeaderValue::from_static(PERSON_TOKEN_INTERACTION_PATH));
    headers_out.insert(header::LOCATION, location);
    (StatusCode::SEE_OTHER, headers_out).into_response()
}

/// No-JS consent decision form endpoint: plain `POST` with form-encoded
/// `{code, decision}`.
///
/// Invokes the same [`decide_interaction_core`] as the JSON handler under
/// the same session and CSRF checks (same-origin form POSTs pass through
/// the Origin/Referer layer unchanged). Success `303` redirects back to the
/// interaction URL, which renders the decided completion state for HTML
/// clients. Failures render the HTML error page at the same status the JSON
/// handler would answer.
async fn post_person_token_interaction_decide<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Form(fields): Form<HashMap<String, String>>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let render_failure = |status: StatusCode, error: &str, detail: Option<String>| {
        html_response(status, html_error_page(error, detail.as_deref()))
    };
    let (code_raw, decision_raw) = match (fields.get("code"), fields.get("decision")) {
        (Some(code), Some(decision)) => (code.clone(), decision.clone()),
        (None, _) => {
            return render_failure(StatusCode::GONE, "invalid_code", None);
        }
        (_, None) => {
            return render_failure(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("decision must be approve or deny".to_string()),
            );
        }
    };
    match decide_interaction_core(
        &state,
        &realm,
        &issuer,
        &realm_id,
        &session,
        &code_raw,
        &decision_raw,
    )
    .await
    {
        Ok(success) => {
            let location_value = format!(
                "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
                urlencoding::encode(&success.code_raw)
            );
            let mut headers_out = no_store_headers();
            match HeaderValue::from_str(&location_value) {
                Ok(location) => {
                    headers_out.insert(header::LOCATION, location);
                }
                Err(_) => {
                    return render_failure(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
                }
            }
            (StatusCode::SEE_OTHER, headers_out).into_response()
        }
        Err((status, error, detail)) => render_failure(status, error, detail),
    }
}

/// Browser-session interaction decision.
///
/// The session is required first; the body carries `{code, decision}` where
/// the code normalizes as [`normalize_interaction_code`] (`410
/// invalid_code` otherwise) and the decision is exactly `approve` or `deny`
/// (`400 invalid_request` otherwise). Unknown codes are `410`, and a code
/// bound to another user is `403 invalid_code` without touching storage.
/// The decision commits atomically with its audit event: approve returns
/// the interaction and grant expiries, deny returns the denial, a raced or
/// replayed code is `410 invalid_code`, an unknown code is `410`, a user
/// mismatch is `403 invalid_code`, and an interaction that can no longer be
/// decided is `409 interaction_unavailable`.
async fn post_person_token_interaction<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let invalid_code = || problem(StatusCode::GONE, "invalid_code", None);
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return problem(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("invalid JSON body"),
            );
        }
    };
    let Some(object) = value.as_object() else {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("body must be a JSON object"),
        );
    };
    let Some(code_raw) = object.get("code").and_then(|value| value.as_str()) else {
        return invalid_code();
    };
    let Some(decision_raw) = object.get("decision").and_then(|value| value.as_str()) else {
        // A missing decision is `400`; a present-but-undecidable code stays
        // `410`. This matches the shared core: unknown decision strings are
        // invalid requests, while unknown codes are invalid codes.
        let decision_value = object.get("decision");
        if decision_value.is_none() {
            return problem(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("decision must be approve or deny"),
            );
        }
        return match decide_interaction_core(
            &state, &realm, &issuer, &realm_id, &session, code_raw, "",
        )
        .await
        {
            Ok(_) => invalid_code(),
            Err((status, error, detail)) => problem(status, error, detail.as_deref()),
        };
    };
    match decide_interaction_core(
        &state,
        &realm,
        &issuer,
        &realm_id,
        &session,
        code_raw,
        decision_raw,
    )
    .await
    {
        Ok(success) => {
            if success.approved {
                (
                    StatusCode::OK,
                    no_store_headers(),
                    Json(serde_json::json!({
                        "status": "approved",
                        "interaction_id": success.interaction_id,
                        "agent_id": success.agent_id,
                        "resource": success.resource,
                        "expires_at": success.expires_at,
                        "grant_expires_at": success.grant_expires_at.unwrap_or(success.expires_at),
                    })),
                )
                    .into_response()
            } else {
                (
                    StatusCode::OK,
                    no_store_headers(),
                    Json(serde_json::json!({
                        "status": "denied",
                        "interaction_id": success.interaction_id,
                        "agent_id": success.agent_id,
                        "resource": success.resource,
                    })),
                )
                    .into_response()
            }
        }
        Err((status, error, detail)) => problem(status, error, detail.as_deref()),
    }
}

/// Signed agent poll for one interaction.
///
/// Verifies the agent signature first (denial on error), then loads the
/// interaction by id. A missing interaction or one bound to another agent
/// or key is `404 not_found` with no disclosure. Pending interactions
/// report `202` with `Retry-After`; approved ones report `200` without any
/// token; denied ones report the denial; superseded codes are `410
/// invalid_code`; expired interactions (pending past expiry or otherwise
/// expired) are `408 expired`.
async fn poll_person_token<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    use qid_core::aauth::PersonTokenInteractionStatus;
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let _ = &realm;
    let now = qid_core::util::now_seconds();
    let path = format!("/person-token/pending/{id}");
    let signed = match extract_signed_request("GET", &path, &headers) {
        Ok(signed) => signed,
        Err(error) => return error.denial_response(),
    };
    let enrollment =
        match verify_agent_request(state.repo.as_ref(), &realm_id, &issuer, &signed, now).await {
            Ok(enrollment) => enrollment,
            Err(error) => return error.denial_response(),
        };
    let interaction = match state
        .repo
        .aauth_person_token_interaction_by_id(&realm_id, &issuer, &id)
        .await
    {
        Ok(Some(interaction)) => interaction,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "not_found", None),
        Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };
    let Some(thumbprint) = qid_core::aauth::jwk_thumbprint(&enrollment.public_key_jwk) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
    };
    if interaction.agent_id != enrollment.agent_id || interaction.agent_key_thumbprint != thumbprint
    {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    }
    match interaction.status {
        PersonTokenInteractionStatus::Pending => {
            if now < interaction.expires_at {
                let mut response_headers = no_store_headers();
                response_headers.insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
                (
                    StatusCode::ACCEPTED,
                    response_headers,
                    Json(serde_json::json!({
                        "status": "pending",
                        "expires_at": interaction.expires_at,
                    })),
                )
                    .into_response()
            } else {
                problem(
                    StatusCode::REQUEST_TIMEOUT,
                    "expired",
                    Some("interaction expired"),
                )
            }
        }
        PersonTokenInteractionStatus::Approved => (
            StatusCode::OK,
            no_store_headers(),
            Json(serde_json::json!({
                "status": "approved",
                "agent_id": interaction.agent_id,
                "resource": interaction.resource,
                "expires_at": interaction.expires_at,
            })),
        )
            .into_response(),
        PersonTokenInteractionStatus::Denied => (
            StatusCode::FORBIDDEN,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/problem+json"),
            )],
            Json(serde_json::json!({
                "error": "denied",
                "status": "denied",
                "detail": "the user denied the interaction",
            })),
        )
            .into_response(),
        PersonTokenInteractionStatus::Superseded => problem(StatusCode::GONE, "invalid_code", None),
        PersonTokenInteractionStatus::Expired => problem(
            StatusCode::REQUEST_TIMEOUT,
            "expired",
            Some("interaction expired"),
        ),
    }
}

/// Browser-session consent listing: every grant for the session user under
/// this issuer, including revoked and expired rows with their `active` state.
async fn list_person_token_consents<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let now = qid_core::util::now_seconds();
    let grants = match state
        .repo
        .list_aauth_person_token_consent_grants(&realm_id, &issuer, &session.user_id)
        .await
    {
        Ok(grants) => grants,
        Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };
    let consents = grants
        .iter()
        .map(|grant| {
            serde_json::json!({
                "agent_id": grant.agent_id,
                "agent_key_thumbprint": grant.agent_key_thumbprint,
                "resource": grant.resource,
                "granted_at": grant.granted_at,
                "expires_at": grant.expires_at,
                "revoked_at": grant.revoked_at,
                "active": grant.is_active_at(now),
            })
        })
        .collect::<Vec<_>>();
    (
        StatusCode::OK,
        no_store_headers(),
        Json(serde_json::json!({ "consents": consents })),
    )
        .into_response()
}

/// Browser-session consent revocation (CSRF-protected like every other
/// session route): the body names `{agent_id, agent_key_thumbprint,
/// resource}` with a canonical resource origin. The revocation commits
/// atomically with its audit event; unknown grants are `404 not_found`.
async fn revoke_person_token_consent<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let now = qid_core::util::now_seconds();
    let invalid = |detail: &str| problem(StatusCode::BAD_REQUEST, "invalid_request", Some(detail));
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return invalid("invalid JSON body"),
    };
    let Some(object) = value.as_object() else {
        return invalid("body must be a JSON object");
    };
    let Some(agent_id) = object
        .get("agent_id")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
    else {
        return invalid("agent_id is required");
    };
    let Some(agent_key_thumbprint) = object
        .get("agent_key_thumbprint")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
    else {
        return invalid("agent_key_thumbprint is required");
    };
    let Some(resource_raw) = object.get("resource").and_then(|value| value.as_str()) else {
        return invalid("resource is required");
    };
    let Some(resource) = normalize_person_server_origin(resource_raw) else {
        return invalid("invalid resource origin");
    };
    let audit = qid_core::models::AuditEvent {
        id: ulid::Ulid::new().to_string(),
        realm_id: Some(realm.id.clone()),
        actor: session.user_id.clone(),
        action: "aauth.person_token_consent.revoked".to_owned(),
        target_type: "user".to_owned(),
        target_id: session.user_id.clone(),
        reason: String::new(),
        metadata_json: serde_json::json!({
            "agent_id": agent_id,
            "resource": resource,
        }),
        created_at: now,
        previous_hash: None,
        event_hash: None,
    };
    match state
        .repo
        .revoke_aauth_person_token_consent_grant(
            &realm_id,
            &issuer,
            agent_id,
            agent_key_thumbprint,
            &session.user_id,
            &resource,
            now,
            &audit,
        )
        .await
    {
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
        Ok(false) => problem(StatusCode::NOT_FOUND, "not_found", None),
        Ok(true) => (
            StatusCode::OK,
            no_store_headers(),
            Json(serde_json::json!({
                "revoked": true,
                "agent_id": agent_id,
                "resource": resource,
            })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod signing_support {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    pub(super) const ISSUER: &str = "https://ps.example.com";

    pub(super) fn components() -> [&'static str; 4] {
        ["@method", "@authority", "@path", "signature-key"]
    }

    pub(super) fn ed_keys() -> (serde_json::Value, String) {
        let generated = qid_crypto::jwk::generate_eddsa("test-ed").unwrap();
        (
            serde_json::to_value(&generated.public_jwk).unwrap(),
            generated.private_pem,
        )
    }

    pub(super) fn ec_keys() -> (serde_json::Value, String) {
        let generated = qid_crypto::jwk::generate_es256("test-ec").unwrap();
        (
            serde_json::to_value(&generated.public_jwk).unwrap(),
            generated.private_pem,
        )
    }

    pub(super) fn ed_sign(private_pem: &str, message: &[u8]) -> Vec<u8> {
        use ed25519_dalek::pkcs8::DecodePrivateKey as _;
        let signing = ed25519_dalek::SigningKey::from_pkcs8_pem(private_pem).expect("ed test key");
        use ed25519_dalek::Signer as _;
        let signature: ed25519_dalek::Signature = signing.sign(message);
        signature.to_bytes().to_vec()
    }

    pub(super) fn ec_sign(private_pem: &str, message: &[u8]) -> Vec<u8> {
        use p256::pkcs8::DecodePrivateKey as _;
        let signing = p256::ecdsa::SigningKey::from_pkcs8_pem(private_pem).expect("ec test key");
        use p256::ecdsa::signature::Signer as _;
        let signature: p256::ecdsa::Signature = signing.sign(message);
        signature.to_bytes().to_vec()
    }

    pub(super) fn hwk(public_jwk: &serde_json::Value) -> String {
        use base64::Engine as _;
        format!(
            "hwk={}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(public_jwk).unwrap())
        )
    }

    pub(super) fn input(
        label: &str,
        components: &[&str],
        created: u64,
        alg: Option<&str>,
    ) -> String {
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

    pub(super) fn sig(label: &str, raw: &[u8]) -> String {
        use base64::Engine as _;
        format!(
            "{label}=:{}:",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }

    /// Hand-rolled signature base from the documented format (independent of
    /// [`signature_base`): pins the wire encoding the signer must produce.
    pub(super) fn hand_base(
        method: &str,
        authority: &str,
        path: &str,
        key: &str,
        digest: &str,
        params_text: &str,
        order: &[&str],
    ) -> Vec<u8> {
        let mut lines = Vec::new();
        for component in order {
            let value = match *component {
                "@method" => method.to_ascii_uppercase(),
                "@authority" => authority.to_ascii_lowercase(),
                "@path" => path.to_owned(),
                "content-digest" => digest.to_owned(),
                "signature-key" => key.to_owned(),
                _ => unreachable!("test covered set"),
            };
            lines.push(format!("\"{component}\": {value}"));
        }
        lines.push(format!("\"@signature-params\": {params_text}"));
        lines.join("\n").into_bytes()
    }

    pub(super) fn post_components() -> [&'static str; 5] {
        [
            "@method",
            "@authority",
            "@path",
            "content-digest",
            "signature-key",
        ]
    }

    pub(super) fn content_digest_value(body: &[u8]) -> String {
        use base64::Engine as _;
        use sha2::Digest as _;
        format!(
            "sha-256=:{}:",
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(body))
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn signed_request(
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
        let base = hand_base(method, authority, path, &key, "", &params_text, components);
        AauthSignedRequest {
            method: method.to_owned(),
            authority: authority.to_ascii_lowercase(),
            path: path.to_owned(),
            signature_key: key,
            signature_input,
            signature: sig(label, &sign(&base)),
            content_digest: None,
        }
    }
}

#[cfg(test)]
mod agent_verify_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::signing_support::*;
    use super::*;
    use qid_core::models::{AuditEvent, User};
    use qid_storage::SqlRepository;
    use qid_storage::prelude::{CiamRepository, RealmRepository, UserRepository};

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

    async fn verify(
        fixture: &Fixture,
        request: &AauthSignedRequest,
        now: u64,
    ) -> Result<qid_core::aauth::AgentEnrollment, AauthVerifyError> {
        verify_agent_request(&fixture.repo, &fixture.realm, ISSUER, request, now).await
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
            content_digest: None,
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
        let enrollment = verify(&fixture, &request, NOW)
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
        let enrollment = verify(&fixture, &request, NOW).await.expect("valid es256");
        assert_eq!(enrollment.agent_id, "aauth:bob@example.com");
    }

    /// P-256 order `n` (mirrors `super::P256_ORDER`) for the malleability test.
    const TEST_P256_ORDER: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ];

    /// Flip an ES256 `r || s` encoding to its `(r, n - s)` malleation.
    fn flip_es256_s(raw: &[u8]) -> Vec<u8> {
        assert_eq!(raw.len(), 64);
        let (r, s) = raw.split_at(32);
        let mut flipped = [0u8; 32];
        let mut borrow: i16 = 0;
        for i in (0..32).rev() {
            let diff = TEST_P256_ORDER[i] as i16 - s[i] as i16 - borrow;
            if diff < 0 {
                flipped[i] = (diff + 256) as u8;
                borrow = 1;
            } else {
                flipped[i] = diff as u8;
                borrow = 0;
            }
        }
        assert_ne!(&flipped, s, "degenerate s (0 or n) cannot be malleated");
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(r);
        out.extend_from_slice(&flipped);
        out
    }

    /// Recover the raw signature bytes from a `sig1=:<base64>:` header value.
    fn raw_of(request: &AauthSignedRequest) -> Vec<u8> {
        use base64::Engine as _;
        let value = &request.signature;
        let encoded = value
            .strip_prefix("sig1=:")
            .and_then(|rest| rest.strip_suffix(':'))
            .expect("test sig shape");
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("test sig decodes")
    }

    #[tokio::test]
    async fn es256_high_s_malleation_shares_replay_key() {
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
        // The genuine low-or-high-S request verifies exactly once.
        verify(&fixture, &request, NOW)
            .await
            .expect("original ES256 accepted once");
        // The `s -> n - s` malleation still verifies cryptographically (the
        // profile accepts both encodings), so re-encode it as the `Signature`
        // header and send it through the real verifier: it must be rejected
        // as a replay, not accepted a second time.
        let raw = raw_of(&request);
        let malleated_raw = flip_es256_s(&raw);
        assert_ne!(raw, malleated_raw);
        // Prove the acceptance-semantics premise independently of the replay
        // layer: the malleated encoding verifies against the same base.
        let params_text =
            request.signature_input[request.signature_input.find('(').unwrap()..].to_owned();
        let base = signature_base(&request, &components().map(str::to_owned), &params_text);
        qid_crypto::jwk::verify_es256_signature(&public_jwk, &base, &malleated_raw)
            .expect("malleated ES256 still verifies");
        let mut malleated = request.clone();
        malleated.signature = sig("sig1", &malleated_raw);
        assert_eq!(
            verify(&fixture, &malleated, NOW).await,
            Err(AauthVerifyError::InvalidSignature),
            "malleated replay rejected"
        );
        // A canonical low-S request on a fresh timestamp still verifies once.
        let fresh = signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            &public_jwk,
            |base| {
                let raw = ec_sign(&private, base);
                let (r, s) = raw.split_at(32);
                if s > super::P256_ORDER_HALF.as_slice() {
                    flip_es256_s(&raw)
                } else {
                    let mut low = Vec::with_capacity(64);
                    low.extend_from_slice(r);
                    low.extend_from_slice(s);
                    low
                }
            },
            "sig1",
            &components(),
            NOW + 1,
            Some("ES256"),
        );
        verify(&fixture, &fresh, NOW + 1)
            .await
            .expect("low-S ES256 accepted once");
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
                verify(&fixture, &tampered, NOW).await,
                Err(AauthVerifyError::InvalidSignature)
            );
            tampered = base_request.clone();
            tampered.method = "POST".into();
            assert_eq!(
                verify(&fixture, &tampered, NOW).await,
                Err(AauthVerifyError::InvalidSignature)
            );
            tampered = base_request.clone();
            tampered.authority = "evil.example.com".into();
            assert_eq!(
                verify(&fixture, &tampered, NOW).await,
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
            verify(&fixture, &request, NOW).await,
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
            verify(&fixture, &stranger, NOW).await,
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
            verify(&fixture, &request, NOW).await,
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
                verify(&fixture, &request, NOW).await,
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
            verify(&fixture, &request, NOW).await.expect("fresh");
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
        verify(&fixture, &request, NOW).await.expect("first");
        assert_eq!(
            verify(&fixture, &request, NOW).await,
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
        verify(&fixture, &other_path, NOW)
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
        verify(&fixture, &again, NOW + 1).await.expect("fresh pair");
    }

    #[tokio::test]
    async fn replay_state_is_shared_across_repository_handles() {
        // Two independent repository handles over one shared SQLite file
        // stand in for two daemon instances on one authority: the replay
        // record written by the first verify must reject the same signature
        // on the second handle.
        let dir = std::env::temp_dir().join(format!("qid_aauth_shared_{}", ulid::Ulid::new()));
        std::fs::create_dir(&dir).expect("isolated shared-store fixture");
        let url = format!("sqlite:{}", dir.join("shared.db").display());
        let first = SqlRepository::connect(&url)
            .await
            .expect("connect first handle");
        first.migrate().await.expect("migrate first handle");
        let second = SqlRepository::connect(&url)
            .await
            .expect("connect second handle");
        second.migrate().await.expect("migrate second handle");
        let realm = qid_core::tenant::RealmId::from("r");
        first
            .create_realm(&"tenant".into(), &"r".into(), "https://r.example.org", None)
            .await
            .expect("realm");
        first
            .create_user(&User {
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
        let (public_jwk, private) = ed_keys();
        first
            .put_aauth_agent_enrollment(
                &qid_core::aauth::AgentEnrollment {
                    realm_id: "r".into(),
                    person_server_issuer: ISSUER.into(),
                    agent_id: "aauth:alice@example.com".into(),
                    user_id: "owner".into(),
                    public_key_jwk: public_jwk.clone(),
                    created_at_epoch_seconds: NOW - 100,
                    expires_at_epoch_seconds: NOW + 3600,
                    revoked_at_epoch_seconds: None,
                },
                &audit("put-shared", "put"),
            )
            .await
            .expect("enroll");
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
        verify_agent_request(&first, &realm, ISSUER, &request, NOW)
            .await
            .expect("first instance accepts");
        assert_eq!(
            verify_agent_request(&second, &realm, ISSUER, &request, NOW).await,
            Err(AauthVerifyError::InvalidSignature),
            "replay via the second instance rejects"
        );
        // The second handle is functional: a distinct request verifies
        // through it.
        let other = signed_request(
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
        verify_agent_request(&second, &realm, ISSUER, &other, NOW)
            .await
            .expect("second instance verifies fresh request");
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
                verify(&fixture, &request, NOW).await,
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
            verify(&fixture, &request, NOW).await,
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
            verify(&fixture, &request, NOW).await,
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
            verify(&fixture, &request, NOW).await,
            Err(AauthVerifyError::UnsupportedAlgorithm)
        );
        assert_eq!(
            AauthVerifyError::UnsupportedAlgorithm.header_value(),
            r#"error="unsupported_algorithm", supported_algorithms=("EdDSA" "ES256")"#
        );
        // Non-hwk schemes never reach algorithm selection.
        request.signature_key = "keyid=rsa-1".into();
        assert_eq!(
            verify(&fixture, &request, NOW).await,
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
            verify(&fixture, &request, NOW).await,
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
            verify(&fixture, &request, NOW).await,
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
            verify(&fixture, &request, NOW).await,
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
                verify(&fixture, &request, NOW).await,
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

#[cfg(test)]
mod person_token_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::signing_support::*;
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use http_body_util::BodyExt as _;
    use qid_core::models::{AuditEvent, Session, User};
    use qid_storage::SqlRepository;
    use qid_storage::prelude::*;
    use tower::ServiceExt as _;

    const REALM: &str = "r";
    const OWNER: &str = "owner";
    const OTHER: &str = "other";
    const AGENT: &str = "aauth:alice@example.com";
    const AGENT_TWO: &str = "aauth:bob@example.com";
    const RESOURCE: &str = "https://api.example.com";
    const COOKIE_NAME: &str = "qid-pt-session";
    const OWNER_SESSION: &str = "sid-owner";
    const OTHER_SESSION: &str = "sid-other";

    struct ConsentFixture {
        state: Arc<SharedState<SqlRepository>>,
        app: axum::Router,
        public_jwk: serde_json::Value,
        private_pem: String,
    }

    fn enrollment_audit(id: &str) -> AuditEvent {
        AuditEvent {
            id: id.into(),
            realm_id: Some(REALM.into()),
            actor: "admin".into(),
            action: "aauth.agent_enrollment.put".into(),
            target_type: "user".into(),
            target_id: OWNER.into(),
            reason: String::new(),
            metadata_json: serde_json::json!({}),
            created_at: qid_core::util::now_seconds(),
            previous_hash: None,
            event_hash: None,
        }
    }

    /// Subject secret bytes backing person-token `sub` derivation in tests.
    /// Kept at 32 bytes (the loader minimum) and shared by every fixture
    /// that exercises issuance, so the expected `sub` is reproducible.
    const SUBJECT_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    async fn fixture() -> ConsentFixture {
        build_fixture(true).await
    }

    async fn fixture_without_secret() -> ConsentFixture {
        build_fixture(false).await
    }

    async fn build_fixture(with_secret: bool) -> ConsentFixture {
        let signer: Arc<dyn qid_core::jwt::Signer> = Arc::new(
            qid_crypto::LocalSigner::from_secret("test", b"test-secret-for-tests"),
        );
        build_fixture_with_signer(with_secret, signer, serde_json::json!({"keys": []})).await
    }

    /// Issuing fixture whose Person Server signer is ES256 with the matching
    /// public JWKS advertised, so the routed end-to-end test can verify the
    /// issued person token externally against `/.well-known/jwks.json` only.
    async fn es256_issuing_fixture() -> ConsentFixture {
        let generated = qid_crypto::jwk::generate_es256("test-ps-es256").expect("ps signing key");
        let signer: Arc<dyn qid_core::jwt::Signer> = Arc::new(
            qid_crypto::LocalSigner::from_ec_pem("test-ps-es256", generated.private_pem.as_bytes())
                .expect("ps signer"),
        );
        let jwks = serde_json::json!({"keys": [serde_json::to_value(&generated.public_jwk).expect("ps jwk")]});
        build_fixture_with_signer(true, signer, jwks).await
    }

    async fn build_fixture_with_signer(
        with_secret: bool,
        signer: Arc<dyn qid_core::jwt::Signer>,
        jwks: serde_json::Value,
    ) -> ConsentFixture {
        let mut config = qid_core::test_helpers::test_config();
        config.realms[0].id = REALM.to_string();
        config.realms[0].protocols.aauth.person_server_issuer = Some(ISSUER.to_string());
        config.realms[0].sessions.browser.cookie_name = COOKIE_NAME.to_string();

        let dir = std::env::temp_dir().join(format!("qid_aauth_consent_{}", ulid::Ulid::new()));
        std::fs::create_dir(&dir).expect("isolated consent fixture");
        if with_secret {
            let secret_path = dir.join("ps-subject.bin");
            std::fs::write(&secret_path, SUBJECT_SECRET).expect("subject secret");
            config.realms[0].protocols.aauth.subject_secret_file =
                Some(secret_path.to_string_lossy().into_owned());
        }
        let repo = SqlRepository::connect(&format!("sqlite:{}", dir.join("c.db").display()))
            .await
            .expect("connect consent fixture");
        repo.migrate().await.expect("migrate consent fixture");
        repo.create_realm(
            &"tenant".into(),
            &REALM.into(),
            "https://id.example.com",
            None,
        )
        .await
        .expect("realm");
        for user in [OWNER, OTHER] {
            repo.create_user(&User {
                id: user.into(),
                realm_id: REALM.into(),
                email: None,
                email_verified: false,
                display_name: None,
                failed_login_attempts: 0,
                locked_until: None,
                org: None,
            })
            .await
            .expect("user");
        }
        let now = qid_core::util::now_seconds();
        for (id, user) in [(OWNER_SESSION, OWNER), (OTHER_SESSION, OTHER)] {
            repo.create_session(&Session {
                id: id.into(),
                realm_id: REALM.into(),
                user_id: user.into(),
                auth_time: now,
                acr: None,
                amr: vec!["pwd".into()],
                idle_expires_at: now + 3600,
                absolute_expires_at: now + 3600,
                revoked: false,
                created_at: now,
                cnf: None,
            })
            .await
            .expect("session");
        }
        let (public_jwk, private_pem) = ed_keys();
        repo.put_aauth_agent_enrollment(
            &qid_core::aauth::AgentEnrollment {
                realm_id: REALM.into(),
                person_server_issuer: ISSUER.into(),
                agent_id: AGENT.into(),
                user_id: OWNER.into(),
                public_key_jwk: public_jwk.clone(),
                created_at_epoch_seconds: now - 3600,
                expires_at_epoch_seconds: now + 3600,
                revoked_at_epoch_seconds: None,
            },
            &enrollment_audit("enroll"),
        )
        .await
        .expect("enroll");
        let repo = Arc::new(repo);
        let state = Arc::new(
            SharedState::new(config, Arc::clone(&repo), signer, jwks).expect("shared state"),
        );
        let app = routes::<SqlRepository>().with_state(Arc::clone(&state));
        ConsentFixture {
            state,
            app,
            public_jwk,
            private_pem,
        }
    }

    async fn enroll_second_agent(fixture: &ConsentFixture) -> (serde_json::Value, String) {
        let (public_jwk, private_pem) = ed_keys();
        let now = qid_core::util::now_seconds();
        fixture
            .state
            .repo
            .put_aauth_agent_enrollment(
                &qid_core::aauth::AgentEnrollment {
                    realm_id: REALM.into(),
                    person_server_issuer: ISSUER.into(),
                    agent_id: AGENT_TWO.into(),
                    user_id: OWNER.into(),
                    public_key_jwk: public_jwk.clone(),
                    created_at_epoch_seconds: now - 3600,
                    expires_at_epoch_seconds: now + 3600,
                    revoked_at_epoch_seconds: None,
                },
                &enrollment_audit("enroll-two"),
            )
            .await
            .expect("enroll second agent");
        (public_jwk, private_pem)
    }

    fn signed_headers(
        method: &str,
        path: &str,
        public_jwk: &serde_json::Value,
        private_pem: &str,
        created: u64,
        label: &str,
    ) -> HeaderMap {
        let signed = signed_request(
            method,
            "ps.example.com",
            path,
            public_jwk,
            |base| ed_sign(private_pem, base),
            label,
            &components(),
            created,
            Some("EdDSA"),
        );
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers.insert(
            "signature-key",
            signed.signature_key.parse().expect("signature-key"),
        );
        headers.insert(
            "signature-input",
            signed.signature_input.parse().expect("signature-input"),
        );
        headers.insert("signature", signed.signature.parse().expect("signature"));
        headers
    }

    fn signed_post_headers(
        public_jwk: &serde_json::Value,
        private_pem: &str,
        created: u64,
        label: &str,
        body: &serde_json::Value,
    ) -> HeaderMap {
        let body_bytes = serde_json::to_vec(body).expect("json body");
        let digest = content_digest_value(&body_bytes);
        let key = hwk(public_jwk);
        let comps = post_components();
        let signature_input = input(label, &comps, created, Some("EdDSA"));
        let params_text = signature_input[signature_input.find('(').unwrap()..].to_owned();
        let base = hand_base(
            "POST",
            "ps.example.com",
            PERSON_TOKEN_PATH,
            &key,
            &digest,
            &params_text,
            &comps,
        );
        let signature = sig(label, &ed_sign(private_pem, &base));
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers.insert("signature-key", key.parse().expect("signature-key"));
        headers.insert(
            "signature-input",
            signature_input.parse().expect("signature-input"),
        );
        headers.insert("signature", signature.parse().expect("signature"));
        headers.insert("content-digest", digest.parse().expect("content-digest"));
        headers
    }

    fn with_session(mut headers: HeaderMap, session_id: &str) -> HeaderMap {
        headers.insert(
            "cookie",
            format!("{COOKIE_NAME}={session_id}")
                .parse()
                .expect("cookie"),
        );
        headers
    }

    async fn send(
        app: axum::Router,
        method: Method,
        uri: &str,
        headers: HeaderMap,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, HeaderMap, serde_json::Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in &headers {
            builder = builder.header(name, value);
        }
        let request = builder
            .body(body.map_or_else(Body::empty, |json| {
                Body::from(serde_json::to_vec(&json).expect("json body"))
            }))
            .expect("request");
        let response = app.oneshot(request).await.expect("response");
        let status = response.status();
        let response_headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json response")
        };
        (status, response_headers, json)
    }

    async fn send_raw(
        app: axum::Router,
        method: Method,
        uri: &str,
        headers: HeaderMap,
        bytes: Vec<u8>,
    ) -> (StatusCode, HeaderMap, serde_json::Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in &headers {
            builder = builder.header(name, value);
        }
        let request = builder.body(Body::from(bytes)).expect("request");
        let response = app.oneshot(request).await.expect("response");
        let status = response.status();
        let response_headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json response")
        };
        (status, response_headers, json)
    }

    fn requirement_code(headers: &HeaderMap) -> String {
        let value = headers
            .get("aauth-requirement")
            .expect("aauth-requirement")
            .to_str()
            .expect("ascii");
        let start = value.find("code=\"").expect("code param") + 6;
        let rest = &value[start..];
        let end = rest.find('"').expect("code end");
        rest[..end].to_owned()
    }

    fn pending_location_id(headers: &HeaderMap) -> String {
        headers
            .get("location")
            .expect("location")
            .to_str()
            .expect("ascii")
            .strip_prefix("/person-token/pending/")
            .expect("pending location")
            .to_owned()
    }

    async fn open_interaction(
        fixture: &ConsentFixture,
        created: u64,
        label: &str,
        body: serde_json::Value,
    ) -> (String, String) {
        let headers = signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            created,
            label,
            &body,
        );
        let (status, headers, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        assert_eq!(
            headers
                .get("retry-after")
                .expect("retry")
                .to_str()
                .expect("ascii"),
            "5"
        );
        (pending_location_id(&headers), requirement_code(&headers))
    }

    fn realm_id() -> qid_core::tenant::RealmId {
        qid_core::tenant::RealmId::from(REALM)
    }

    /// Approve the interaction behind `code` as the bound owner session.
    async fn approve_code(fixture: &ConsentFixture, code: &str) -> serde_json::Value {
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host, OWNER_SESSION),
            Some(serde_json::json!({ "code": code, "decision": "approve" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["status"], "approved");
        json
    }

    /// Check a person-token issuance response end to end: `200` JSON shape,
    /// `no-store`, exact JWT claim set, directed `sub`, bound `cnf.jwk`,
    /// the 1h/enrollment/grant expiry bound, and a valid test-signer
    /// signature. The HS256 fixture signer verifies directly.
    fn assert_person_token(
        fixture: &ConsentFixture,
        json: &serde_json::Value,
        grant: &qid_core::aauth::PersonTokenConsentGrant,
        enrollment_expires_at: u64,
    ) {
        let token = json
            .get("person_token")
            .and_then(|value| value.as_str())
            .expect("person_token");
        let expires_in = json
            .get("expires_in")
            .and_then(|value| value.as_u64())
            .expect("expires_in");
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "compact JWT");
        let header = qid_core::jwt::decode_jwt_json_part(parts[0]).expect("header JSON");
        assert_eq!(
            header.get("typ").and_then(|value| value.as_str()),
            Some("aa-person+jwt")
        );
        let alg = header
            .get("alg")
            .and_then(|value| value.as_str())
            .expect("alg");
        assert_ne!(alg, "none");
        let payload = qid_core::jwt::decode_jwt_json_part(parts[1]).expect("payload JSON");
        let object = payload.as_object().expect("payload object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["aud", "cnf", "dwk", "exp", "iat", "iss", "jti", "sub"],
            "no scope/account or extra authority claims, got {payload}"
        );
        assert_eq!(
            payload.get("iss").and_then(|value| value.as_str()),
            Some(ISSUER)
        );
        assert_eq!(
            payload.get("dwk").and_then(|value| value.as_str()),
            Some("aauth-person.json")
        );
        assert_eq!(
            payload.get("aud").and_then(|value| value.as_str()),
            Some(RESOURCE)
        );
        let expected_sub =
            qid_core::aauth::pairwise_subject_for_issuer(SUBJECT_SECRET, ISSUER, OWNER, RESOURCE)
                .expect("directed sub");
        assert_eq!(
            payload.get("sub").and_then(|value| value.as_str()),
            Some(expected_sub.as_str())
        );
        assert_eq!(
            payload.get("cnf"),
            Some(&serde_json::json!({ "jwk": fixture.public_jwk }))
        );
        assert!(
            payload["cnf"]["jwk"]
                .as_object()
                .is_some_and(|jwk| !jwk.contains_key("d")),
            "no private JWK member, got {}",
            payload["cnf"]
        );
        assert!(
            payload
                .get("jti")
                .and_then(|value| value.as_str())
                .is_some()
        );
        let iat = payload
            .get("iat")
            .and_then(|value| value.as_u64())
            .expect("iat");
        let exp = payload
            .get("exp")
            .and_then(|value| value.as_u64())
            .expect("exp");
        assert!(exp <= iat + 3600, "token lives at most one hour");
        assert_eq!(
            exp,
            iat.saturating_add(3600)
                .min(enrollment_expires_at)
                .min(grant.expires_at),
            "token never outlives the enrollment or the grant"
        );
        assert_eq!(expires_in, exp - iat);
        let decoded = fixture
            .state
            .signer
            .decode_signature_only(token)
            .expect("test signer verifies the token");
        assert_eq!(decoded.claims.sub.as_deref(), Some(expected_sub.as_str()));
        assert_eq!(decoded.claims.iss.as_deref(), Some(ISSUER));
    }

    /// Re-enroll the fixture agent key with a new expiry (same agent, user
    /// and JWK), so issuance bounds can be probed without touching the
    /// already-recorded grant.
    async fn reenroll_with_expiry(fixture: &ConsentFixture, expires_at: u64) {
        let stored = fixture
            .state
            .repo
            .aauth_agent_enrollment_by_thumbprint(
                &realm_id(),
                ISSUER,
                &qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint"),
            )
            .await
            .expect("enrollment lookup")
            .expect("enrollment");
        fixture
            .state
            .repo
            .put_aauth_agent_enrollment(
                &qid_core::aauth::AgentEnrollment {
                    expires_at_epoch_seconds: expires_at,
                    ..stored
                },
                &enrollment_audit(&format!("reenroll-{expires_at}")),
            )
            .await
            .expect("re-enroll");
    }

    /// Open an interaction, approve it, and return the recorded grant.
    async fn approve_fixture_grant(
        fixture: &ConsentFixture,
        now: u64,
        label: &str,
    ) -> qid_core::aauth::PersonTokenConsentGrant {
        let (_, code) = open_interaction(
            fixture,
            now,
            label,
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction"],
            }),
        )
        .await;
        approve_code(fixture, &code).await;
        let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
        fixture
            .state
            .repo
            .aauth_person_token_consent_grant(
                &realm_id(),
                ISSUER,
                AGENT,
                &thumbprint,
                OWNER,
                RESOURCE,
                now + 1,
            )
            .await
            .expect("grant lookup")
            .expect("active grant")
    }

    /// Signed active-grant `POST /person-token`. The caller supplies
    /// `created`: it must differ from the interaction-opening request's
    /// `created` (the signature label itself is not part of the signed
    /// base, so the same body and `created` would replay).
    async fn post_with_grant(
        fixture: &ConsentFixture,
        created: u64,
        label: &str,
    ) -> (StatusCode, HeaderMap, serde_json::Value) {
        let body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            signed_post_headers(
                &fixture.public_jwk,
                &fixture.private_pem,
                created,
                label,
                &body,
            ),
            Some(body),
        )
        .await
    }

    #[tokio::test]
    async fn signed_post_without_grant_opens_interaction() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (id, code) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction"],
                "justification": "demo",
            }),
        )
        .await;
        let stored = fixture
            .state
            .repo
            .aauth_person_token_interaction_by_id(&realm_id(), ISSUER, &id)
            .await
            .expect("lookup")
            .expect("stored interaction");
        assert_eq!(stored.agent_id, AGENT);
        assert_eq!(stored.user_id, OWNER);
        assert_eq!(stored.resource, RESOURCE);
        // The stored hash must never equal the raw code in either form.
        assert_ne!(stored.code_hash, code);
        assert_ne!(stored.code_hash, code.replace('-', ""));
        assert_eq!(stored.expires_at - stored.created_at, 600);
    }

    #[tokio::test]
    async fn failed_body_digest_does_not_consume_replay() {
        // Wrong-body capture with valid headers must be rejected on the
        // digest check without recording the replay entry, so the genuine
        // request with the same headers still verifies once and only its
        // immediate repeat is rejected as a replay.
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        let body_bytes = serde_json::to_vec(&body).expect("json body");
        let headers = signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            now,
            "digest-defer",
            &body,
        );
        let wrong = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
            "justification": "wrong-body",
        });
        let wrong_bytes = serde_json::to_vec(&wrong).expect("json body");
        let (status, _, json) = send_raw(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers.clone(),
            wrong_bytes,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(json["error"], "invalid_signature");
        // Genuine body with the same captured headers is accepted (a pending
        // interaction is opened) because the failed attempt consumed nothing.
        let (status, _, json) = send_raw(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers.clone(),
            body_bytes.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{json}");
        // Immediate repeat of the genuine request replays.
        let (status, _, json) = send_raw(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            body_bytes,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(json["error"], "invalid_signature");
    }

    #[tokio::test]
    async fn interaction_lookup_needs_session_and_binding() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (_, code) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction"],
            }),
        )
        .await;
        let uri = format!("{PERSON_TOKEN_INTERACTION_PATH}?code={code}");
        // Unknown host never reaches the session check.
        let bare = HeaderMap::new();
        let (status, _, json) = send(fixture.app.clone(), Method::GET, &uri, bare, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");

        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let (status, _, json) =
            send(fixture.app.clone(), Method::GET, &uri, host.clone(), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");

        // Wrong user.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            &uri,
            with_session(host.clone(), OTHER_SESSION),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{json}");
        assert_eq!(json["error"], "invalid_code");

        // Bound session, with separator/case folding.
        let folded = code.replace('-', " ").to_lowercase();
        let folded_uri = format!(
            "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
            folded.replace(' ', "%20")
        );
        let (status, headers, json) = send(
            fixture.app.clone(),
            Method::GET,
            &folded_uri,
            with_session(host, OWNER_SESSION),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["status"], "pending");
        assert_eq!(json["agent_id"], AGENT);
        assert_eq!(json["resource"], RESOURCE);
        assert!(
            json.get("interaction_id")
                .and_then(|v| v.as_str())
                .is_some()
        );
        assert!(json.get("code_hash").is_none());
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
    }

    #[tokio::test]
    async fn deny_flow_polls_denied_and_rejects_reuse() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (id, code) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction"],
            }),
        )
        .await;
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        // A mismatched session cannot decide.
        let (status, _, _) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host.clone(), OTHER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Deny as the bound user.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host.clone(), OWNER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "deny"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["status"], "denied");

        // The agent poll observes the denial.
        let poll = format!("/person-token/pending/{id}");
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            &poll,
            signed_headers(
                "GET",
                &poll,
                &fixture.public_jwk,
                &fixture.private_pem,
                now + 1,
                "poll",
            ),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        assert_eq!(json["error"], "denied");
        assert_eq!(json["status"], "denied");

        // Reusing the code is gone.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host, OWNER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{json}");
        assert_eq!(json["error"], "invalid_code");
    }

    #[tokio::test]
    async fn approve_flow_grants_consent_and_issues_person_token() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (id, code) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction", "token"],
            }),
        )
        .await;
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host.clone(), OWNER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["status"], "approved");
        assert!(
            json.get("grant_expires_at")
                .and_then(|v| v.as_u64())
                .is_some()
        );

        let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
        let grant = fixture
            .state
            .repo
            .aauth_person_token_consent_grant(
                &realm_id(),
                ISSUER,
                AGENT,
                &thumbprint,
                OWNER,
                RESOURCE,
                now + 2,
            )
            .await
            .expect("grant lookup")
            .expect("active grant");
        assert!(grant.is_active_at(now + 2));

        // The agent poll observes approval without any token.
        let poll = format!("/person-token/pending/{id}");
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            &poll,
            signed_headers(
                "GET",
                &poll,
                &fixture.public_jwk,
                &fixture.private_pem,
                now + 3,
                "poll",
            ),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["status"], "approved");
        assert!(json.get("token").is_none());

        // The owner's own grants list the consent.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            PERSON_TOKEN_CONSENTS_PATH,
            with_session(host.clone(), OWNER_SESSION),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let consents = json["consents"].as_array().expect("consents");
        assert_eq!(consents.len(), 1);
        assert_eq!(consents[0]["agent_id"], AGENT);
        assert_eq!(consents[0]["active"], true);

        // With an active grant the agent is issued a person token, not a new
        // interaction.
        let again_body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        let (status, headers, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            signed_post_headers(
                &fixture.public_jwk,
                &fixture.private_pem,
                now + 4,
                "again",
                &again_body,
            ),
            Some(again_body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        assert_person_token(
            &fixture,
            &json,
            &grant,
            fixture
                .state
                .repo
                .aauth_agent_enrollment_by_thumbprint(&realm_id(), ISSUER, &thumbprint)
                .await
                .expect("enrollment lookup")
                .expect("enrollment")
                .expires_at_epoch_seconds,
        );

        // Reusing the code is gone.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host, OWNER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{json}");
    }

    #[tokio::test]
    async fn post_validates_body_host_and_signature() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let sign = |label: &str, created: u64, body: serde_json::Value| {
            let headers = signed_post_headers(
                &fixture.public_jwk,
                &fixture.private_pem,
                created,
                label,
                &body,
            );
            send(
                fixture.app.clone(),
                Method::POST,
                PERSON_TOKEN_PATH,
                headers,
                Some(body),
            )
        };

        // Unknown host.
        let mut foreign = signed_headers(
            "POST",
            PERSON_TOKEN_PATH,
            &fixture.public_jwk,
            &fixture.private_pem,
            now,
            "foreign",
        );
        foreign.insert("host", HeaderValue::from_static("other.example.com"));
        let (status, _, _) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            foreign,
            Some(serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"]})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Unsigned.
        let mut bare = HeaderMap::new();
        bare.insert("host", HeaderValue::from_static("ps.example.com"));
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            bare,
            Some(serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"]})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");

        // Missing capabilities and capabilities without interaction.
        for (index, (label, body)) in [
            ("no-caps", serde_json::json!({"resource": RESOURCE})),
            (
                "other-caps",
                serde_json::json!({"resource": RESOURCE, "capabilities": ["token"]}),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            // Distinct `created` values: identical signatures would replay.
            let (status, _, json) = sign(label, now + 10 + index as u64, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
            assert_eq!(json["error"], "user_unreachable");
        }

        // Invalid resource and malformed bodies.
        for (index, (label, body)) in [
            ("bad-origin", serde_json::json!({"resource": "not-an-origin", "capabilities": ["interaction"]})),
            ("http-origin", serde_json::json!({"resource": "http://api.example.com", "capabilities": ["interaction"]})),
            ("unknown-field", serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"], "extra": 1})),
            ("subagent", serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"], "subagent_token": "x"})),
            ("bad-caps", serde_json::json!({"resource": RESOURCE, "capabilities": "interaction"})),
        ]
        .into_iter()
        .enumerate()
        {
            let (status, _, json) = sign(label, now + 20 + index as u64, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
            assert_eq!(json["error"], "invalid_request");
        }

        // Bad decision shape and unknown code on the decision endpoint.
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host.clone(), OWNER_SESSION),
            Some(serde_json::json!({"code": "XXXX-XXXX-XXXX-XXXX", "decision": "maybe"})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host, OWNER_SESSION),
            Some(serde_json::json!({"code": "XXXX-XXXX-XXXX-XXXX", "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::GONE, "{json}");
        assert_eq!(json["error"], "invalid_code");
    }

    #[tokio::test]
    async fn expired_interaction_reports_expired() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (grouped, normalized) = generate_interaction_code();
        let _ = grouped;
        let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
        fixture
            .state
            .repo
            .put_aauth_person_token_interaction(&qid_core::aauth::PersonTokenInteraction {
                id: ulid::Ulid::new().to_string(),
                code_hash: interaction_code_hash(&normalized),
                realm_id: REALM.into(),
                person_server_issuer: ISSUER.into(),
                agent_id: AGENT.into(),
                agent_key_thumbprint: thumbprint,
                user_id: OWNER.into(),
                resource: "https://expired.example.com".into(),
                status: qid_core::aauth::PersonTokenInteractionStatus::Pending,
                created_at: now - 700,
                expires_at: now - 100,
                decided_at: None,
            })
            .await
            .expect("store expired interaction");
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let uri = format!(
            "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
            grouped.replace('-', "%2D")
        );
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            &uri,
            with_session(host.clone(), OWNER_SESSION),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{json}");
        assert_eq!(json["error"], "expired");

        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host, OWNER_SESSION),
            Some(serde_json::json!({"code": grouped, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert_eq!(json["error"], "interaction_unavailable");
    }

    #[tokio::test]
    async fn revoke_own_consent_then_agent_gets_new_interaction() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (_, code) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction"],
            }),
        )
        .await;
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let (status, _, _) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host.clone(), OWNER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
        let revoke = serde_json::json!({
            "agent_id": AGENT,
            "agent_key_thumbprint": thumbprint,
            "resource": RESOURCE,
        });
        // Unknown grant.
        let (status, _, _) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_CONSENT_REVOKE_PATH,
            with_session(host.clone(), OTHER_SESSION),
            Some(serde_json::json!({
                "agent_id": AGENT,
                "agent_key_thumbprint": thumbprint,
                "resource": RESOURCE,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_CONSENT_REVOKE_PATH,
            with_session(host.clone(), OWNER_SESSION),
            Some(revoke),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["revoked"], true);

        // The revoked grant no longer blocks the agent: a new interaction opens.
        let reopen_body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        let (status, headers, _) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            signed_post_headers(
                &fixture.public_jwk,
                &fixture.private_pem,
                now + 5,
                "reopen",
                &reopen_body,
            ),
            Some(reopen_body),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(headers.get("aauth-requirement").is_some());
    }

    #[tokio::test]
    async fn tampered_body_after_signing_is_rejected_without_effect() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let signed_body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        let headers = signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            now,
            "tampered",
            &signed_body,
        );
        // Same headers (digest of the signed body) but altered bytes on the wire.
        let tampered = serde_json::json!({
            "resource": "https://evil.example.com",
            "capabilities": ["interaction"],
        });
        let (status, response_headers, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            Some(tampered),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(json["error"], "invalid_signature");
        assert!(response_headers.get("location").is_none());
        assert!(response_headers.get("aauth-requirement").is_none());
        // No grant was created for either resource.
        let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
        for resource in [RESOURCE, "https://evil.example.com"] {
            let grant = fixture
                .state
                .repo
                .aauth_person_token_consent_grant(
                    &realm_id(),
                    ISSUER,
                    AGENT,
                    &thumbprint,
                    OWNER,
                    resource,
                    now + 1,
                )
                .await
                .expect("grant lookup");
            assert!(grant.is_none(), "{resource}");
        }
    }

    #[tokio::test]
    async fn missing_digest_header_or_component_is_rejected() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        // No digest header and a four-component signature: the POST verifier
        // fails before parsing or storing.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            signed_headers(
                "POST",
                PERSON_TOKEN_PATH,
                &fixture.public_jwk,
                &fixture.private_pem,
                now,
                "no-digest",
            ),
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(json["error"], "invalid_request");

        // A second missing-header attempt with a fresh label keeps the replay
        // guard out of the way; the header-present-but-uncovered shape is
        // covered by `uncovered_digest_header_is_rejected`.
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            signed_headers(
                "POST",
                PERSON_TOKEN_PATH,
                &fixture.public_jwk,
                &fixture.private_pem,
                now + 1,
                "no-digest-component",
            ),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn uncovered_digest_header_is_rejected() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let body = serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        });
        // Digest header is present but the four-component signature does not
        // cover it: the component set is wrong.
        let mut headers = signed_headers(
            "POST",
            PERSON_TOKEN_PATH,
            &fixture.public_jwk,
            &fixture.private_pem,
            now,
            "uncovered",
        );
        let digest = content_digest_value(&serde_json::to_vec(&body).expect("json body"));
        headers.insert("content-digest", digest.parse().expect("content-digest"));
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
        assert_eq!(json["error"], "invalid_input");
    }

    #[tokio::test]
    async fn duplicate_body_members_stay_rejected() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let raw = format!(
            "{{\"resource\":\"{RESOURCE}\",\"resource\":\"https://evil.example.com\",\"capabilities\":[\"interaction\"]}}"
        )
        .into_bytes();
        let digest = content_digest_value(&raw);
        let key = hwk(&fixture.public_jwk);
        let comps = post_components();
        let signature_input = input("dup", &comps, now, Some("EdDSA"));
        let params_text = signature_input[signature_input.find('(').unwrap()..].to_owned();
        let base = hand_base(
            "POST",
            "ps.example.com",
            PERSON_TOKEN_PATH,
            &key,
            &digest,
            &params_text,
            &comps,
        );
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers.insert("signature-key", key.parse().expect("signature-key"));
        headers.insert(
            "signature-input",
            signature_input.parse().expect("signature-input"),
        );
        headers.insert(
            "signature",
            sig("dup", &ed_sign(&fixture.private_pem, &base))
                .parse()
                .expect("signature"),
        );
        headers.insert("content-digest", digest.parse().expect("content-digest"));
        let (status, _, json) = send_raw(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            raw,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["error"], "invalid_request");
    }

    #[tokio::test]
    async fn active_grant_issuance_is_bounded_by_enrollment_expiry() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let grant = approve_fixture_grant(&fixture, now, "bound-enrollment").await;
        // Shorten the enrollment below the grant expiry: the token must stop
        // at the enrollment, not the grant.
        let short = qid_core::util::now_seconds() + 900;
        assert!(
            short < grant.expires_at,
            "fixture must allow the enrollment bound"
        );
        reenroll_with_expiry(&fixture, short).await;
        let (status, headers, json) = post_with_grant(&fixture, now + 5, "issue").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        assert_person_token(&fixture, &json, &grant, short);
    }

    #[tokio::test]
    async fn active_grant_issuance_is_bounded_by_grant_expiry() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let grant = approve_fixture_grant(&fixture, now, "bound-grant").await;
        // Extend the enrollment past the grant expiry: the token must stop
        // at the grant, not the enrollment.
        let long = qid_core::util::now_seconds() + 7200;
        assert!(
            grant.expires_at < long,
            "fixture must allow the grant bound"
        );
        reenroll_with_expiry(&fixture, long).await;
        let (status, headers, json) = post_with_grant(&fixture, now + 5, "issue").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        assert_person_token(&fixture, &json, &grant, long);
    }

    #[tokio::test]
    async fn issuance_without_subject_secret_is_unsupported_and_hidden() {
        let fixture = fixture_without_secret().await;
        let now = qid_core::util::now_seconds();
        let grant = approve_fixture_grant(&fixture, now, "no-secret").await;
        assert!(grant.is_active_at(now + 1));
        // Discovery omits the endpoint when no subject secret is configured.
        let host = {
            let mut headers = HeaderMap::new();
            headers.insert("host", HeaderValue::from_static("ps.example.com"));
            headers
        };
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            PERSON_SERVER_METADATA_PATH,
            host.clone(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["issuer"], ISSUER);
        assert_eq!(
            json["jwks_uri"],
            format!("{ISSUER}{PERSON_SERVER_JWKS_PATH}")
        );
        assert!(
            json.get("person_token_endpoint").is_none(),
            "endpoint must stay hidden without a subject secret, got {json}"
        );
        // The active grant then fails closed instead of issuing.
        let (status, _, json) = post_with_grant(&fixture, now + 5, "issue").await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{json}");
        assert_eq!(json["error"], "unsupported");
        assert!(json.get("person_token").is_none());
    }

    #[tokio::test]
    async fn metadata_advertises_person_token_endpoint_when_operational() {
        let fixture = fixture().await;
        let mut host = HeaderMap::new();
        host.insert("host", HeaderValue::from_static("ps.example.com"));
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            PERSON_SERVER_METADATA_PATH,
            host,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["issuer"], ISSUER);
        assert_eq!(
            json["jwks_uri"],
            format!("{ISSUER}{PERSON_SERVER_JWKS_PATH}")
        );
        assert_eq!(
            json["person_token_endpoint"],
            format!("{ISSUER}{PERSON_TOKEN_PATH}")
        );
    }

    #[tokio::test]
    async fn end_to_end_token_verifies_externally_against_advertised_jwks() {
        use jsonwebtoken::{Algorithm, DecodingKey, Validation};

        // ES256 issuing fixture: the resource side sees only the advertised
        // JWKS, never the signer itself.
        let fixture = es256_issuing_fixture().await;
        let now = qid_core::util::now_seconds();

        // Routed enroll(seed)->signed POST 202: the fixture enrolls the agent,
        // so the signed request opens a consent interaction.
        let (id, code) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction", "token"],
            }),
        )
        .await;

        // Browser approve, then the signed agent poll observes the approval.
        approve_code(&fixture, &code).await;
        let poll = format!("/person-token/pending/{id}");
        let (status, _, poll_json) = send(
            fixture.app.clone(),
            Method::GET,
            &poll,
            signed_headers(
                "GET",
                &poll,
                &fixture.public_jwk,
                &fixture.private_pem,
                now + 3,
                "poll",
            ),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{poll_json}");
        assert_eq!(poll_json["status"], "approved");

        // Routed metadata advertises the person-token endpoint while the
        // fixture is operational (subject secret plus a real signer).
        let mut host = HeaderMap::new();
        host.insert("host", HeaderValue::from_static("ps.example.com"));
        let (status, _, metadata) = send(
            fixture.app.clone(),
            Method::GET,
            PERSON_SERVER_METADATA_PATH,
            host.clone(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{metadata}");
        assert_eq!(
            metadata["person_token_endpoint"],
            format!("{ISSUER}{PERSON_TOKEN_PATH}")
        );

        // Signed POST again with the now-active grant: 200 with the token.
        let (status, headers, json) = post_with_grant(&fixture, now + 4, "again").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        let token = json
            .get("person_token")
            .and_then(|value| value.as_str())
            .expect("person_token");
        let expires_in = json
            .get("expires_in")
            .and_then(|value| value.as_u64())
            .expect("expires_in");

        // External resource-side verification uses only the advertised JWKS
        // fetched through the router on the Person Server host.
        let (status, _, advertised_jwks) = send(
            fixture.app.clone(),
            Method::GET,
            PERSON_SERVER_JWKS_PATH,
            host,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{advertised_jwks}");
        let keys = advertised_jwks
            .get("keys")
            .and_then(|value| value.as_array())
            .expect("jwks keys");

        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "compact JWT");
        let header = qid_core::jwt::decode_jwt_json_part(parts[0]).expect("header JSON");
        assert_eq!(
            header.get("typ").and_then(|value| value.as_str()),
            Some("aa-person+jwt")
        );
        assert_eq!(
            header.get("alg").and_then(|value| value.as_str()),
            Some("ES256")
        );
        let kid = header
            .get("kid")
            .and_then(|value| value.as_str())
            .expect("kid");
        let signing_key = keys
            .iter()
            .find(|key| key.get("kid").and_then(|value| value.as_str()) == Some(kid))
            .expect("advertised signing key");
        let decoding = DecodingKey::from_ec_components(
            signing_key
                .get("x")
                .and_then(|value| value.as_str())
                .expect("x"),
            signing_key
                .get("y")
                .and_then(|value| value.as_str())
                .expect("y"),
        )
        .expect("advertised EC key");
        let mut validation = Validation::new(Algorithm::ES256);
        validation.set_audience(&[RESOURCE]);
        validation.set_issuer(&[ISSUER]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        let verified = jsonwebtoken::decode::<serde_json::Value>(token, &decoding, &validation)
            .expect("external signature verification");
        let claims = verified.claims.as_object().expect("claims object");
        let mut names: Vec<&str> = claims.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["aud", "cnf", "dwk", "exp", "iat", "iss", "jti", "sub"],
            "no scope/account or extra authority claims, got {}",
            verified.claims
        );
        assert_eq!(
            claims.get("iss").and_then(|value| value.as_str()),
            Some(ISSUER)
        );
        assert_eq!(
            claims.get("aud").and_then(|value| value.as_str()),
            Some(RESOURCE)
        );
        let expected_sub =
            qid_core::aauth::pairwise_subject_for_issuer(SUBJECT_SECRET, ISSUER, OWNER, RESOURCE)
                .expect("directed sub");
        assert_eq!(
            claims.get("sub").and_then(|value| value.as_str()),
            Some(expected_sub.as_str())
        );
        assert_eq!(
            claims.get("dwk").and_then(|value| value.as_str()),
            Some("aauth-person.json")
        );
        let enrolled_thumbprint =
            qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("enrolled thumbprint");
        assert_eq!(
            qid_core::aauth::jwk_thumbprint(&claims["cnf"]["jwk"]),
            Some(enrolled_thumbprint)
        );
        let iat = claims
            .get("iat")
            .and_then(|value| value.as_u64())
            .expect("iat");
        let exp = claims
            .get("exp")
            .and_then(|value| value.as_u64())
            .expect("exp");
        assert!(exp > now, "token must not already be expired");
        assert!(exp <= iat + 3600, "token lives at most one hour");
        assert_eq!(expires_in, exp - iat);

        // Negatives: a tampered signature fails, and the token does not
        // validate for a different resource audience.
        let mut tampered = token.to_owned();
        let last = tampered.pop().expect("signature");
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(
            jsonwebtoken::decode::<serde_json::Value>(&tampered, &decoding, &validation).is_err(),
            "tampered signature must not verify"
        );
        let mut wrong_audience = Validation::new(Algorithm::ES256);
        wrong_audience.set_audience(&["https://other.example.com"]);
        wrong_audience.set_issuer(&[ISSUER]);
        assert!(
            jsonwebtoken::decode::<serde_json::Value>(token, &decoding, &wrong_audience).is_err(),
            "wrong audience must not validate"
        );
    }

    #[tokio::test]
    async fn wrong_agent_poll_is_not_found() {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let (id, _) = open_interaction(
            &fixture,
            now,
            "open",
            serde_json::json!({
                "resource": RESOURCE,
                "capabilities": ["interaction"],
            }),
        )
        .await;
        let (other_jwk, other_private) = enroll_second_agent(&fixture).await;
        let poll = format!("/person-token/pending/{id}");
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::GET,
            &poll,
            signed_headers("GET", &poll, &other_jwk, &other_private, now + 1, "poll"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
    }
}
