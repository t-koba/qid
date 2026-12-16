use axum::body::Bytes;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header::HOST};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use qid_core::error::{QidError, QidResult};
use qid_crypto::jwk::{ParsedHttpSignaturePublicKey, parse_http_message_signature_public_key};

pub(super) use axum::body::Body;
pub(super) use base64::Engine;
pub(super) use qid_core::config::CONTENT_DIGEST_MAX_BODY_BYTES;

use crate::sole_header_value;

use super::matches_path_template;

/// RFC 9421-inspired ingress subset (not FAPI 2.0 Message Signing). When wired
/// in, the middleware validates the `Signature` and `Signature-Input`
/// headers on every incoming request and rejects unsigned or
/// inappropriately-signed traffic with `401 Unauthorized`.
#[derive(Debug, Clone)]
pub struct HttpMessageSignatureConfig {
    /// HMAC-SHA256 secret used when no key set is configured.
    pub shared_secret: Vec<u8>,
    /// Optional RFC 9421 keyid bound to this shared secret.
    pub key_id: Option<String>,
    /// HMAC secrets or Ed25519/P-256 public keys selected by RFC 9421 keyid.
    pub keys: Vec<HttpMessageSignatureKey>,
    /// Maximum age, in seconds, between `created` and the local clock.
    /// Requests outside the window are rejected.
    pub max_age_seconds: u64,
    /// When `true`, the middleware enforces the mandatory covered
    /// components: `@authority`, `@method`, `@path`, `content-digest`.
    pub require_content_digest: bool,
    /// Global cap applied to the signed-ingress content-digest read+hash.
    /// Defaults to `CONTENT_DIGEST_MAX_BODY_BYTES`.
    pub max_body_bytes: usize,
    /// Per-route body budgets applied before the signed-ingress
    /// content-digest read+hash. The first entry whose `path_template`
    /// matches the request path wins; other routes use `max_body_bytes`.
    pub route_max_body_bytes: Vec<HttpMessageSignatureRouteBodyLimit>,
}

impl HttpMessageSignatureConfig {
    /// Production signed-ingress assembly for a server configuration:
    /// the daemon's `http_message_signatures` settings mapped onto the
    /// middleware config, the global content-digest cap, and the DCR
    /// request-byte budget as per-route overrides for both DCR paths.
    /// `qidd` builds its layer through this constructor so the wiring a
    /// deployment runs and the wiring tests exercise cannot drift.
    pub fn for_server_config(server: &qid_core::config::ServerConfig) -> QidResult<Self> {
        let sig = &server.http_message_signatures;
        Ok(Self {
            shared_secret: sig.shared_secret.clone().unwrap_or_default().into_bytes(),
            key_id: sig.key_id.clone(),
            keys: sig
                .keys
                .iter()
                .map(|key| {
                    let public_key = key.public_key_jwk.as_deref().map(|json| {
                        let invalid = || QidError::Config {
                            message: format!("server.http_message_signatures.keys key_id '{}' public_key_jwk is not a usable Ed25519/P-256 public key", key.key_id),
                        };
                        let jwk = serde_json::from_str(json).map_err(|_| invalid())?;
                        parse_http_message_signature_public_key(&jwk).map_err(|_| invalid())
                    }).transpose()?;
                    Ok(HttpMessageSignatureKey {
                        key_id: key.key_id.clone(),
                        shared_secret: key.shared_secret.clone().unwrap_or_default().into_bytes(),
                        public_key,
                    })
                })
                .collect::<QidResult<_>>()?,
            max_age_seconds: sig.max_age_seconds,
            require_content_digest: sig.require_content_digest,
            max_body_bytes: CONTENT_DIGEST_MAX_BODY_BYTES,
            route_max_body_bytes: vec![
                HttpMessageSignatureRouteBodyLimit {
                    path_template: server.paths.dynamic_client_registration.clone(),
                    max_body_bytes: server.max_dcr_request_bytes,
                },
                HttpMessageSignatureRouteBodyLimit {
                    path_template: server.paths.dynamic_client_registration_management.clone(),
                    max_body_bytes: server.max_dcr_request_bytes,
                },
            ],
        })
    }
}

/// Per-route signed-ingress request-body budget.
///
/// `path_template` uses Axum `:param` segments (for example
/// `/oauth2/register/:client_id`); matching is segment-wise, so each
/// `:param` matches exactly one non-empty concrete segment, all other
/// segments must match exactly, and the segment counts must be equal.
#[derive(Debug, Clone)]
pub struct HttpMessageSignatureRouteBodyLimit {
    pub path_template: String,
    pub max_body_bytes: usize,
}

impl Default for HttpMessageSignatureConfig {
    fn default() -> Self {
        Self {
            // No placeholder secret: verification must fail closed without
            // operator-configured key material.
            shared_secret: Vec::new(),
            key_id: None,
            keys: Vec::new(),
            max_age_seconds: 300,
            require_content_digest: true,
            max_body_bytes: CONTENT_DIGEST_MAX_BODY_BYTES,
            route_max_body_bytes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpMessageSignatureKey {
    pub key_id: String,
    pub shared_secret: Vec<u8>,
    pub public_key: Option<ParsedHttpSignaturePublicKey>,
}

/// Read the single Signature-Input and Signature field lines of a request.
///
/// Both are single structured fields in RFC 9421. Selecting the first of
/// repeated fields would let one component verify a different signature than
/// another component reads, so ambiguity fails closed.
pub(super) fn read_signature_headers(req: &Request) -> Result<(String, String), String> {
    let missing = || "missing Signature-Input and/or Signature header".to_string();
    let input = sole_header_value(req.headers(), "signature-input")
        .map_err(|error| error.message())?
        .ok_or_else(missing)?
        .to_owned();
    let signature = sole_header_value(req.headers(), "signature")
        .map_err(|error| error.message())?
        .ok_or_else(missing)?
        .to_owned();
    Ok((input, signature))
}

/// Verify the `Signature-Input` and `Signature` headers on every
/// request. The middleware is intentionally conservative: it only
/// recognises `hmac-sha256`, `ed25519` and `ecdsa-p256-sha256` signatures over
/// a subset of RFC 9421 components.
pub async fn http_message_signatures_layer(
    config: axum::extract::State<HttpMessageSignatureConfig>,
    req: Request,
    next: Next,
) -> Response {
    let (signature_input, signature) = match read_signature_headers(&req) {
        Ok(headers) => headers,
        Err(message) => return unauthorized(&message),
    };
    let budget = effective_body_limit(&config, req.uri().path());
    let req =
        match verify_content_digest_and_rebuild(req, config.require_content_digest, budget).await {
            Ok(req) => req,
            Err(ContentDigestError::TooLarge(message)) => return payload_too_large(&message),
            Err(ContentDigestError::Unauthorized(message)) => return unauthorized(&message),
        };
    if let Err(message) = verify_http_message_signature(&req, &signature_input, &signature, &config)
    {
        return unauthorized(&message);
    }
    next.run(req).await
}

fn unauthorized(message: &str) -> Response {
    let body = serde_json::json!({ "error": "invalid_signature", "error_description": message });
    let mut response = (StatusCode::UNAUTHORIZED, axum::Json(body)).into_response();
    response.headers_mut().insert(
        HeaderName::from_static("www-authenticate"),
        HeaderValue::from_static("Signature realm=\"qid\", error=\"invalid_signature\""),
    );
    response
}

fn payload_too_large(message: &str) -> Response {
    let body = serde_json::json!({ "error": "payload_too_large", "error_description": message });
    (StatusCode::PAYLOAD_TOO_LARGE, axum::Json(body)).into_response()
}

/// Effective signed-ingress body budget for a request path: the first
/// matching route override wins, otherwise the global cap applies. The
/// result is always clamped to at most `CONTENT_DIGEST_MAX_BODY_BYTES`.
pub(super) fn effective_body_limit(config: &HttpMessageSignatureConfig, path: &str) -> usize {
    let budget = config
        .route_max_body_bytes
        .iter()
        .find(|entry| matches_path_template(&entry.path_template, path))
        .map(|entry| entry.max_body_bytes)
        .unwrap_or(config.max_body_bytes);
    budget.min(CONTENT_DIGEST_MAX_BODY_BYTES)
}

/// Why a signed-ingress content-digest check did not produce a request.
/// `TooLarge` must surface as HTTP 413 before signature verification;
/// every other failure stays `401 invalid_signature`.
enum ContentDigestError {
    Unauthorized(String),
    TooLarge(String),
}

/// Verify a single HTTP message signature for the ingress subset. Returns `Ok(())` on success
/// and an `Err(message)` describing the failure otherwise.
pub(super) fn verify_http_message_signature(
    req: &Request,
    signature_input: &str,
    signature: &str,
    config: &HttpMessageSignatureConfig,
) -> Result<(), String> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let parsed = parse_signature_input(signature_input)?;
    let key = select_http_message_signature_key(config, parsed.key_id.as_deref())?;
    let allowed = match key {
        SelectedKeyMaterial::Hmac(_) => parsed.algorithm.eq_ignore_ascii_case("hmac-sha256"),
        SelectedKeyMaterial::PublicKey(key) => {
            parsed.algorithm.eq_ignore_ascii_case(key.algorithm())
        }
    };
    if !allowed {
        return Err(format!(
            "signature algorithm '{}' is not allowed",
            parsed.algorithm
        ));
    }
    if config.require_content_digest {
        let requires = parsed
            .covered_components
            .iter()
            .any(|c| matches!(c.name.as_str(), "content-digest"));
        if !requires {
            return Err("content-digest must be covered".to_string());
        }
    }
    if let Some(expires) = parsed.expires
        && expires < qid_core::util::now_seconds()
    {
        return Err("HTTP message signature has expired".to_string());
    }
    if let Some(created) = parsed.created {
        let now = qid_core::util::now_seconds();
        if created > now + 5 || now.saturating_sub(created) > config.max_age_seconds {
            return Err("HTTP message signature is outside the allowed window".to_string());
        }
    }
    let signature_bytes = parse_signature_header(signature, &parsed.label)?;
    let canonical = build_signature_base(req, &parsed)?;
    let mismatch = || "HTTP message signature mismatch".to_string();
    match key {
        SelectedKeyMaterial::Hmac(secret) => {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(secret).map_err(|e| format!("hmac: {e}"))?;
            mac.update(canonical.as_bytes());
            mac.verify_slice(&signature_bytes).map_err(|_| mismatch())
        }
        SelectedKeyMaterial::PublicKey(key) => key
            .verify(canonical.as_bytes(), &signature_bytes)
            .map_err(|_| mismatch()),
    }
}

enum SelectedKeyMaterial<'a> {
    Hmac(&'a [u8]),
    PublicKey(&'a ParsedHttpSignaturePublicKey),
}

fn select_http_message_signature_key<'a>(
    config: &'a HttpMessageSignatureConfig,
    key_id: Option<&str>,
) -> Result<SelectedKeyMaterial<'a>, String> {
    if !config.keys.is_empty() {
        let key_id = key_id.ok_or_else(|| {
            "HTTP message signature keyid is required for configured key set".to_string()
        })?;
        let key = config
            .keys
            .iter()
            .find(|key| key.key_id == key_id)
            .ok_or_else(|| "HTTP message signature keyid is not allowed".to_string())?;
        if !key.shared_secret.is_empty() {
            return Ok(SelectedKeyMaterial::Hmac(&key.shared_secret));
        }
        return key
            .public_key
            .as_ref()
            .map(SelectedKeyMaterial::PublicKey)
            .ok_or_else(|| "HTTP message signature key is not configured".to_string());
    }
    if let Some(expected_key_id) = config.key_id.as_deref()
        && key_id != Some(expected_key_id)
    {
        return Err("HTTP message signature keyid is not allowed".to_string());
    }
    if config.shared_secret.is_empty() {
        return Err("HTTP message signature secret is not configured".to_string());
    }
    Ok(SelectedKeyMaterial::Hmac(&config.shared_secret))
}

pub(super) struct ParsedSignatureInput {
    label: String,
    algorithm: String,
    covered_components: Vec<ComponentRef>,
    created: Option<u64>,
    expires: Option<u64>,
    key_id: Option<String>,
    signature_params: String,
}

struct ComponentRef {
    name: String,
}

pub(super) fn parse_signature_input(input: &str) -> Result<ParsedSignatureInput, String> {
    // RFC 9421 §4.2 grammar: `sig1=("@method" "@path" ...);alg="hmac-sha256";created=1700000000;expires=1700003600;keyid="..."`
    let (label_and_components, params) = input
        .split_once(';')
        .ok_or_else(|| "Signature-Input must contain a label and parameters".to_string())?;
    let (label, components_part) = label_and_components.split_once('=').ok_or_else(|| {
        "Signature-Input label must be followed by covered components".to_string()
    })?;
    let signature_params = format!("{};{}", components_part.trim(), params.trim());
    if label.trim().is_empty() {
        return Err("Signature-Input label must not be empty".to_string());
    }
    let components_str = components_part
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    let mut covered_components = Vec::new();
    for raw in components_str.split_whitespace() {
        let trimmed = raw.trim_matches('"');
        if trimmed.is_empty() {
            continue;
        }
        covered_components.push(ComponentRef {
            name: trimmed.to_string(),
        });
    }
    let mut algorithm = String::from("hmac-sha256");
    let mut created = None;
    let mut expires = None;
    let mut key_id = None;
    let mut seen_parameters = std::collections::BTreeSet::new();
    for param in params.split(';') {
        let param = param.trim();
        if param.is_empty() {
            continue;
        }
        let (key, raw_value) = param
            .split_once('=')
            .ok_or_else(|| format!("malformed Signature-Input parameter '{param}'"))?;
        let key = key.trim();
        let raw_value = raw_value.trim();
        if matches!(key, "created" | "expires") {
            let digits = raw_value.strip_prefix('-').unwrap_or(raw_value);
            if digits.is_empty()
                || digits.len() > 15
                || !digits.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(format!(
                    "malformed Signature-Input {key} parameter '{raw_value}'"
                ));
            }
        }
        let value = raw_value.trim_matches('"');
        if matches!(key, "alg" | "created" | "expires" | "keyid") && !seen_parameters.insert(key) {
            return Err(format!("duplicate Signature-Input parameter '{key}'"));
        }
        match key {
            "alg" => algorithm = value.to_string(),
            "created" => {
                created = Some(value.parse().map_err(|_| {
                    format!("malformed Signature-Input created parameter '{value}'")
                })?);
            }
            "expires" => {
                expires = Some(value.parse().map_err(|_| {
                    format!("malformed Signature-Input expires parameter '{value}'")
                })?);
            }
            "keyid" => key_id = Some(value.to_string()),
            _ => {}
        }
    }
    Ok(ParsedSignatureInput {
        label: label.trim().to_string(),
        algorithm,
        covered_components,
        created,
        expires,
        key_id,
        signature_params,
    })
}

/// Split one Structured Fields dictionary member into its key and optional
/// item token. Parameters follow the item (or a bare key) after `;` and never
/// form part of the key; a bare key is Boolean true and has no item token.
fn sf_dictionary_member(member: &str) -> (&str, Option<&str>) {
    let head = member.split(';').next().unwrap_or(member);
    match head.split_once('=') {
        Some((key, item)) => (key.trim(), Some(item.trim())),
        None => (head.trim(), None),
    }
}

pub(super) fn parse_signature_header(input: &str, expected_label: &str) -> Result<Vec<u8>, String> {
    let mut selected = None;
    for member in input.split(',') {
        let (label, item) = sf_dictionary_member(member.trim());
        if label != expected_label {
            continue;
        }
        if selected.is_some() {
            return Err(format!("duplicate Signature label '{expected_label}'"));
        }
        let Some(value) = item.filter(|value| !value.is_empty()) else {
            return Err(format!("invalid Signature label '{expected_label}' member"));
        };
        selected = Some(value);
    }
    if let Some(value) = selected {
        if let Some(encoded) = value.strip_prefix(':').and_then(|v| v.strip_suffix(':')) {
            return base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|e| format!("invalid Signature byte sequence encoding: {e}"));
        }
        return base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|e| format!("invalid signature base64url encoding: {e}"));
    }
    if expected_label == "sig1" {
        return base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(input.trim())
            .map_err(|e| format!("invalid signature base64url encoding: {e}"));
    }
    Err(format!(
        "Signature header does not contain signature label '{expected_label}'"
    ))
}

async fn verify_content_digest_and_rebuild(
    req: Request,
    require_content_digest: bool,
    max_body_bytes: usize,
) -> Result<Request, ContentDigestError> {
    if !require_content_digest {
        return Ok(req);
    }
    let (parts, body) = req.into_parts();
    // Fail fast on a declared length without buffering or hashing so a
    // lower operator route limit bounds the first byte read on production
    // signed routing.
    if let Some(declared) = parts
        .headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<usize>().ok())
        && declared > max_body_bytes
    {
        return Err(ContentDigestError::TooLarge(format!(
            "request body exceeds the {max_body_bytes}-byte signed-ingress limit"
        )));
    }
    let body_bytes = read_body_with_limit(body, max_body_bytes).await?;
    verify_content_digest_header(&parts.headers, &body_bytes)
        .map_err(ContentDigestError::Unauthorized)?;
    Ok(Request::from_parts(parts, Body::from(body_bytes)))
}

/// Buffer a signed-ingress body with a hard byte cap. Counting frames
/// manually keeps the over-budget outcome deterministic: exceeding the
/// budget is `TooLarge`, while transport failures stay unauthorized.
async fn read_body_with_limit(body: Body, limit: usize) -> Result<Bytes, ContentDigestError> {
    let mut buffered = Vec::new();
    let mut body = body;
    while let Some(frame) = body.frame().await.transpose().map_err(|error| {
        ContentDigestError::Unauthorized(format!(
            "failed to read request body for content-digest: {error}"
        ))
    })? {
        let data = match frame.into_data() {
            Ok(data) => data,
            // Trailer frames carry no bytes and never count toward the budget.
            Err(_) => continue,
        };
        if buffered.len().saturating_add(data.len()) > limit {
            return Err(ContentDigestError::TooLarge(format!(
                "request body exceeds the {limit}-byte signed-ingress limit"
            )));
        }
        buffered.extend_from_slice(&data);
    }
    Ok(Bytes::from(buffered))
}

pub(super) fn verify_content_digest_header(headers: &HeaderMap, body: &[u8]) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    let header = sole_header_value(headers, "content-digest")
        .map_err(|error| error.message())?
        .ok_or_else(|| "content-digest header is required".to_string())?;
    let expected = parse_content_digest_header(header)?;
    let actual = Sha256::digest(body);
    if expected.as_slice() != actual.as_slice() {
        return Err("content-digest does not match request body".to_string());
    }
    Ok(())
}

pub(super) fn parse_content_digest_header(input: &str) -> Result<Vec<u8>, String> {
    let mut selected = None;
    for member in input.split(',') {
        let (algorithm, item) = sf_dictionary_member(member.trim());
        if !algorithm.eq_ignore_ascii_case("sha-256") {
            continue;
        }
        if selected.is_some() {
            return Err("duplicate content-digest sha-256 member".to_string());
        }
        let Some(value) = item.filter(|value| !value.is_empty()) else {
            return Err("invalid content-digest sha-256 member".to_string());
        };
        selected = Some(value);
    }
    if let Some(value) = selected {
        let encoded = value
            .strip_prefix(':')
            .and_then(|v| v.strip_suffix(':'))
            .unwrap_or(value);
        return base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| format!("invalid content-digest sha-256 encoding: {e}"));
    }
    Err("content-digest must contain sha-256".to_string())
}

pub(super) fn build_signature_base(
    req: &Request,
    parsed: &ParsedSignatureInput,
) -> Result<String, String> {
    let mut out = String::new();
    for (idx, component) in parsed.covered_components.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        match component.name.as_str() {
            "@method" => out.push_str(&format!("\"@method\": {}", req.method())),
            "@path" => out.push_str(&format!("\"@path\": {}", req.uri().path())),
            "@authority" => {
                let authority = sole_header_value(req.headers(), &HOST)
                    .map_err(|error| error.message())?
                    .unwrap_or("");
                out.push_str(&format!("\"@authority\": {authority}"));
            }
            "@scheme" => {
                let scheme = req.uri().scheme_str().unwrap_or("https");
                out.push_str(&format!("\"@scheme\": {scheme}"));
            }
            "content-digest" => {
                let digest = sole_header_value(req.headers(), "content-digest")
                    .map_err(|error| error.message())?
                    .unwrap_or("");
                if digest.is_empty() {
                    return Err("content-digest header is required".to_string());
                }
                out.push_str(&format!("\"content-digest\": {digest}"));
            }
            other => return Err(format!("unsupported covered component '{other}'")),
        }
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!(
        "\"@signature-params\": {}",
        parsed.signature_params
    ));
    Ok(out)
}
