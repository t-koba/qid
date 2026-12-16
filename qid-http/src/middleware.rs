//! HTTP middleware primitives.
//!
//! Phase 0: request id, trace logging, CORS, CSRF protection, CSP headers, security headers.

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri,
    header::{CONTENT_SECURITY_POLICY, HOST, ORIGIN, REFERER, STRICT_TRANSPORT_SECURITY},
    uri::Authority,
};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use http_body_util::BodyExt;
use qid_core::config::{CONTENT_DIGEST_MAX_BODY_BYTES, CorsConfig, HstsConfig, ServerPaths};
use qid_core::error::{QidError, QidResult};
use qid_core::util::has_valid_percent_escapes;
use qid_crypto::jwk::{ParsedHttpSignaturePublicKey, parse_http_message_signature_public_key};
use tower_http::cors::{AllowHeaders, AllowOrigin, CorsLayer};
use tracing::{Instrument, info, warn};
use url::{Origin, Url};

use crate::security_headers::apply_security_headers;
use crate::sole_header_value;

pub async fn request_id_layer(req: Request, next: Next) -> Response {
    let request_id = request_id_from_headers(req.headers()).unwrap_or_else(new_request_id);
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let span = tracing::info_span!(
        "http_request",
        request_id = %request_id,
        method = %method,
        path = %path
    );
    let mut response = next.run(req).instrument(span).await;
    let status = response.status().as_u16();
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-request-id"), value);
    }
    info!(request_id, method, path, status, "request handled");
    response
}

fn request_id_from_headers(headers: &HeaderMap) -> Option<String> {
    let value = sole_header_value(headers, "x-request-id").ok().flatten()?;
    valid_request_id(value).then(|| value.to_owned())
}

fn new_request_id() -> String {
    ulid::Ulid::new().to_string()
}

fn valid_request_id(value: &str) -> bool {
    // Authorization API 1.0 §10.1.3 defines the identifier as an arbitrary
    // string and requires echoing it verbatim. Only empty values and
    // header-unsafe control characters are rejected; shape is not policy.
    !value.is_empty() && !value.chars().any(char::is_control)
}

pub fn cors_layer(config: &CorsConfig) -> CorsLayer {
    if config.allowed_origins.is_empty() {
        return CorsLayer::new();
    }
    let mut layer = CorsLayer::new()
        .allow_methods(cors_methods(config))
        .allow_headers(cors_headers(config))
        .allow_credentials(config.allow_credentials);
    if config.allowed_origins.iter().any(|origin| origin == "*") {
        layer = layer.allow_origin(AllowOrigin::any());
    } else {
        layer = layer.allow_origin(AllowOrigin::list(cors_origins(config)));
    }
    layer
}

fn cors_origins(config: &CorsConfig) -> Vec<HeaderValue> {
    config
        .allowed_origins
        .iter()
        .filter_map(|origin| origin.parse::<HeaderValue>().ok())
        .collect()
}

fn cors_methods(config: &CorsConfig) -> Vec<Method> {
    config
        .allowed_methods
        .iter()
        .filter_map(|method| method.parse::<Method>().ok())
        .collect()
}

fn cors_headers(config: &CorsConfig) -> AllowHeaders {
    if config.allowed_headers.iter().any(|header| header == "*") {
        return AllowHeaders::any();
    }
    AllowHeaders::list(
        config
            .allowed_headers
            .iter()
            .filter_map(|header| header.parse::<HeaderName>().ok()),
    )
}

/// Paths that authenticate without the browser session cookie.
///
/// Token, introspection, revocation, PAR, device/CIBA initiation, dynamic
/// client registration, and the RFC 9470 challenge endpoint authenticate with
/// client credentials, bearer tokens, DPoP/mTLS proof, or PKCE rather than an
/// ambient cookie. They are designed for cross-origin and back-channel use
/// (for example the SPA authorization-code/PKCE exchange) and must not be
/// blocked by the cookie-oriented CSRF check. Every other state-changing
/// route stays under strict same-origin CSRF protection.
pub fn is_csrf_exempt_path(path: &str, paths: &ServerPaths) -> bool {
    // `/person-token` is the signature-authenticated AAuth agent entrypoint
    // (kept in sync with `qid_oidc::aauth::PERSON_TOKEN_PATH` by exact string
    // match: qid-http must not depend on qid-oidc). The interaction and
    // consent paths are browser-session routes and stay protected.
    if path == "/person-token"
        || path == paths.token
        || path == paths.introspect
        || path == paths.revoke
        || path == paths.par
        || path == paths.device_authorization
        || path == paths.backchannel_authentication
        || path == paths.dynamic_client_registration
        || path == "/oauth2/challenge"
    {
        return true;
    }
    // Dynamic client registration management uses a templated path such as
    // `/oauth2/register/:client_id`; match the concrete instance segment-wise
    // so earlier params (for example `/api/:realm/register/:client_id`) do not
    // exempt unrelated paths sharing a leading prefix.
    matches_path_template(&paths.dynamic_client_registration_management, path)
}

/// Match a configured `server.paths` template against a concrete request path.
///
/// Templates use Axum `:param` segments (for example `:client_id` or
/// `:realm`). Each param matches exactly one non-empty path segment; all
/// other segments must match exactly, including segment count. Templates
/// without params require an exact match.
fn matches_path_template(template: &str, path: &str) -> bool {
    if !template.contains(':') {
        return template == path;
    }
    let mut template_segments = template.split('/');
    let mut path_segments = path.split('/');
    loop {
        match (template_segments.next(), path_segments.next()) {
            (Some(expected), Some(actual)) => {
                if expected.starts_with(':') {
                    // Param name must be non-empty (`/ :` alone is not a param).
                    if expected.len() <= 1 || actual.is_empty() {
                        return false;
                    }
                } else if expected != actual {
                    return false;
                }
            }
            (None, None) => return true,
            _ => return false,
        }
    }
}

/// State for same-origin CSRF protection: configured paths and the
/// authoritative scheme from the deployment's `server.public_base_url`.
#[derive(Clone, Debug)]
pub struct CsrfConfig {
    paths: ServerPaths,
    public_scheme: String,
}

impl CsrfConfig {
    pub fn new(paths: ServerPaths, public_scheme: &str) -> Self {
        Self {
            paths,
            public_scheme: public_scheme.to_string(),
        }
    }
}

/// CSRF protection that exempts non-cookie OAuth routes.
///
/// Wire with `axum::middleware::from_fn_with_state(CsrfConfig::new(..), ..)`
/// so configured `server.paths` and the public scheme are honoured. Approval
/// sub-paths (`.../approve`) remain protected because matching is exact,
/// except for the templated dynamic client registration management route.
///
/// The configured public scheme is authoritative for origin comparison,
/// including behind TLS termination. Forwarded and request schemes are never
/// trusted to change the expected scheme.
pub async fn csrf_protection_layer(
    State(config): State<CsrfConfig>,
    req: Request,
    next: Next,
) -> Response {
    if is_state_changing_method(req.method())
        && !is_csrf_exempt_path(req.uri().path(), &config.paths)
        && is_cross_site_request(req.headers(), req.uri(), config.public_scheme.as_str())
    {
        warn!(
            method = %req.method(),
            path = %req.uri().path(),
            "CSRF check rejected cross-site request"
        );
        return (StatusCode::FORBIDDEN, "CSRF check failed").into_response();
    }
    next.run(req).await
}

fn is_state_changing_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    )
}

fn is_cross_site_request(headers: &HeaderMap, uri: &Uri, public_scheme: &str) -> bool {
    // Presence is checked separately from parsing for every metadata header:
    // an unusable value must fail closed instead of falling through to a
    // weaker signal. A duplicated field is ambiguous, so it is unusable too:
    // `HeaderMap::get` would silently pick the first value and could let a
    // same-origin first field mask a cross-origin second field.
    match sole_header_value(headers, &ORIGIN) {
        Ok(Some(value)) => {
            return match parse_origin(value) {
                Some(origin) => !same_origin(&origin, headers, uri, public_scheme),
                None => true,
            };
        }
        Ok(None) => {}
        Err(_) => return true,
    }
    match sole_header_value(headers, &REFERER) {
        Ok(Some(value)) => {
            return match parse_referer(value) {
                Some(referer) => !same_origin(&referer, headers, uri, public_scheme),
                None => true,
            };
        }
        Ok(None) => {}
        Err(_) => return true,
    }
    // Sec-Fetch-Site is a fallback only when Origin and Referer are absent.
    // `same-site` means the same registrable site but a different origin, so it
    // does not satisfy a same-origin CSRF check. Unknown, empty and unparseable
    // values fail closed too: presence of the header is checked separately from
    // parsing so an unusable value cannot fall through to the permissive branch.
    match sole_header_value(headers, "sec-fetch-site") {
        Ok(Some(site)) => {
            !(site.eq_ignore_ascii_case("same-origin") || site.eq_ignore_ascii_case("none"))
        }
        Ok(None) => false,
        Err(_) => true,
    }
}

/// The origin of an absolute URL: the only part used for CSRF comparison.
type ParsedOrigin = Origin;

/// `Origin` is a serialized origin: no path, query, fragment, userinfo or
/// browser-special backslash normalization.
fn parse_origin(value: &str) -> Option<ParsedOrigin> {
    if value.contains('\\') {
        return None;
    }
    let (_, _, remainder) = split_absolute_url(value)?;
    if remainder.is_some() {
        return None;
    }
    let url = Url::parse(value).ok()?;
    parsed_web_origin(&url)
}

/// `Referer` is an absolute URL whose path, query and fragment are ignored.
/// Parse it with the WHATWG-compatible URL implementation so browser URL
/// normalization, rather than an HTTP URI scanner, determines its origin.
fn parse_referer(value: &str) -> Option<ParsedOrigin> {
    if !valid_referer_bytes(value) {
        return None;
    }
    let url = Url::parse(value).ok()?;
    parsed_web_origin(&url)
}

fn parsed_web_origin(url: &Url) -> Option<ParsedOrigin> {
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    Some(url.origin())
}

fn split_absolute_url(value: &str) -> Option<(&str, Authority, Option<&str>)> {
    // Require an absolute URL with a serialized authority. `Url` handles
    // origin normalization; this check keeps the Origin header pathless.
    let (scheme, after_scheme) = value.split_once("://")?;
    let mut scheme_bytes = scheme.bytes();
    if !scheme_bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic())
        || !scheme_bytes
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = after_scheme[..authority_end].parse::<Authority>().ok()?;
    if !valid_authority(&authority) {
        return None;
    }
    let remainder = after_scheme
        .get(authority_end..)
        .filter(|suffix| !suffix.is_empty());
    Some((scheme, authority, remainder))
}

/// Reject bytes browsers would not serialize in a Referer, while leaving URL
/// normalization of the remaining path, query and fragment to `Url`.
fn valid_referer_bytes(value: &str) -> bool {
    if !has_valid_percent_escapes(value) {
        return false;
    }
    !value.bytes().any(|byte| {
        byte < 0x20 || byte == 0x7f || byte == b' ' || matches!(byte, b'\"' | b'<' | b'>')
    })
}

fn valid_authority(authority: &Authority) -> bool {
    // `Authority` accepts userinfo and silently drops an invalid port, so
    // require the entire serialized form to be host (optionally bracketed)
    // plus a numeric port.
    !authority.as_str().contains('@')
        && (authority.port_u16().is_some() || authority.as_str() == authority.host())
}

/// Resolve the authority qid compares Origin/Referer against: the literal
/// Host header, or the request URI authority used by native HTTP/2. Forwarded
/// host headers are never consulted, and a Host/URI conflict fails closed.
fn target_authority(headers: &HeaderMap, uri: &Uri) -> Option<Authority> {
    // A duplicated or present-but-unusable authority fails closed; it must
    // never fall back to the other source and silently widen the accepted
    // origin, nor may the first of several Host fields be selected.
    let host_authority = match sole_header_value(headers, &HOST) {
        Ok(Some(host)) => {
            if host.is_empty() {
                return None;
            }
            Some(parse_target_authority(host)?)
        }
        Ok(None) => None,
        Err(_) => return None,
    };
    let uri_authority = match uri.authority() {
        Some(authority) => Some(parse_target_authority(authority.as_str())?),
        None => None,
    };
    match (host_authority, uri_authority) {
        (Some(host), Some(uri)) => {
            let same =
                host.host().eq_ignore_ascii_case(uri.host()) && host.port_u16() == uri.port_u16();
            same.then_some(host)
        }
        (Some(host), None) => Some(host),
        (None, Some(uri)) => Some(uri),
        (None, None) => None,
    }
}

fn parse_target_authority(value: &str) -> Option<Authority> {
    let authority = value.parse::<Authority>().ok()?;
    valid_authority(&authority).then_some(authority)
}

fn same_origin(
    candidate: &ParsedOrigin,
    headers: &HeaderMap,
    uri: &Uri,
    public_scheme: &str,
) -> bool {
    let Some(expected_authority) = target_authority(headers, uri) else {
        return false;
    };
    let expected_url = format!("{public_scheme}://{expected_authority}");
    let Some(expected_origin) = Url::parse(&expected_url)
        .ok()
        .and_then(|url| parsed_web_origin(&url))
    else {
        return false;
    };
    candidate == &expected_origin
}

/// Supply a strict default CSP, preserving a handler's explicit policy.
///
/// Self-contained confirmation pages own their per-response script nonce and
/// framing restrictions; overwriting that policy would disable their scripts.
pub async fn csp_headers_layer(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    response.headers_mut().entry(CONTENT_SECURITY_POLICY).or_insert(
        HeaderValue::from_static(
            "default-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    response
}

/// Set `Strict-Transport-Security` headers on secure deployments.
///
/// Per RFC 6797 s7.2 HSTS must not be sent over insecure transport; transport
/// trust comes from the deployment public scheme resolved at wiring, so behind
/// a TLS proxy `server.public_base_url` declares the external scheme.
/// Wire with `axum::middleware::from_fn_with_state(effective_config, ..)`.
/// Defaults to a one-year policy with `includeSubDomains`. `preload` stays
/// opt-in because it requires operator submission to browser preload lists.
pub async fn hsts_layer(State(config): State<HstsConfig>, req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    if !config.enabled {
        return response;
    }
    let mut value = format!("max-age={}", config.max_age_seconds);
    if config.include_subdomains {
        value.push_str("; includeSubDomains");
    }
    if config.preload {
        value.push_str("; preload");
    }
    if let Ok(header) = HeaderValue::from_str(&value) {
        response
            .headers_mut()
            .insert(STRICT_TRANSPORT_SECURITY, header);
    }
    response
}

pub async fn zero_rtt_rejection_layer(req: Request, next: Next) -> Response {
    // HeaderMap keys are case-insensitive, so one lookup covers all casings.
    if req.headers().contains_key("early-data") {
        let mut response = Response::new(axum::body::Body::empty());
        *response.status_mut() = StatusCode::TOO_EARLY;
        response.headers_mut().insert(
            HeaderName::from_static("early-data"),
            HeaderValue::from_static("1"),
        );
        return response;
    }
    next.run(req).await
}

pub async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    apply_security_headers(&mut response);
    response
}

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
fn read_signature_headers(req: &Request) -> Result<(String, String), String> {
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
fn effective_body_limit(config: &HttpMessageSignatureConfig, path: &str) -> usize {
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
fn verify_http_message_signature(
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

struct ParsedSignatureInput {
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

fn parse_signature_input(input: &str) -> Result<ParsedSignatureInput, String> {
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

fn parse_signature_header(input: &str, expected_label: &str) -> Result<Vec<u8>, String> {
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

fn verify_content_digest_header(headers: &HeaderMap, body: &[u8]) -> Result<(), String> {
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

fn parse_content_digest_header(input: &str) -> Result<Vec<u8>, String> {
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

fn build_signature_base(req: &Request, parsed: &ParsedSignatureInput) -> Result<String, String> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use qid_core::config::CorsConfig;

    fn origin_form_uri() -> Uri {
        Uri::from_static("/")
    }

    fn headers(values: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in values {
            headers.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn csrf_allows_same_origin_signal() {
        let headers = headers(&[
            ("host", "id.example.com"),
            ("origin", "https://id.example.com"),
        ]);
        assert!(!is_cross_site_request(
            &headers,
            &origin_form_uri(),
            "https"
        ));
    }

    #[test]
    fn csrf_rejects_cross_origin_signal() {
        let headers = headers(&[
            ("host", "id.example.com"),
            ("origin", "https://evil.example.com"),
        ]);
        assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
    }

    #[test]
    fn csrf_rejects_non_same_origin_fetch_metadata_without_origin() {
        for site in ["cross-site", "same-site", "unknown"] {
            let headers = headers(&[("host", "id.example.com"), ("sec-fetch-site", site)]);
            assert!(
                is_cross_site_request(&headers, &origin_form_uri(), "https"),
                "site {site}"
            );
        }
    }

    #[test]
    fn csrf_rejects_unparseable_fetch_metadata_without_origin() {
        let name = HeaderName::from_static("sec-fetch-site");
        for value in [
            HeaderValue::from_bytes(&[0xff]).unwrap(),
            HeaderValue::from_static(""),
        ] {
            let mut headers = headers(&[("host", "id.example.com")]);
            headers.insert(name.clone(), value);
            assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
        }
    }

    fn malformed_header_values() -> [HeaderValue; 2] {
        [
            HeaderValue::from_bytes(&[0xff]).unwrap(),
            HeaderValue::from_static(""),
        ]
    }

    #[test]
    fn csrf_rejects_unparseable_origin() {
        for value in malformed_header_values() {
            let mut headers = headers(&[("host", "id.example.com")]);
            headers.insert(ORIGIN, value);
            assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
        }
    }

    #[test]
    fn csrf_rejects_unparseable_referer_without_origin() {
        for value in malformed_header_values() {
            let mut headers = headers(&[("host", "id.example.com")]);
            headers.insert(REFERER, value);
            assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
        }
    }

    #[test]
    fn csrf_rejects_unparseable_origin_not_rescued_by_same_origin_referer() {
        for value in malformed_header_values() {
            let mut headers = headers(&[
                ("host", "id.example.com"),
                ("referer", "https://id.example.com/settings"),
            ]);
            headers.insert(ORIGIN, value);
            assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
        }
        // A valid Origin still takes precedence over an unusable Referer.
        let mut headers = headers(&[
            ("host", "id.example.com"),
            ("origin", "https://id.example.com"),
        ]);
        headers.insert(REFERER, malformed_header_values()[0].clone());
        assert!(!is_cross_site_request(
            &headers,
            &origin_form_uri(),
            "https"
        ));
    }

    #[test]
    fn csrf_rejects_unparseable_referer_not_rescued_by_same_origin_fetch_metadata() {
        for value in malformed_header_values() {
            let mut headers = headers(&[
                ("host", "id.example.com"),
                ("sec-fetch-site", "same-origin"),
            ]);
            headers.insert(REFERER, value);
            assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
        }
        // A valid Referer still takes precedence over Sec-Fetch-Site.
        let headers = headers(&[
            ("host", "id.example.com"),
            ("referer", "https://id.example.com/settings"),
            ("sec-fetch-site", "cross-site"),
        ]);
        assert!(!is_cross_site_request(
            &headers,
            &origin_form_uri(),
            "https"
        ));
    }

    #[test]
    fn csrf_allows_same_origin_fetch_metadata_without_origin() {
        let headers = headers(&[
            ("host", "id.example.com"),
            ("sec-fetch-site", "same-origin"),
        ]);
        assert!(!is_cross_site_request(
            &headers,
            &origin_form_uri(),
            "https"
        ));
    }

    #[test]
    fn csrf_allows_machine_clients_without_browser_signal() {
        let headers = headers(&[("host", "id.example.com")]);
        assert!(!is_cross_site_request(
            &headers,
            &origin_form_uri(),
            "https"
        ));
    }

    #[test]
    fn csrf_accepts_origin_form_http_request_with_http_public_scheme() {
        let headers = headers(&[
            ("host", "localhost:8080"),
            ("origin", "http://localhost:8080"),
        ]);
        assert!(!is_cross_site_request(&headers, &origin_form_uri(), "http"));
    }

    #[test]
    fn csrf_rejects_origin_form_http_request_with_https_public_scheme() {
        let headers = headers(&[
            ("host", "localhost:8080"),
            ("origin", "http://localhost:8080"),
        ]);
        assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
    }

    #[test]
    fn csrf_ignores_forwarded_proto_when_public_scheme_is_configured() {
        // A forwarded plaintext scheme cannot downgrade a configured https.
        let plaintext_origin = headers(&[
            ("host", "localhost:8080"),
            ("origin", "http://localhost:8080"),
            ("x-forwarded-proto", "http"),
        ]);
        assert!(is_cross_site_request(
            &plaintext_origin,
            &origin_form_uri(),
            "https"
        ));

        // A forwarded secure scheme cannot upgrade a configured http.
        let secure_origin = headers(&[
            ("host", "localhost:8080"),
            ("origin", "https://localhost:8080"),
            ("x-forwarded-proto", "https"),
        ]);
        assert!(is_cross_site_request(
            &secure_origin,
            &origin_form_uri(),
            "http"
        ));

        // The configured https scheme still accepts a matching origin even
        // when forwarded metadata conflicts with it.
        let secure_origin = headers(&[
            ("host", "localhost:8080"),
            ("origin", "https://localhost:8080"),
            ("x-forwarded-proto", "http"),
        ]);
        assert!(!is_cross_site_request(
            &secure_origin,
            &origin_form_uri(),
            "https"
        ));
    }

    #[test]
    fn csrf_accepts_native_h2_uri_authority_without_host_header() {
        let headers = headers(&[("origin", "https://id.example.com")]);
        let uri = Uri::from_static("https://id.example.com/admin/api/v1/test/clients");
        assert!(!is_cross_site_request(&headers, &uri, "https"));
    }

    #[test]
    fn csrf_rejects_cross_origin_for_native_h2_uri_authority() {
        let headers = headers(&[("origin", "https://evil.example.com")]);
        let uri = Uri::from_static("https://id.example.com/admin/api/v1/test/clients");
        assert!(is_cross_site_request(&headers, &uri, "https"));
    }

    #[test]
    fn csrf_rejects_host_header_conflicting_with_uri_authority() {
        let headers = headers(&[
            ("host", "evil.example.com"),
            ("origin", "https://evil.example.com"),
        ]);
        let uri = Uri::from_static("https://id.example.com/admin/api/v1/test/clients");
        assert!(is_cross_site_request(&headers, &uri, "https"));
    }

    #[test]
    fn csrf_rejects_unusable_target_authority_without_falling_back_to_uri() {
        let uri = Uri::from_static("https://id.example.com/admin/api/v1/test/clients");
        let bad_host = headers(&[("origin", "https://id.example.com")]);
        let mut with_bad_host = bad_host;
        with_bad_host.insert(HOST, HeaderValue::from_static("user@id.example.com"));
        assert!(is_cross_site_request(&with_bad_host, &uri, "https"));

        // An empty Host must fail closed and never fall back to the URI
        // authority, even when that authority alone would match the Origin.
        let mut with_empty_host = headers(&[("origin", "https://id.example.com")]);
        with_empty_host.insert(HOST, HeaderValue::from_static(""));
        assert!(target_authority(&with_empty_host, &uri).is_none());
        assert!(is_cross_site_request(&with_empty_host, &uri, "https"));

        let without_host = headers(&[("origin", "https://id.example.com")]);
        let uri = Uri::from_static("https://user@id.example.com/admin");
        assert!(is_cross_site_request(&without_host, &uri, "https"));
    }

    #[test]
    fn csrf_rejects_duplicate_origin_instead_of_using_the_first_value() {
        let mut headers = headers(&[
            ("host", "id.example.com"),
            ("origin", "https://id.example.com"),
            // A same-origin Referer must not rescue an ambiguous Origin.
            ("referer", "https://id.example.com/settings"),
        ]);
        headers.append(ORIGIN, HeaderValue::from_static("https://evil.example.com"));
        assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
    }

    #[test]
    fn csrf_rejects_duplicate_referer_instead_of_using_the_first_value() {
        let mut headers = headers(&[
            ("host", "id.example.com"),
            ("referer", "https://id.example.com/settings"),
            ("sec-fetch-site", "same-origin"),
        ]);
        headers.append(
            REFERER,
            HeaderValue::from_static("https://evil.example.com/settings"),
        );
        assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
    }

    #[test]
    fn csrf_rejects_duplicate_sec_fetch_site_instead_of_using_the_first_value() {
        let mut headers = headers(&[
            ("host", "id.example.com"),
            ("sec-fetch-site", "same-origin"),
        ]);
        headers.append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
    }

    #[test]
    fn csrf_rejects_duplicate_host_instead_of_using_the_first_value() {
        let mut headers = headers(&[
            ("host", "id.example.com"),
            ("origin", "https://id.example.com"),
        ]);
        headers.append(HOST, HeaderValue::from_static("evil.example.com"));
        let uri = Uri::from_static("https://id.example.com/admin/api/v1/test/clients");
        assert!(target_authority(&headers, &uri).is_none());
        assert!(is_cross_site_request(&headers, &uri, "https"));
    }

    #[tokio::test]
    async fn csrf_layer_ignores_absolute_request_uri_scheme() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use axum::routing::post;
        use tower::ServiceExt;

        // An absolute-form request URI advertising `http` must not downgrade
        // the configured public scheme behind a TLS-terminating proxy.
        let app = Router::new()
            .route("/admin/api/v1/test/clients", post(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                CsrfConfig::new(ServerPaths::default(), "https"),
                csrf_protection_layer,
            ));
        let req = Request::builder()
            .method("POST")
            .uri("http://id.example.com/admin/api/v1/test/clients")
            .header("host", "id.example.com")
            .header("origin", "https://id.example.com")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::OK);

        // The reverse conflict is ignored too: an `https` request URI does not
        // upgrade a configured `http` public scheme.
        let app = Router::new()
            .route("/admin/api/v1/test/clients", post(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                CsrfConfig::new(ServerPaths::default(), "http"),
                csrf_protection_layer,
            ));
        let req = Request::builder()
            .method("POST")
            .uri("https://id.example.com/admin/api/v1/test/clients")
            .header("host", "id.example.com")
            .header("origin", "http://id.example.com")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::OK);
    }

    #[test]
    fn csrf_rejects_origin_with_path_query_fragment_or_userinfo() {
        for origin in [
            "https://id.example.com/admin",
            "https://id.example.com/?q=1",
            "https://id.example.com#section",
            "https://user@id.example.com",
            "https://user:pass@id.example.com",
            r"https://id.example.com\admin",
        ] {
            let headers = headers(&[("host", "id.example.com"), ("origin", origin)]);
            assert!(
                is_cross_site_request(&headers, &origin_form_uri(), "https"),
                "origin {origin}"
            );
        }
    }

    #[test]
    fn csrf_rejects_origin_port_mismatch() {
        let mismatch = headers(&[
            ("host", "id.example.com:8443"),
            ("origin", "https://id.example.com:9443"),
        ]);
        assert!(is_cross_site_request(
            &mismatch,
            &origin_form_uri(),
            "https"
        ));
        let explicit = headers(&[
            ("host", "id.example.com"),
            ("origin", "https://id.example.com:8443"),
        ]);
        assert!(is_cross_site_request(
            &explicit,
            &origin_form_uri(),
            "https"
        ));
    }

    #[test]
    fn csrf_rejects_referer_userinfo_and_port_mismatch() {
        let userinfo = headers(&[
            ("host", "id.example.com"),
            ("referer", "https://user@id.example.com/settings"),
        ]);
        assert!(is_cross_site_request(
            &userinfo,
            &origin_form_uri(),
            "https"
        ));
        let mismatch = headers(&[
            ("host", "id.example.com:8443"),
            ("referer", "https://id.example.com:9443/settings"),
        ]);
        assert!(is_cross_site_request(
            &mismatch,
            &origin_form_uri(),
            "https"
        ));
    }

    #[test]
    fn csrf_rejects_non_absolute_origin_values() {
        for origin in [
            "null",
            "id.example.com",
            "//id.example.com",
            "https:///admin",
        ] {
            let headers = headers(&[("host", "id.example.com"), ("origin", origin)]);
            assert!(
                is_cross_site_request(&headers, &origin_form_uri(), "https"),
                "origin {origin}"
            );
        }
    }

    #[test]
    fn csrf_rejects_referer_with_invalid_path_query_or_fragment() {
        for referer in [
            "https://id.example.com/settings?x=%zz",
            "https://id.example.com/settings?x=%2",
            "https://id.example.com/settings?x=%",
            "https://id.example.com/my settings",
            "https://id.example.com/settings?a=1 2",
            "https://id.example.com/settings#<script>",
            "https://id.example.com/settings#a>b",
            "https://id.example.com/settings#a<b",
            "https://id.example.com/settings#a\"b",
        ] {
            let headers = headers(&[("host", "id.example.com"), ("referer", referer)]);
            assert!(
                is_cross_site_request(&headers, &origin_form_uri(), "https"),
                "referer {referer}"
            );
        }
    }

    #[test]
    fn csrf_accepts_referer_with_path_query_and_fragment() {
        for referer in [
            "https://id.example.com/settings?tab=1#section",
            "https://id.example.com/a/b-c_d.e~f!$&'()*+,;=:@?q=a%20b#part%20one?more=1",
            "https://id.example.com/settings?tags[]=a",
            "https://id.example.com/settings?q[]=1&x=2",
            "https://id.example.com/a|b",
            "https://id.example.com/a{b}",
            "https://id.example.com/a}b",
            "https://id.example.com/a\\b",
            "https://id.example.com/a^b",
            "https://id.example.com/a`b",
            "https://id.example.com/settings?a=1|2",
            "https://id.example.com/settings?q=a%20b",
        ] {
            let headers = headers(&[("host", "id.example.com"), ("referer", referer)]);
            assert!(
                !is_cross_site_request(&headers, &origin_form_uri(), "https"),
                "referer {referer}"
            );
        }
    }

    #[test]
    fn csrf_accepts_origin_with_explicit_default_port() {
        let omitted = headers(&[
            ("host", "id.example.com"),
            ("origin", "https://id.example.com:443"),
        ]);
        assert!(!is_cross_site_request(
            &omitted,
            &origin_form_uri(),
            "https"
        ));
        let explicit = headers(&[
            ("host", "id.example.com:443"),
            ("origin", "https://id.example.com:443"),
        ]);
        assert!(!is_cross_site_request(
            &explicit,
            &origin_form_uri(),
            "https"
        ));
    }

    #[test]
    fn csrf_rejects_malformed_origin_not_rescued_by_referer() {
        let headers = headers(&[
            ("host", "id.example.com"),
            ("origin", "https://id.example.com/admin"),
            ("referer", "https://id.example.com/settings"),
        ]);
        assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
    }

    #[test]
    fn csrf_rejects_malformed_referer_not_rescued_by_fetch_metadata() {
        let headers = headers(&[
            ("host", "id.example.com"),
            ("referer", "https://user@id.example.com/settings"),
            ("sec-fetch-site", "same-origin"),
        ]);
        assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
    }

    #[test]
    fn csrf_treats_trailing_dot_host_as_cross_origin() {
        let dotted_origin = headers(&[
            ("host", "id.example.com"),
            ("origin", "https://id.example.com."),
        ]);
        assert!(is_cross_site_request(
            &dotted_origin,
            &origin_form_uri(),
            "https"
        ));

        let dotted_host = headers(&[
            ("host", "id.example.com."),
            ("origin", "https://id.example.com"),
        ]);
        assert!(is_cross_site_request(
            &dotted_host,
            &origin_form_uri(),
            "https"
        ));

        let matching = headers(&[
            ("host", "id.example.com."),
            ("origin", "https://ID.EXAMPLE.COM."),
        ]);
        assert!(!is_cross_site_request(
            &matching,
            &origin_form_uri(),
            "https"
        ));
    }

    #[test]
    fn csrf_compares_ipv6_authorities_with_effective_port() {
        let same = headers(&[("host", "[::1]:8443"), ("origin", "HTTPS://[::1]:8443")]);
        assert!(!is_cross_site_request(&same, &origin_form_uri(), "https"));
        let mismatch = headers(&[("host", "[::1]:8443"), ("origin", "https://[::1]:9443")]);
        assert!(is_cross_site_request(
            &mismatch,
            &origin_form_uri(),
            "https"
        ));
    }

    #[test]
    fn cors_helpers_keep_default_closed_and_parse_configured_origin() {
        let default_config = CorsConfig::default();
        assert!(cors_origins(&default_config).is_empty());

        let config = CorsConfig {
            allowed_origins: vec!["https://app.example.com".to_string()],
            ..CorsConfig::default()
        };
        assert_eq!(
            cors_origins(&config),
            vec![HeaderValue::from_static("https://app.example.com")]
        );
    }

    #[tokio::test]
    async fn csp_headers_deny_framing_despite_x_frame_options_skip() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use axum::routing::get;
        use tower::ServiceExt;

        let app = Router::new()
            .route("/health", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(csp_headers_layer))
            .layer(axum::middleware::from_fn(security_headers_middleware));

        let req = Request::builder()
            .uri("/health")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let csp = res
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(
            csp.contains("frame-ancestors 'none'"),
            "CSP must deny framing, got: {csp}"
        );
    }

    #[tokio::test]
    async fn csp_headers_preserve_explicit_handler_policy() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{HeaderValue, Request, StatusCode};
        use axum::response::IntoResponse;
        use axum::routing::get;
        use tower::ServiceExt;

        let app = Router::new()
            .route(
                "/confirm",
                get(|| async {
                    let mut response = StatusCode::OK.into_response();
                    response.headers_mut().insert(
                        "content-security-policy",
                        HeaderValue::from_static(
                            "default-src 'none'; script-src 'nonce-test'; frame-ancestors 'none'",
                        ),
                    );
                    response
                }),
            )
            .layer(axum::middleware::from_fn(csp_headers_layer));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/confirm")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.headers()["content-security-policy"],
            "default-src 'none'; script-src 'nonce-test'; frame-ancestors 'none'"
        );
    }

    async fn hsts_get(config: HstsConfig, uri: &str) -> axum::http::Response<axum::body::Body> {
        use tower::ServiceExt;
        let app = axum::Router::new()
            .route("/health", axum::routing::get(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(config, hsts_layer));
        let req = axum::http::Request::builder()
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap();
        app.oneshot(req).await.unwrap()
    }

    fn hsts_value(res: &axum::http::Response<axum::body::Body>) -> &str {
        res.headers()
            .get("strict-transport-security")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn hsts_policy_matrix() {
        use axum::http::StatusCode;
        struct Case {
            name: &'static str,
            config: HstsConfig,
            present: bool,
            contains: &'static [&'static str],
            absent: &'static [&'static str],
        }
        let def = HstsConfig::default();
        let cases = [
            Case {
                name: "defaults",
                config: def.clone(),
                present: true,
                contains: &["max-age=31536000", "includeSubDomains"],
                absent: &["preload"],
            },
            Case {
                name: "disabled",
                config: HstsConfig {
                    enabled: false,
                    ..def.clone()
                },
                present: false,
                contains: &[],
                absent: &[],
            },
            Case {
                name: "custom",
                config: HstsConfig {
                    max_age_seconds: 86400,
                    include_subdomains: false,
                    ..def.clone()
                },
                present: true,
                contains: &["max-age=86400"],
                absent: &["includeSubDomains"],
            },
            Case {
                name: "preload",
                config: HstsConfig {
                    preload: true,
                    ..def
                },
                present: true,
                contains: &["preload"],
                absent: &[],
            },
        ];
        for case in cases {
            let res = hsts_get(case.config, "/health").await;
            assert_eq!(res.status(), StatusCode::OK, "{}", case.name);
            let hsts = hsts_value(&res).to_string();
            assert_eq!(!hsts.is_empty(), case.present, "{} emits", case.name);
            for want in case.contains {
                assert!(
                    hsts.contains(want),
                    "{} carries {want}, got: {hsts}",
                    case.name
                );
            }
            for missing in case.absent {
                assert!(
                    !hsts.contains(missing),
                    "{} omits {missing}, got: {hsts}",
                    case.name
                );
            }
        }
    }

    #[tokio::test]
    async fn hsts_zero_max_age_emits_removal_header() {
        // RFC 6797 section 6.1.1: `max-age=0` removes the stored policy.
        let config = HstsConfig {
            enabled: true,
            max_age_seconds: 0,
            include_subdomains: false,
            preload: false,
        };
        let res = hsts_get(config, "/health").await;
        assert_eq!(hsts_value(&res), "max-age=0");
    }

    #[test]
    fn effective_hsts_config_follows_public_scheme() {
        use qid_core::config::effective_hsts_config;
        assert!(effective_hsts_config(&HstsConfig::default(), "https://id.example.com").enabled);
        assert!(!effective_hsts_config(&HstsConfig::default(), "http://id.example.com").enabled);
    }

    #[tokio::test]
    async fn zero_rtt_rejection_is_case_insensitive() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use axum::routing::get;
        use tower::ServiceExt;

        let app = Router::new()
            .route("/health", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(zero_rtt_rejection_layer));

        async fn status_for(app: Router, name: Option<&str>) -> StatusCode {
            let mut builder = Request::builder().uri("/health");
            if let Some(name) = name {
                builder = builder.header(name, "1");
            }
            let req = builder.body(Body::empty()).unwrap();
            app.oneshot(req).await.unwrap().status()
        }

        assert_eq!(status_for(app.clone(), None).await, StatusCode::OK);
        assert_eq!(
            status_for(app.clone(), Some("early-data")).await,
            StatusCode::TOO_EARLY
        );
        assert_eq!(
            status_for(app.clone(), Some("Early-Data")).await,
            StatusCode::TOO_EARLY
        );
        assert_eq!(
            status_for(app.clone(), Some("EARLY-DATA")).await,
            StatusCode::TOO_EARLY
        );
    }

    #[test]
    fn request_id_accepts_arbitrary_header_safe_value() {
        for value in [
            "req-01HZZZZZZZZZZZZZZZZZZZZZZZ",
            "req+abc/def with spaces",
            "req+abc/def",
        ] {
            let headers = headers(&[("x-request-id", value)]);
            assert_eq!(request_id_from_headers(&headers).as_deref(), Some(value));
        }
    }

    #[test]
    fn request_id_ignores_duplicate_field_lines() {
        let mut headers = headers(&[("x-request-id", "first")]);
        headers.append("x-request-id", HeaderValue::from_static("second"));
        assert!(
            request_id_from_headers(&headers).is_none(),
            "an ambiguous request ID must not be echoed or logged"
        );
    }

    #[tokio::test]
    async fn request_id_layer_echoes_long_header_safe_value() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::Request;
        use axum::routing::get;
        use tower::ServiceExt;

        let value = "x".repeat(1024);
        let app = Router::new()
            .route("/health", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(request_id_layer));
        let req = Request::builder()
            .uri("/health")
            .header("x-request-id", value.clone())
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.headers()["x-request-id"], value);
    }

    #[test]
    fn request_id_rejects_control_characters_and_accepts_long_values() {
        assert!(!valid_request_id(""));
        assert!(!valid_request_id("bad\nvalue"));
        assert!(!valid_request_id("bad\u{7f}value"));
        assert!(valid_request_id(&"x".repeat(1024)));
    }

    #[test]
    fn signature_input_rejects_malformed_time_parameters() {
        let error =
            parse_signature_input("sig1=(\"@method\");alg=\"hmac-sha256\";created=not-a-time")
                .err()
                .expect("malformed created must fail closed");
        assert!(
            error.contains("malformed Signature-Input created parameter"),
            "unexpected error: {error}"
        );

        let error = parse_signature_input("sig1=(\"@method\");alg=\"hmac-sha256\";expires=-1")
            .err()
            .expect("malformed expires must fail closed");
        assert!(
            error.contains("malformed Signature-Input expires parameter"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn signature_input_rejects_quoted_time_parameters() {
        for (key, value) in [("created", "1700000000"), ("expires", "1700003600")] {
            let error = parse_signature_input(&format!(
                "sig1=(\"@method\");alg=\"hmac-sha256\";{key}=\"{value}\""
            ))
            .err()
            .expect("quoted time must fail closed");
            assert!(
                error.contains(&format!("malformed Signature-Input {key} parameter")),
                "unexpected error: {error}"
            );
        }
    }

    #[test]
    fn signature_input_rejects_duplicate_parameters() {
        let error = parse_signature_input(
            "sig1=(\"@method\");alg=\"hmac-sha256\";created=1700000000;created=1700000001",
        )
        .err()
        .expect("duplicate created must fail closed");
        assert!(
            error.contains("duplicate Signature-Input parameter 'created'"),
            "unexpected error: {error}"
        );

        let error = parse_signature_input(
            "sig1=(\"@method\");alg=\"hmac-sha256\";keyid=\"one\";keyid=\"two\"",
        )
        .err()
        .expect("duplicate keyid must fail closed");
        assert!(
            error.contains("duplicate Signature-Input parameter 'keyid'"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn signature_header_accepts_rfc9421_byte_sequence_dictionary() {
        let signature = base64::engine::general_purpose::STANDARD.encode(b"signature-bytes");
        let parsed = parse_signature_header(&format!("sig1=:{signature}:"), "sig1").unwrap();
        assert_eq!(parsed, b"signature-bytes");
    }

    #[test]
    fn dictionary_parsers_reject_bare_selected_members() {
        // A Structured Fields bare member is Boolean true. Parameters may
        // follow it, but its key is still the selected key and must be counted.
        for header in [
            "sig1,sig1=:aGk=:",
            "sig1=:aGk=:,sig1",
            "sig1;a=1",
            "sig1;a=1,sig1=:aGk=:",
            "sig1=:aGk=:,sig1;a=1",
        ] {
            let Err(error) = parse_signature_header(header, "sig1") else {
                panic!("bare selected Signature member must fail closed: {header}");
            };
            assert!(
                error.contains("invalid Signature label 'sig1' member")
                    || error.contains("duplicate Signature label 'sig1'"),
                "unexpected error for {header}: {error}"
            );
        }
        for header in [
            "sha-256,sha-256=:aGk=:",
            "sha-256=:aGk=:,sha-256",
            "sha-256;a=1",
            "sha-256;a=1,sha-256=:aGk=:",
            "sha-256=:aGk=:,sha-256;a=1",
        ] {
            let Err(error) = parse_content_digest_header(header) else {
                panic!("bare selected content-digest member must fail closed: {header}");
            };
            assert!(
                error.contains("invalid content-digest sha-256 member")
                    || error.contains("duplicate content-digest sha-256 member"),
                "unexpected error for {header}: {error}"
            );
        }
    }

    #[test]
    fn dictionary_parsers_accept_parameters_on_selected_items() {
        assert_eq!(
            parse_signature_header("sig1=:aGk=:;a=1", "sig1").unwrap(),
            b"hi"
        );
        assert_eq!(
            parse_content_digest_header("sha-256=:aGk=:;a=1").unwrap(),
            b"hi"
        );
    }

    #[test]
    fn signature_header_rejects_duplicate_dictionary_label() {
        let Err(error) = parse_signature_header("sig1=:aGk=:,sig1=:aGk=:", "sig1") else {
            panic!("duplicate label must fail closed");
        };
        assert!(
            error.contains("duplicate Signature label 'sig1'"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn content_digest_rejects_duplicate_sha256_member() {
        let Err(error) = parse_content_digest_header("sha-256=:aGk=:,sha-256=:aGk=:") else {
            panic!("duplicate digest member must fail closed");
        };
        assert!(
            error.contains("duplicate content-digest sha-256 member"),
            "unexpected error: {error}"
        );
    }

    fn hmac_only_config() -> HttpMessageSignatureConfig {
        HttpMessageSignatureConfig {
            shared_secret: b"test-secret-32-bytes-long-for-hmac".to_vec(),
            require_content_digest: false,
            ..HttpMessageSignatureConfig::default()
        }
    }

    #[test]
    fn http_signature_authority_keeps_single_host_in_base() {
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("https://example.com/path")
            .header("host", "example.com")
            .body(axum::body::Body::empty())
            .unwrap();
        let parsed = parse_signature_input("sig1=(\"@authority\");alg=\"hmac-sha256\"").unwrap();
        let base = build_signature_base(&req, &parsed).unwrap();
        assert!(
            base.contains("\"@authority\": example.com"),
            "unexpected base: {base}"
        );
    }

    #[test]
    fn http_signature_rejects_duplicate_authority_host() {
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("https://example.com/path")
            .header("host", "example.com")
            .header("host", "other.example.com")
            .body(axum::body::Body::empty())
            .unwrap();
        let error = verify_http_message_signature(
            &req,
            "sig1=(\"@authority\");alg=\"hmac-sha256\"",
            "sig1=:aGk=:",
            &hmac_only_config(),
        )
        .expect_err("duplicate host must fail closed");
        assert!(
            error.contains("multiple host headers"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn http_signature_rejects_non_utf8_authority_host() {
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("https://example.com/path")
            .header(HOST, HeaderValue::from_bytes(&[0xff]).unwrap())
            .body(axum::body::Body::empty())
            .unwrap();
        let error = verify_http_message_signature(
            &req,
            "sig1=(\"@authority\");alg=\"hmac-sha256\"",
            "sig1=:aGk=:",
            &hmac_only_config(),
        )
        .expect_err("non-UTF-8 host must fail closed");
        assert!(
            error.contains("host header is not valid UTF-8"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn http_signature_assembly_rejects_unusable_public_keys() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let short = URL_SAFE_NO_PAD.encode([0; 16]);
        let zero = URL_SAFE_NO_PAD.encode([0; 32]);
        for json in [
            serde_json::json!({"kty":"OKP", "crv":"Ed25519", "x":short}).to_string(),
            serde_json::json!({"kty":"EC", "crv":"P-256", "x":zero, "y":zero}).to_string(),
            "{invalid".to_string(),
        ] {
            let server = serde_json::from_value(serde_json::json!({
                "listen": "127.0.0.1:8443", "public_base_url": "https://example.com",
                "http_message_signatures": {"enabled": true, "keys": [
                    {"key_id": "broken-signer", "public_key_jwk": json}
                ]}
            }))
            .unwrap();
            let err = HttpMessageSignatureConfig::for_server_config(&server)
                .unwrap_err()
                .to_string();
            assert!(err.contains("broken-signer"));
            assert!(!err.contains(&short) && !err.contains(&json));
        }
    }

    #[test]
    fn http_signature_verifies_public_keys_and_binds_algorithm_to_keyid() {
        use base64::engine::general_purpose::STANDARD;
        use ed25519_dalek::{Signer as _, pkcs8::DecodePrivateKey as _};
        let mut req = axum::http::Request::builder()
            .uri("https://example.com/path")
            .header("host", "example.com")
            .header(
                "content-digest",
                "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
            )
            .body(axum::body::Body::empty())
            .unwrap();
        for (alg, pair) in [
            (
                "ed25519",
                qid_crypto::jwk::generate_eddsa("signer").unwrap(),
            ),
            (
                "ecdsa-p256-sha256",
                qid_crypto::jwk::generate_es256("signer").unwrap(),
            ),
        ] {
            let server = serde_json::from_value(serde_json::json!({
                "listen": "127.0.0.1:8443", "public_base_url": "https://example.com",
                "http_message_signatures": {"enabled": true, "keys": [
                    {"key_id": "mac", "shared_secret": "s".repeat(32)},
                    {"key_id": "signer", "public_key_jwk": serde_json::to_string(&pair.public_jwk).unwrap()}
                ]}
            })).unwrap();
            let config = HttpMessageSignatureConfig::for_server_config(&server).unwrap();
            let input = format!(
                r#"sig1=("@method" "@authority" "@path" "content-digest");keyid="signer";alg="{alg}";created={}"#,
                qid_core::util::now_seconds()
            );
            let base = build_signature_base(&req, &parse_signature_input(&input).unwrap()).unwrap();
            let bytes = if alg == "ed25519" {
                let key = ed25519_dalek::SigningKey::from_pkcs8_pem(&pair.private_pem).unwrap();
                key.sign(base.as_bytes()).to_bytes().to_vec()
            } else {
                let key = p256::ecdsa::SigningKey::from_pkcs8_pem(&pair.private_pem).unwrap();
                let sig: p256::ecdsa::Signature = key.sign(base.as_bytes());
                sig.to_bytes().to_vec()
            };
            let signature = format!("sig1=:{}:", STANDARD.encode(bytes));
            verify_http_message_signature(&req, &input, &signature, &config).unwrap();
            for wrong in [
                input.replace("signer", "mac"),
                input.replace(alg, "hmac-sha256"),
            ] {
                assert!(
                    verify_http_message_signature(&req, &wrong, &signature, &config)
                        .unwrap_err()
                        .contains("not allowed")
                );
            }
            *req.method_mut() = axum::http::Method::POST;
            assert!(
                verify_http_message_signature(&req, &input, &signature, &config)
                    .unwrap_err()
                    .contains("mismatch")
            );
            *req.method_mut() = axum::http::Method::GET;
        }
    }

    #[test]
    fn http_signature_rejects_non_hmac_algorithm() {
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("https://example.com/path")
            .header("host", "example.com")
            .body(axum::body::Body::empty())
            .unwrap();
        let config = HttpMessageSignatureConfig {
            shared_secret: b"test-secret-32-bytes-long-for-hmac".to_vec(),
            ..HttpMessageSignatureConfig::default()
        };
        let err = verify_http_message_signature(
            &req,
            "sig1=(\"@method\" \"@path\");alg=\"rsa-pss-sha512\";created=1700000000",
            "sig1=:aGk=:",
            &config,
        )
        .expect_err("non-HMAC must fail closed");
        assert!(err.contains("not allowed"), "unexpected error: {err}");
    }

    #[test]
    fn http_signature_rejects_unsupported_component() {
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("https://example.com/path")
            .header("host", "example.com")
            .header("content-digest", "sha-256=:aGk=:")
            .body(axum::body::Body::empty())
            .unwrap();
        let config = HttpMessageSignatureConfig {
            shared_secret: b"test-secret-32-bytes-long-for-hmac".to_vec(),
            ..HttpMessageSignatureConfig::default()
        };
        let err = verify_http_message_signature(
            &req,
            "sig1=(\"@method\" \"@query\" \"content-digest\");alg=\"hmac-sha256\"",
            "sig1=:aGk=:",
            &config,
        )
        .expect_err("unsupported component must fail closed");
        assert!(
            err.contains("unsupported covered component"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn http_signature_fails_closed_without_secret() {
        let config = HttpMessageSignatureConfig::default();
        assert!(
            config.shared_secret.is_empty(),
            "default must not carry a placeholder secret"
        );
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("https://example.com/path")
            .header("host", "example.com")
            .header("content-digest", "sha-256=:aGk=:")
            .body(axum::body::Body::empty())
            .unwrap();
        let err = verify_http_message_signature(
            &req,
            "sig1=(\"@method\" \"@path\" \"content-digest\");alg=\"hmac-sha256\"",
            "sig1=:aGk=:",
            &config,
        )
        .expect_err("unconfigured secret must fail closed");
        assert!(err.contains("not configured"), "unexpected error: {err}");
    }

    #[test]
    fn content_digest_must_match_body_bytes() {
        use sha2::{Digest, Sha256};

        let body = br#"{"ok":true}"#;
        let digest = Sha256::digest(body);
        let header = format!(
            "sha-256=:{}:",
            base64::engine::general_purpose::STANDARD.encode(digest)
        );
        let headers = headers(&[("content-digest", &header)]);

        verify_content_digest_header(&headers, body).unwrap();
        assert!(verify_content_digest_header(&headers, br#"{"ok":false}"#).is_err());
    }

    #[test]
    fn route_body_limit_selects_first_match_and_clamps_to_global_cap() {
        let config = HttpMessageSignatureConfig {
            max_body_bytes: usize::MAX,
            route_max_body_bytes: vec![
                HttpMessageSignatureRouteBodyLimit {
                    path_template: "/thing/:id".to_string(),
                    max_body_bytes: 64,
                },
                HttpMessageSignatureRouteBodyLimit {
                    path_template: "/thing/:id".to_string(),
                    max_body_bytes: 4096,
                },
                HttpMessageSignatureRouteBodyLimit {
                    path_template: "/empty".to_string(),
                    max_body_bytes: 0,
                },
            ],
            ..HttpMessageSignatureConfig::default()
        };
        // First matching override wins.
        assert_eq!(effective_body_limit(&config, "/thing/123"), 64);
        // Segment counts must match; the override does not leak sideways.
        assert_eq!(
            effective_body_limit(&config, "/thing/123/extra"),
            CONTENT_DIGEST_MAX_BODY_BYTES
        );
        // A zero budget fails closed for any non-empty body.
        assert_eq!(effective_body_limit(&config, "/empty"), 0);
        // Overrides above the global buffering cap clamp to the cap.
        let uncapped = HttpMessageSignatureConfig {
            route_max_body_bytes: vec![HttpMessageSignatureRouteBodyLimit {
                path_template: "/big".to_string(),
                max_body_bytes: usize::MAX,
            }],
            ..HttpMessageSignatureConfig::default()
        };
        assert_eq!(
            effective_body_limit(&uncapped, "/big"),
            CONTENT_DIGEST_MAX_BODY_BYTES
        );
        assert_eq!(
            effective_body_limit(&uncapped, "/other"),
            CONTENT_DIGEST_MAX_BODY_BYTES
        );
    }

    fn signing_secret() -> Vec<u8> {
        b"test-secret-32-bytes-long-for-hmac".to_vec()
    }

    fn signed_route_config() -> HttpMessageSignatureConfig {
        HttpMessageSignatureConfig {
            shared_secret: signing_secret(),
            max_body_bytes: CONTENT_DIGEST_MAX_BODY_BYTES,
            route_max_body_bytes: vec![HttpMessageSignatureRouteBodyLimit {
                path_template: "/thing/:id".to_string(),
                max_body_bytes: 64,
            }],
            ..HttpMessageSignatureConfig::default()
        }
    }

    /// Sign a test request exactly the way production edge clients do:
    /// `content-digest` over the raw bytes plus an HMAC-SHA256 signature
    /// covering `@method`, `@path` and `content-digest`.
    fn sign_test_request(req: &mut Request, body: &[u8]) {
        use hmac::{Hmac, Mac};
        use sha2::{Digest, Sha256};

        let digest = Sha256::digest(body);
        let content_digest = format!(
            "sha-256=:{}:",
            base64::engine::general_purpose::STANDARD.encode(digest)
        );
        req.headers_mut().insert(
            "content-digest",
            HeaderValue::from_str(&content_digest).unwrap(),
        );
        let created = qid_core::util::now_seconds();
        let input = format!(
            "sig1=(\"@method\" \"@path\" \"content-digest\");alg=\"hmac-sha256\";created={created}"
        );
        let parsed = parse_signature_input(&input).unwrap();
        let base = build_signature_base(req, &parsed).unwrap();
        let mut mac = Hmac::<Sha256>::new_from_slice(&signing_secret()).unwrap();
        mac.update(base.as_bytes());
        // The colon-wrapped byte-sequence form decodes as standard base64.
        let signature =
            base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
        req.headers_mut()
            .insert("signature-input", HeaderValue::from_str(&input).unwrap());
        req.headers_mut().insert(
            "signature",
            HeaderValue::from_str(&format!("sig1=:{signature}:")).unwrap(),
        );
    }

    fn signed_post(uri: &str, body: Vec<u8>, with_content_length: bool) -> Request {
        let len = body.len();
        let mut builder = Request::builder().method("POST").uri(uri);
        if with_content_length {
            builder = builder.header("content-length", len.to_string());
        }
        let mut req = builder.body(Body::from(body.clone())).unwrap();
        sign_test_request(&mut req, &body);
        req
    }

    #[tokio::test]
    async fn signed_ingress_route_body_limit_returns_413_before_handler() {
        use axum::Router;
        use axum::routing::post;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use tower::ServiceExt;

        let thing_reached = Arc::new(AtomicBool::new(false));
        let other_reached = Arc::new(AtomicBool::new(false));
        let thing_flag = thing_reached.clone();
        let other_flag = other_reached.clone();
        let app = Router::new()
            .route(
                "/thing/:id",
                post(move || {
                    let flag = thing_flag.clone();
                    async move {
                        flag.store(true, Ordering::SeqCst);
                        "ok"
                    }
                }),
            )
            .route(
                "/other",
                post(move || {
                    let flag = other_flag.clone();
                    async move {
                        flag.store(true, Ordering::SeqCst);
                        "ok"
                    }
                }),
            )
            .route_layer(axum::middleware::from_fn_with_state(
                signed_route_config(),
                http_message_signatures_layer,
            ));

        // Over budget with a declared Content-Length fails fast with 413.
        let over = vec![b'x'; 128];
        let response = app
            .clone()
            .oneshot(signed_post(
                "http://example.com/thing/123",
                over.clone(),
                true,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            !thing_reached.load(Ordering::SeqCst),
            "over-budget body must not reach the handler"
        );

        // Over budget without a declared length is capped while streaming.
        let response = app
            .clone()
            .oneshot(signed_post(
                "http://example.com/thing/123",
                over.clone(),
                false,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            !thing_reached.load(Ordering::SeqCst),
            "chunked over-budget body must not reach the handler"
        );

        // Within budget a correctly signed body still reaches the handler.
        let within = vec![b'y'; 32];
        let response = app
            .clone()
            .oneshot(signed_post("http://example.com/thing/123", within, true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            thing_reached.load(Ordering::SeqCst),
            "within-budget body must reach the handler"
        );

        // The same body size on a route without an override still reaches
        // its handler, preserving every other endpoint.
        let response = app
            .oneshot(signed_post("http://example.com/other", over, true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            other_reached.load(Ordering::SeqCst),
            "non-override routes keep the previous budget"
        );
    }

    #[tokio::test]
    async fn production_signed_assembly_stops_first_read_at_dcr_budget() {
        // The production daemon builds its signed-ingress layer through
        // `for_server_config`; exercise exactly that assembly with a
        // frame-counting body (no declared length, far more bytes than
        // the DCR budget) and prove the first reader stops at the route
        // budget instead of buffering the offered stream.
        use axum::Router;
        use axum::routing::post;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        use tower::ServiceExt;

        const FRAME: usize = 8192;
        const BUDGET: usize = 10_000;
        let server = qid_core::config::ServerConfig {
            listen: "127.0.0.1:0".to_string(),
            public_base_url: "https://id.example.com".to_string(),
            tls: None,
            notification: None,
            http_message_signatures: qid_core::config::HttpMessageSignaturesConfig::default(),
            cors: CorsConfig::default(),
            paths: ServerPaths::default(),
            hsts: Default::default(),
            quic: Default::default(),
            max_dcr_request_bytes: BUDGET,
            dcr_registration_access_token_ttl_seconds:
                qid_core::config::DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS,
            trust_chain_max_depth: qid_core::config::DEFAULT_FEDERATION_TRUST_CHAIN_MAX_DEPTH,
        };
        let assembly = HttpMessageSignatureConfig::for_server_config(&server).unwrap();
        assert_eq!(assembly.max_body_bytes, CONTENT_DIGEST_MAX_BODY_BYTES);
        assert_eq!(assembly.route_max_body_bytes.len(), 2);
        assert!(
            assembly
                .route_max_body_bytes
                .iter()
                .all(|entry| entry.max_body_bytes == BUDGET),
            "both DCR routes carry the configured request-byte budget"
        );
        assert!(assembly.require_content_digest);

        let reached = Arc::new(AtomicBool::new(false));
        let reached_flag = reached.clone();
        let dcr_path = server.paths.dynamic_client_registration.clone();
        let app = Router::new()
            .route(
                &dcr_path,
                post(move || {
                    let flag = reached_flag.clone();
                    async move {
                        flag.store(true, Ordering::SeqCst);
                        "ok"
                    }
                }),
            )
            .route_layer(axum::middleware::from_fn_with_state(
                assembly,
                http_message_signatures_layer,
            ));

        let yielded = Arc::new(AtomicUsize::new(0));
        let yielded_counter = yielded.clone();
        let stream = futures_util::stream::unfold(
            (yielded_counter.clone(), 0usize),
            |(counter, produced)| async move {
                // Offer 64 frames (512 KiB) unless the reader stops first.
                const MAX_FRAMES: usize = 64;
                if produced >= MAX_FRAMES {
                    return None;
                }
                counter.fetch_add(FRAME, Ordering::SeqCst);
                Some((
                    Ok::<Vec<u8>, std::io::Error>(vec![b'x'; FRAME]),
                    (counter, produced + 1),
                ))
            },
        );
        let request = axum::http::Request::builder()
            .method("POST")
            .uri(format!("http://example.com{dcr_path}"))
            .header("signature-input", "sig1=(\"@method\")")
            .header("signature", "sig1=:aGk=:")
            .body(axum::body::Body::from_stream(stream))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            !reached.load(Ordering::SeqCst),
            "over-budget stream must not reach the handler"
        );
        let drawn = yielded.load(Ordering::SeqCst);
        assert!(
            drawn > 0 && drawn <= BUDGET + FRAME,
            "first read must stop at the route budget (drawn {drawn} bytes, budget {BUDGET}, frame {FRAME})"
        );
    }

    #[test]
    fn duplicate_signature_and_digest_headers_fail_closed() {
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("https://example.com/path")
            .header("signature-input", "sig1=(\"@method\")")
            .header("signature-input", "sig2=(\"@path\")")
            .header("signature", "sig1=:aGk=:")
            .body(axum::body::Body::empty())
            .unwrap();
        let error = read_signature_headers(&req).unwrap_err();
        assert!(
            error.contains("multiple signature-input headers"),
            "unexpected error: {error}"
        );

        let req = axum::http::Request::builder()
            .method("GET")
            .uri("https://example.com/path")
            .header("signature-input", "sig1=(\"@method\")")
            .header("signature", "sig1=:aGk=:")
            .header("signature", "sig2=:aGk=:")
            .body(axum::body::Body::empty())
            .unwrap();
        let error = read_signature_headers(&req).unwrap_err();
        assert!(
            error.contains("multiple signature headers"),
            "unexpected error: {error}"
        );

        let mut headers = headers(&[("content-digest", "sha-256=:aGk=:")]);
        headers.append("content-digest", HeaderValue::from_static("sha-256=:aGk=:"));
        let error = verify_content_digest_header(&headers, b"hi").unwrap_err();
        assert!(
            error.contains("multiple content-digest headers"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn csrf_exempt_paths_cover_oauth_backchannel_but_not_approvals_or_sessions() {
        use qid_core::config::ServerPaths;

        let paths = ServerPaths::default();
        assert!(is_csrf_exempt_path(&paths.token, &paths));
        assert!(is_csrf_exempt_path(&paths.introspect, &paths));
        assert!(is_csrf_exempt_path(&paths.revoke, &paths));
        assert!(is_csrf_exempt_path(&paths.par, &paths));
        assert!(is_csrf_exempt_path(&paths.device_authorization, &paths));
        assert!(is_csrf_exempt_path(
            &paths.backchannel_authentication,
            &paths
        ));
        assert!(is_csrf_exempt_path(
            &paths.dynamic_client_registration,
            &paths
        ));
        assert!(is_csrf_exempt_path("/oauth2/challenge", &paths));
        assert!(is_csrf_exempt_path("/oauth2/register/my-client", &paths));
        // Nested paths under the management prefix stay protected; only a
        // single concrete `:client_id` segment is exempt.
        assert!(!is_csrf_exempt_path("/oauth2/register/foo/bar", &paths));
        assert!(!is_csrf_exempt_path("/oauth2/register/", &paths));

        let device_approve = format!("{}/approve", paths.device_authorization);
        assert!(!is_csrf_exempt_path(&device_approve, &paths));
        let ciba_approve = format!("{}/approve", paths.backchannel_authentication);
        assert!(!is_csrf_exempt_path(&ciba_approve, &paths));

        assert!(!is_csrf_exempt_path(&paths.auth_session_refresh, &paths));
        assert!(!is_csrf_exempt_path(&paths.auth_password, &paths));
        assert!(!is_csrf_exempt_path(
            &paths.auth_email_magic_link_send,
            &paths
        ));
        assert!(!is_csrf_exempt_path(
            &paths.auth_email_magic_link_verify,
            &paths
        ));
        // The AAuth person-token agent entrypoint is exempt as a
        // signature-authenticated route, while the browser-session
        // interaction and consent routes stay under CSRF protection.
        assert!(is_csrf_exempt_path("/person-token", &paths));
        assert!(!is_csrf_exempt_path("/person-token/interaction", &paths));
        assert!(!is_csrf_exempt_path("/person-token/pending/abc", &paths));
        assert!(!is_csrf_exempt_path("/person-token/consents", &paths));
        assert!(!is_csrf_exempt_path(
            "/person-token/consents/revoke",
            &paths
        ));
        assert!(!is_csrf_exempt_path(&paths.authorize, &paths));
        assert!(!is_csrf_exempt_path(&paths.logout, &paths));

        let mut custom = paths.clone();
        custom.token = "/custom/token".to_string();
        assert!(is_csrf_exempt_path("/custom/token", &custom));
        assert!(!is_csrf_exempt_path("/oauth2/token", &custom));
    }

    #[test]
    fn csrf_exempt_dcr_management_matches_template_segment_wise() {
        use qid_core::config::ServerPaths;

        let paths = ServerPaths {
            dynamic_client_registration: "/api/clients".to_string(),
            dynamic_client_registration_management: "/api/:realm/register/:client_id".to_string(),
            ..ServerPaths::default()
        };

        // Concrete management instance is exempt.
        assert!(is_csrf_exempt_path(
            "/api/customers/register/my-client",
            &paths
        ));
        // Unrelated paths sharing the leading `/api` prefix stay protected,
        // including the session route from the failing scenario.
        assert!(!is_csrf_exempt_path(
            "/api/v1/customers/auth/session/refresh",
            &paths
        ));
        assert!(!is_csrf_exempt_path(
            "/api/customers/auth/session/refresh",
            &paths
        ));
        // Wrong segment count or empty param stays protected.
        assert!(!is_csrf_exempt_path(
            "/api/customers/register/my-client/extra",
            &paths
        ));
        assert!(!is_csrf_exempt_path("/api/customers/register/", &paths));
        assert!(!is_csrf_exempt_path("/api/customers/register", &paths));
        assert!(!is_csrf_exempt_path("/api/other/register", &paths));

        // Non-templated management path requires an exact match.
        let exact = ServerPaths {
            dynamic_client_registration_management: "/custom/register/manage".to_string(),
            ..ServerPaths::default()
        };
        assert!(is_csrf_exempt_path("/custom/register/manage", &exact));
        assert!(!is_csrf_exempt_path(
            "/custom/register/manage/extra",
            &exact
        ));
        assert!(!is_csrf_exempt_path("/custom/register", &exact));
    }

    #[tokio::test]
    async fn composed_router_allows_spa_token_but_protects_session() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{HeaderMap, Request, StatusCode};
        use axum::routing::post;
        use tower::ServiceExt;

        use qid_core::config::{CorsConfig, HstsConfig, ServerPaths};

        // Mirrors config/usecases/01-getting-started/oidc-spa-pkce.yaml CORS.
        let paths = ServerPaths::default();
        let cors = CorsConfig {
            allowed_origins: vec!["https://spa.example.com".to_string()],
            allowed_methods: vec!["GET".to_string(), "POST".to_string(), "OPTIONS".to_string()],
            allowed_headers: vec![
                "authorization".to_string(),
                "content-type".to_string(),
                "dpop".to_string(),
            ],
            allow_credentials: true,
        };
        let token_path = paths.token.clone();
        let session_template = paths.auth_session_refresh.clone();
        let session_concrete = session_template.replace(":realm", "customers");
        let token_uri = format!("https://id.example.com{token_path}");
        let session_uri = format!("https://id.example.com{session_concrete}");

        // Daemon layer order (inner to outer): CSRF, CSP, 0-RTT, HSTS,
        // security headers, CORS. Request-ID/metrics/mTLS are omitted here;
        // they do not affect the CORS/CSRF composition.
        let app = Router::new()
            .route(&token_path, post(|| async { "token-ok" }))
            .route(&session_template, post(|| async { "session-ok" }))
            .layer(axum::middleware::from_fn_with_state(
                CsrfConfig::new(paths.clone(), "https"),
                csrf_protection_layer,
            ))
            .layer(axum::middleware::from_fn(csp_headers_layer))
            .layer(axum::middleware::from_fn(zero_rtt_rejection_layer))
            .layer(axum::middleware::from_fn_with_state(
                HstsConfig::default(),
                hsts_layer,
            ))
            .layer(axum::middleware::from_fn(security_headers_middleware))
            .layer(cors_layer(&cors));

        async fn send(
            app: Router,
            method: &str,
            uri: &str,
            origin: Option<&str>,
            extra: &[(&str, &str)],
        ) -> (StatusCode, HeaderMap) {
            let mut builder = Request::builder().method(method).uri(uri);
            builder = builder.header("host", "id.example.com");
            if let Some(origin) = origin {
                builder = builder.header("origin", origin);
            }
            for (name, value) in extra {
                builder = builder.header(*name, *value);
            }
            let req = builder.body(Body::empty()).unwrap();
            let res = app.oneshot(req).await.unwrap();
            (res.status(), res.headers().clone())
        }

        fn allow_origin(headers: &HeaderMap) -> Option<String> {
            headers
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned)
        }

        // Preflight from the configured SPA origin succeeds with ACAO.
        let (status, headers) = send(
            app.clone(),
            "OPTIONS",
            &token_uri,
            Some("https://spa.example.com"),
            &[
                ("access-control-request-method", "POST"),
                ("access-control-request-headers", "content-type"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            allow_origin(&headers).as_deref(),
            Some("https://spa.example.com")
        );

        // Configured SPA origin reaches the token handler with ACAO.
        let (status, headers) = send(
            app.clone(),
            "POST",
            &token_uri,
            Some("https://spa.example.com"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            allow_origin(&headers).as_deref(),
            Some("https://spa.example.com")
        );

        // Denied origin still reaches the token handler (no cookie to protect)
        // but CORS withholds ACAO so the browser blocks the read.
        let (status, headers) = send(
            app.clone(),
            "POST",
            &token_uri,
            Some("https://evil.example.com"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(allow_origin(&headers).is_none());

        // Same-origin and machine token posts succeed.
        let (status, _) = send(
            app.clone(),
            "POST",
            &token_uri,
            Some("https://id.example.com"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = send(app.clone(), "POST", &token_uri, None, &[]).await;
        assert_eq!(status, StatusCode::OK);

        // Session operations stay fail-closed even for the allowed CORS origin.
        let (status, headers) = send(
            app.clone(),
            "POST",
            &session_uri,
            Some("https://spa.example.com"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            allow_origin(&headers).as_deref(),
            Some("https://spa.example.com")
        );

        // Denied session origin is also forbidden.
        let (status, _) = send(
            app.clone(),
            "POST",
            &session_uri,
            Some("https://evil.example.com"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Same-origin session post reaches the handler.
        let (status, _) = send(
            app.clone(),
            "POST",
            &session_uri,
            Some("https://id.example.com"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
}
