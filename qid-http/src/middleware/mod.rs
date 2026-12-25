//! HTTP middleware primitives.
//!
//! Provides request id, trace logging, CORS, CSRF protection, CSP and security headers.

use axum::extract::{Request, State};
use axum::http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri,
    header::{CONTENT_SECURITY_POLICY, COOKIE, HOST, ORIGIN, REFERER, STRICT_TRANSPORT_SECURITY},
    uri::Authority,
};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use qid_core::config::{CorsConfig, HstsConfig, ServerPaths};
use qid_core::util::has_valid_percent_escapes;
use tower_http::cors::{AllowHeaders, AllowOrigin, CorsLayer};
use tracing::{Instrument, info, warn};
use url::{Origin, Url};

use crate::security_headers::apply_security_headers;
use crate::sole_header_value;
use std::{collections::HashSet, sync::Arc};

mod http_message_signatures;

pub use http_message_signatures::{
    HttpMessageSignatureConfig, HttpMessageSignatureKey, HttpMessageSignatureRouteBodyLimit,
    http_message_signatures_layer,
};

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

/// State for same-origin CSRF protection: configured paths, the authoritative
/// scheme, and browser-session cookie names. Unsafe requests carrying one of
/// these cookies require at least one browser provenance header; requests
/// without them may omit browser metadata.
#[derive(Clone, Debug)]
pub struct CsrfConfig {
    paths: ServerPaths,
    public_scheme: String,
    session_cookie_names: Arc<HashSet<String>>,
}

impl CsrfConfig {
    /// `session_cookie_names` are ambient browser-session cookie names from
    /// the deployment's realm configuration.
    pub fn new<I, S>(paths: ServerPaths, public_scheme: &str, session_cookie_names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            paths,
            public_scheme: public_scheme.to_string(),
            session_cookie_names: Arc::new(
                session_cookie_names.into_iter().map(Into::into).collect(),
            ),
        }
    }
}

/// CSRF protection that exempts non-cookie OAuth routes.
///
/// Wire with `axum::middleware::from_fn_with_state(CsrfConfig::new(..), ..)`
/// so configured `server.paths`, public scheme, and realm session-cookie
/// names are honoured. Approval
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
    let protected_mutation = is_state_changing_method(req.method())
        && !is_csrf_exempt_path(req.uri().path(), &config.paths);
    let cross_site = protected_mutation
        && is_cross_site_request(req.headers(), req.uri(), config.public_scheme.as_str());
    let session_cookie_without_provenance = protected_mutation
        && has_session_cookie(req.headers(), &config.session_cookie_names)
        && !has_browser_provenance(req.headers());
    if cross_site || session_cookie_without_provenance {
        warn!(
            method = %req.method(),
            path = %req.uri().path(),
            "CSRF check rejected cross-site or unproven session request"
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

fn has_browser_provenance(headers: &HeaderMap) -> bool {
    headers.contains_key(&ORIGIN)
        || headers.contains_key(&REFERER)
        || headers.contains_key("sec-fetch-site")
}

/// Detect a configured ambient browser-session cookie without parsing values.
/// When names are configured, invalid Cookie bytes fail closed because their
/// contents cannot be ruled out.
fn has_session_cookie(headers: &HeaderMap, cookie_names: &HashSet<String>) -> bool {
    if cookie_names.is_empty() {
        return false;
    }
    headers.get_all(&COOKIE).iter().any(|header| {
        let Ok(value) = header.to_str() else {
            return true;
        };
        value.split(';').any(|cookie| {
            cookie.trim().split_once('=').is_some_and(|(name, _)| {
                cookie_names.iter().any(|expected| name.trim() == expected)
            })
        })
    })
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

#[cfg(test)]
mod tests;
