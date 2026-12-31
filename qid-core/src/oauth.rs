//! Shared OAuth request types and validation helpers.

pub mod cimd;

use crate::{
    config::{OAuthResourceServerConfig, PepRegistrationConfig, RealmConfig},
    error::{QidError, QidResult},
    jwt::JwtClaims,
    models::Client,
    web::sole_header_value,
};
use axum::http::{
    HeaderMap,
    header::{self, AsHeaderName},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Display;

/// Supported OAuth/OIDC authorization parameters, shared by the authorization
/// endpoint and PAR intake/storage.
#[derive(Debug, Deserialize, Serialize)]
pub struct AuthorizeRequest {
    pub request: Option<String>,
    pub client_id: Option<String>,
    pub response_type: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub response_mode: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
    pub authorization_details: Option<serde_json::Value>,
    pub nonce: Option<String>,
    pub prompt: Option<String>,
    /// A reference accepted at the authorization endpoint, not a pushed parameter.
    #[serde(skip_serializing)]
    pub request_uri: Option<String>,
    pub max_age: Option<u64>,
    /// OIDC acr_values parameter (space-separated list of ACR values).
    pub acr_values: Option<String>,
    /// OIDC claims parameter (JSON). Used to extract essential acr.
    pub claims: Option<String>,
    /// RFC 9449 section 10 DPoP public-key thumbprint bound to the code.
    /// Direct authorize and PAR accept it; PAR may also derive it from a
    /// validated DPoP proof header.
    pub dpop_jkt: Option<String>,
}

/// Use-side binding of a persisted grant to the live client registration.
///
/// A document identity never matches a registered client, even when the
/// public identifier is reused.
pub fn client_registration_matches(record: Option<&str>, client: &Client) -> bool {
    record.is_some_and(|id| !id.is_empty() && id == client.id)
}

/// Grant types qid can redeem at the token endpoint. Registration and static
/// client configuration share this set so that every configured grant is
/// redeemable.
pub fn is_supported_grant_type(grant_type: &str) -> bool {
    matches!(
        grant_type,
        "authorization_code"
            | "client_credentials"
            | "refresh_token"
            | "urn:ietf:params:oauth:grant-type:token-exchange"
            | "urn:ietf:params:oauth:grant-type:jwt-bearer"
            | "urn:ietf:params:oauth:grant-type:saml2-bearer"
            | "urn:ietf:params:oauth:grant-type:device_code"
            | "urn:openid:params:grant-type:ciba"
    )
}

/// Reason a redirect URI was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectUriError {
    /// The URI contains a `*` wildcard.
    Wildcard,
    /// The URI is not a valid URL; the payload is the parser error.
    InvalidUrl(String),
    /// The URI contains a fragment.
    Fragment,
    /// The URI uses a scheme other than HTTPS without true loopback HTTP.
    InsecureScheme,
}

/// Response parameters qid appends to redirect URIs. A registered URI that
/// already carries one would let the client's value collide with qid's.
const RESERVED_REDIRECT_QUERY_KEYS: [&str; 6] = [
    "code",
    "state",
    "iss",
    "error",
    "error_description",
    "response",
];

/// Validate a redirect URI: no `*` wildcards, a valid URL without userinfo or
/// a fragment, no reserved response parameter in its query, and HTTPS except
/// for true loopback HTTP (`localhost`, `127.0.0.0/8`, or `::1`).
pub fn validate_redirect_uri(redirect_uri: &str) -> Result<(), RedirectUriError> {
    validate_redirect_uri_url(redirect_uri).map(|_| ())
}

/// Validate a redirect URI and return the checked URL so callers can apply
/// further policy without parsing the same string twice. The original text
/// remains available to the caller for storage and exact comparison.
pub fn validate_redirect_uri_url(redirect_uri: &str) -> Result<url::Url, RedirectUriError> {
    if redirect_uri.contains('*') {
        return Err(RedirectUriError::Wildcard);
    }
    let parsed =
        url::Url::parse(redirect_uri).map_err(|e| RedirectUriError::InvalidUrl(e.to_string()))?;
    if parsed.fragment().is_some() {
        return Err(RedirectUriError::Fragment);
    }
    // Use the parser's credentials rather than the raw string: the WHATWG
    // parser accepts userinfo in omitted-slash, backslash and uppercase
    // spellings that a `://` authority scan would miss.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RedirectUriError::InvalidUrl(
            "redirect_uri must not contain userinfo".to_string(),
        ));
    }
    // An empty userinfo (`https://@rp.example/cb`) is normalized away by the
    // parser, leaving no credential for an accessor to see. Keep rejecting
    // that spelling in the canonical `://` form, where the authority is
    // unambiguous, without reimplementing the parser's authority handling.
    if let Some((_, after_scheme)) = redirect_uri.split_once("://") {
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        if authority.contains('@') {
            return Err(RedirectUriError::InvalidUrl(
                "redirect_uri authority must not contain empty userinfo".to_string(),
            ));
        }
    }
    if parsed.query_pairs().any(|(key, _)| {
        RESERVED_REDIRECT_QUERY_KEYS
            .iter()
            .any(|reserved| key.eq_ignore_ascii_case(reserved))
    }) {
        return Err(RedirectUriError::InvalidUrl(
            "redirect_uri query must not contain a reserved response parameter".to_string(),
        ));
    }
    if parsed.scheme() == "https" {
        return Ok(parsed);
    }
    if parsed.scheme() == "http" && is_loopback_host(parsed.host()) {
        return Ok(parsed);
    }
    Err(RedirectUriError::InsecureScheme)
}

/// Whether a URL host is a loopback address (`localhost`, `127.0.0.0/8`, `::1`).
pub fn is_loopback_host(host: Option<url::Host<&str>>) -> bool {
    match host {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(addr)) => addr.octets()[0] == 127,
        Some(url::Host::Ipv6(addr)) => addr == std::net::Ipv6Addr::LOCALHOST,
        None => false,
    }
}

/// Whether a requested redirect URI matches one registered URI.
///
/// When enabled for a public client, the only permitted difference is
/// the port of an HTTP loopback-IP URI (RFC 8252 §§7.3, 8.4; RFC 9700 §4.1.3).
/// Every other URI component remains byte-for-byte identical.
pub fn registered_redirect_uri_matches(
    registered: &[String],
    requested: &str,
    allow_loopback_port_variation: bool,
) -> bool {
    registered.iter().any(|candidate| {
        candidate == requested
            || (allow_loopback_port_variation
                && loopback_uri_without_port(candidate)
                    .zip(loopback_uri_without_port(requested))
                    .is_some_and(|(candidate, requested)| candidate == requested))
    })
}

fn loopback_uri_without_port(uri: &str) -> Option<String> {
    let parsed = url::Url::parse(uri).ok()?;
    if parsed.scheme() != "http"
        || parsed.fragment().is_some()
        || !is_loopback_ip_literal(parsed.host())
    {
        return None;
    }
    let authority_start = uri.find("://")? + 3;
    let rest = &uri[authority_start..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host_end, port) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        (close + 1, &authority[close + 1..])
    } else {
        let host_end = authority.find(':').unwrap_or(authority.len());
        (host_end, &authority[host_end..])
    };
    if !port.is_empty() {
        let digits = port.strip_prefix(':')?;
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
    }

    let mut without_port = String::with_capacity(uri.len());
    without_port.push_str(&uri[..authority_start]);
    without_port.push_str(&authority[..host_end]);
    without_port.push_str(&rest[authority_end..]);
    Some(without_port)
}

fn is_loopback_ip_literal(host: Option<url::Host<&str>>) -> bool {
    match host {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(_)) | None => false,
    }
}

/// Why one header field value is not a usable `Bearer` credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BearerCredentialError {
    /// The value does not begin with the `Bearer` scheme (case-insensitive).
    Scheme,
    /// The token is empty or contains embedded spaces.
    Malformed,
}

/// Parse one header field value as a `Bearer` credential.
///
/// This owns the credential syntax only: callers keep their own policy for a
/// missing, ambiguous or malformed header, either ignoring it or failing with
/// their own error contract.
pub fn bearer_credential(value: &str) -> Result<&str, BearerCredentialError> {
    let value = value.trim();
    let Some((scheme, token)) = value.split_once(' ') else {
        return Err(BearerCredentialError::Scheme);
    };
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(BearerCredentialError::Scheme);
    }
    let token = token.trim();
    if token.is_empty() || token.contains(' ') {
        return Err(BearerCredentialError::Malformed);
    }
    Ok(token)
}

/// Extract the sole value of `name` and parse it as a `Bearer` credential,
/// treating a malformed value as absent.
pub fn bearer_token_from(
    headers: &HeaderMap,
    name: impl AsHeaderName + Display + Copy,
) -> QidResult<Option<&str>> {
    let Some(value) = sole_header_value(headers, name)? else {
        return Ok(None);
    };
    Ok(bearer_credential(value).ok())
}

/// Extract a single well-formed `Bearer` token from the Authorization header.
pub fn bearer_token(headers: &HeaderMap) -> QidResult<Option<&str>> {
    bearer_token_from(headers, &header::AUTHORIZATION)
}

/// Validate OAuth Rich Authorization Requests authorization details.
///
/// RFC 9396 defines `authorization_details` as a non-empty JSON array of
/// objects. qid accepts extension members, but every entry must carry a
/// non-empty string `type` so policy and token claims can reason about it.
pub fn validate_authorization_details(details: &serde_json::Value) -> QidResult<()> {
    let entries = details.as_array().ok_or_else(|| QidError::BadRequest {
        message: "authorization_details must be an array".to_string(),
    })?;
    if entries.is_empty() {
        return Err(QidError::BadRequest {
            message: "authorization_details must not be empty".to_string(),
        });
    }
    for (idx, entry) in entries.iter().enumerate() {
        let Some(object) = entry.as_object() else {
            return Err(QidError::BadRequest {
                message: format!("authorization_details[{idx}] must be an object"),
            });
        };
        let Some(detail_type) = object.get("type").and_then(|value| value.as_str()) else {
            return Err(QidError::BadRequest {
                message: format!("authorization_details[{idx}].type is required"),
            });
        };
        if detail_type.trim().is_empty() {
            return Err(QidError::BadRequest {
                message: format!("authorization_details[{idx}].type must not be empty"),
            });
        }
    }
    Ok(())
}

/// Reject sender-constrained tokens presented as plain bearer credentials.
///
/// PEP registration, AuthZEN, risk-evaluation and CAPPORT control adapters
/// accept only unbound bearer tokens. A `cnf` claim (RFC 7800) marks the
/// token as bound to a key the bearer path never verifies, so any presence
/// of `cnf` fails closed here instead of being accepted as a bearer
/// credential.
pub fn reject_sender_constrained_bearer_token(claims: &JwtClaims) -> QidResult<()> {
    if claims.extra.contains_key("cnf") {
        return Err(QidError::Unauthorized {
            message: "sender-constrained tokens cannot be used as bearer credentials".to_string(),
        });
    }
    Ok(())
}

/// A served PEP registration whose bearer token verified, with the realm
/// and audience it verified against.
pub struct PepAdapterTokenMatch<'a> {
    pub realm: &'a RealmConfig,
    pub adapter: &'a PepRegistrationConfig,
    pub audience: &'a str,
}

/// A candidate registration under evaluation: the token verified against
/// its audience, is not sender-constrained, names the registration as
/// subject, and satisfies any `realm_id` claim.
pub struct PepAdapterCandidate<'a> {
    pub realm: &'a RealmConfig,
    pub adapter: &'a PepRegistrationConfig,
    pub audience: &'a str,
    pub claims: &'a crate::jwt::JwtClaims,
}

/// Why the most recent candidate was rejected, so callers can keep their
/// own error messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PepAdapterRejection {
    InvalidToken,
    SubjectMismatch,
    RealmMismatch,
}

/// Match a PEP adapter bearer token to the served registrations it
/// authenticates. This is the one owner of the shared rule: the token must
/// verify for a registration's audience, must not be sender-constrained,
/// must name the registration as subject, and must satisfy an optional
/// `realm_id` claim. Profile policy stays with the caller:
/// `accept_candidate` selects which registrations are candidates,
/// `validate` applies endpoint-specific token/request checks (returning
/// `Ok(false)` to skip the candidate, `Err` to fail the whole match), and
/// `missing_audience` turns a candidate without an audience into a
/// configuration error carrying that message instead of a skip. Returns
/// every match plus the last rejection reason, if any.
pub fn match_pep_adapter_token<'a>(
    token: &str,
    signer: &dyn crate::jwt::Signer,
    realms: &'a [RealmConfig],
    mut accept_candidate: impl FnMut(&RealmConfig, &PepRegistrationConfig) -> bool,
    missing_audience: Option<&str>,
    mut validate: impl FnMut(&PepAdapterCandidate<'_>) -> QidResult<bool>,
) -> QidResult<(Vec<PepAdapterTokenMatch<'a>>, Option<PepAdapterRejection>)> {
    let mut matches = Vec::new();
    let mut last_rejection = None;
    for realm in realms {
        for adapter in realm.pep_registrations.served() {
            if !accept_candidate(realm, adapter) {
                continue;
            }
            let Some(audience) = adapter.audience.as_deref() else {
                if let Some(message) = missing_audience {
                    return Err(QidError::Config {
                        message: message.to_string(),
                    });
                }
                continue;
            };
            let Ok(decoded) = signer.decode_with_aud(token, audience) else {
                last_rejection = Some(PepAdapterRejection::InvalidToken);
                continue;
            };
            let claims = &decoded.claims;
            if reject_sender_constrained_bearer_token(claims).is_err() {
                last_rejection = Some(PepAdapterRejection::InvalidToken);
                continue;
            }
            if claims.sub.as_deref() != Some(adapter.name.as_str()) {
                last_rejection = Some(PepAdapterRejection::SubjectMismatch);
                continue;
            }
            if let Some(realm_id) = claims
                .extra
                .get("realm_id")
                .and_then(|value| value.as_str())
                && realm_id != realm.id
            {
                last_rejection = Some(PepAdapterRejection::RealmMismatch);
                continue;
            }
            let candidate = PepAdapterCandidate {
                realm,
                adapter,
                audience,
                claims,
            };
            if validate(&candidate)? {
                matches.push(PepAdapterTokenMatch {
                    realm,
                    adapter,
                    audience,
                });
            }
        }
    }
    Ok((matches, last_rejection))
}

/// Resolve the client-certificate thumbprint bound in a PEP mTLS adapter
/// assertion. A registration matches when the assertion subject names it
/// and the audience verifies; a `realm_id` claim restricts matching to that
/// realm. Matches must agree on one realm and one thumbprint, otherwise the
/// assertion is ambiguous and fails closed.
pub fn pep_mtls_adapter_thumbprint(
    token: &str,
    signer: &dyn crate::jwt::Signer,
    realms: &[RealmConfig],
) -> QidResult<Option<String>> {
    let mut bound: Option<(String, String)> = None;
    for realm in realms {
        for adapter in realm.pep_registrations.served() {
            let Some(audience) = adapter.audience.as_deref() else {
                continue;
            };
            let Ok(decoded) = signer.decode_with_aud(token, audience) else {
                continue;
            };
            if decoded.claims.sub.as_deref() != Some(adapter.name.as_str()) {
                continue;
            }
            if let Some(claim_realm) = decoded
                .claims
                .extra
                .get("realm_id")
                .and_then(serde_json::Value::as_str)
                && claim_realm != realm.id
            {
                continue;
            }
            let Some(thumbprint) = decoded
                .claims
                .extra
                .get("x5t#S256")
                .or_else(|| decoded.claims.extra.get("x5t_s256"))
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            match &bound {
                None => bound = Some((realm.id.clone(), thumbprint.to_string())),
                Some((bound_realm, bound_thumbprint))
                    if bound_realm == &realm.id && bound_thumbprint == thumbprint => {}
                Some(_) => {
                    return Err(QidError::Config {
                        message: "PEP mTLS adapter assertion is ambiguous across realms"
                            .to_string(),
                    });
                }
            }
        }
    }
    Ok(bound.map(|(_, thumbprint)| thumbprint))
}

pub fn resolve_token_audience(
    realm: &RealmConfig,
    requested_audiences: &[String],
    resources: &[String],
    scopes: &[String],
    cnf: Option<&serde_json::Value>,
) -> QidResult<Vec<String>> {
    let audiences = resolve_authorization_audience(realm, requested_audiences, resources, scopes)?;
    for audience in &audiences {
        if let Some(server) =
            resource_server_by_audience(&realm.protocols.oauth.resource_servers, audience)
        {
            require_sender_constraint(server, cnf)?;
        }
    }
    Ok(audiences)
}

/// Resolve an authorization target and its scope ceiling, without asserting
/// sender proof. Proof is checked by `resolve_token_audience` at issuance.
/// A request that names no target resolves to no audience at all; issuance
/// then falls back to the client audience, exactly as in a realm without
/// resource servers.
pub fn resolve_authorization_audience(
    realm: &RealmConfig,
    requested_audiences: &[String],
    resources: &[String],
    scopes: &[String],
) -> QidResult<Vec<String>> {
    let resource_servers = &realm.protocols.oauth.resource_servers;
    if resource_servers.is_empty() {
        if let Some(resource) = resources.first() {
            return Err(QidError::Unauthorized {
                message: format!("unknown resource indicator: {resource}"),
            });
        }
        if let Some(audience) = requested_audiences.first() {
            return Err(QidError::Unauthorized {
                message: format!("unknown resource server audience: {audience}"),
            });
        }
        return Ok(Vec::new());
    }
    let mut audiences = BTreeSet::new();
    let mut selected_servers = Vec::new();
    for audience in requested_audiences {
        let server = resource_server_by_audience(resource_servers, audience).ok_or_else(|| {
            QidError::Unauthorized {
                message: format!("unknown resource server audience: {audience}"),
            }
        })?;
        selected_servers.push(server);
        audiences.insert(audience.clone());
    }
    for resource in resources {
        let server = resource_server_by_resource(resource_servers, resource).ok_or_else(|| {
            QidError::Unauthorized {
                message: format!("unknown resource indicator: {resource}"),
            }
        })?;
        if !requested_audiences.is_empty() && !requested_audiences.contains(&server.audience) {
            return Err(QidError::Unauthorized {
                message: format!(
                    "resource indicator {resource} is not allowed for requested audience {}",
                    requested_audiences.join(" ")
                ),
            });
        }
        selected_servers.push(server);
        audiences.insert(server.audience.clone());
    }
    validate_scopes_per_target(scopes, &selected_servers)?;
    Ok(audiences.into_iter().collect())
}

fn resource_server_by_audience<'a>(
    resource_servers: &'a [OAuthResourceServerConfig],
    audience: &str,
) -> Option<&'a OAuthResourceServerConfig> {
    resource_servers
        .iter()
        .find(|server| server.audience == audience)
}

fn resource_server_by_resource<'a>(
    resource_servers: &'a [OAuthResourceServerConfig],
    resource: &str,
) -> Option<&'a OAuthResourceServerConfig> {
    resource_servers.iter().find(|server| {
        server
            .resources
            .iter()
            .any(|candidate| candidate == resource)
    })
}

/// A cnf claim only binds a token to a sender when it carries a key thumbprint
/// the introspection endpoint can verify (RFC 7800 jkt or mTLS x5t#S256).
fn cnf_has_usable_sender_key(cnf: &serde_json::Value) -> bool {
    let non_empty_string = |key: &str| {
        cnf.get(key)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|value| !value.trim().is_empty())
    };
    non_empty_string("jkt") || non_empty_string("x5t#S256") || non_empty_string("x5t_s256")
}

/// Require a usable confirmation key when the resource server's policy mandates
/// sender-constrained tokens. The resource server still verifies proof of possession.
pub fn require_sender_constraint(
    resource_server: &OAuthResourceServerConfig,
    cnf: Option<&serde_json::Value>,
) -> QidResult<()> {
    if (resource_server.require_sender_constraint || resource_server.high_risk)
        && !cnf.is_some_and(cnf_has_usable_sender_key)
    {
        return Err(QidError::Unauthorized {
            message: format!(
                "sender-constrained token is required for audience {}",
                resource_server.audience
            ),
        });
    }
    Ok(())
}

/// Validate requested scopes against every selected target: each configured
/// resource-server scope list is that target's ceiling (RFC 8707 section 2.2
/// recommends downscoping to each resource's needs), so a scope must appear
/// in all selected servers that restrict scopes. Servers with an empty scope
/// list impose no restriction, preserving the current opt-in semantics.
/// Require an explicit target for a grant that exists to reach a resource
/// server. Device and CIBA requests name one whenever resource servers are
/// configured, so the selected target's scope ceiling and sender constraints
/// apply; a plain OIDC login is not such a grant and stays untargeted.
pub fn require_resource_target(realm: &RealmConfig, audiences: &[String]) -> QidResult<()> {
    if !realm.protocols.oauth.resource_servers.is_empty() && audiences.is_empty() {
        return Err(QidError::BadRequest {
            message: "audience or resource is required when OAuth resource servers are configured"
                .to_string(),
        });
    }
    Ok(())
}

fn validate_scopes_per_target(
    scopes: &[String],
    servers: &[&OAuthResourceServerConfig],
) -> QidResult<()> {
    for server in servers {
        if server.scopes.is_empty() {
            continue;
        }
        for scope in scopes {
            if !server.scopes.contains(scope) {
                return Err(QidError::BadRequest {
                    message: format!(
                        "requested scope {scope} is not allowed for resource server {}",
                        server.audience
                    ),
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "oauth/tests.rs"]
mod tests;
