//! OIDC Provider routes.

use crate::provider::{authorize_get, authorize_post};
use crate::{bad_request, internal_error, not_found, unauthorized};
use axum::{
    Extension, Form, Json, Router,
    extract::{Path, Query, State},
    http::{HeaderValue, Method, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use qid_core::{
    config::{OAuthProtocolConfig, OAuthResourceServerConfig, OidcProtocolConfig, ServerPaths},
    error::QidResult,
    jwt::{Audience, JwtClaims},
    state::SharedState,
    tenant::RealmId,
    util,
};
use qid_session::PasswordAttemptLimiter;
use qid_storage::prelude::*;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::Arc;

mod logout;
#[cfg(test)]
use logout::{
    BackchannelLogoutRequest, LogoutRequest, backchannel_logout_with_sessions, logout_with_sessions,
};
use logout::{backchannel_logout, logout, logout_get};

/// Build OIDC discovery routes with shared state and configurable paths.
///
/// The routes carry a password admission limiter of their own, so a test
/// that builds a router does not share its counts with another test.
pub fn routes<R: Repository>(paths: &ServerPaths) -> Router<Arc<SharedState<R>>> {
    routes_with_password_attempt_limiter(paths, Arc::new(PasswordAttemptLimiter::new()))
}

/// Build OIDC discovery routes with the password admission limiter the
/// caller owns.
///
/// A deployment that serves the authorization endpoint and the session
/// routes from one process passes one limiter to both, so the two
/// password login paths enforce the same admission numbers.
pub fn routes_with_password_attempt_limiter<R: Repository>(
    paths: &ServerPaths,
    limiter: Arc<PasswordAttemptLimiter>,
) -> Router<Arc<SharedState<R>>> {
    let protected_resource_path_inserted = format!(
        "{}/*suffix",
        paths
            .well_known_oauth_protected_resource
            .trim_end_matches('/')
    );
    Router::new()
        .route(
            &paths.well_known_openid_configuration,
            get(openid_configuration),
        )
        .route(
            &paths.well_known_oauth_authorization_server,
            get(oauth_authorization_server),
        )
        .route(
            &paths.well_known_oauth_protected_resource,
            get(oauth_protected_resource),
        )
        .route(
            &protected_resource_path_inserted,
            get(oauth_protected_resource_path_inserted),
        )
        .route(
            "/realms/:realm/.well-known/openid-configuration",
            get(openid_configuration_for_realm::<R>),
        )
        .route(
            "/.well-known/oauth-authorization-server/realms/:realm",
            get(oauth_authorization_server_for_realm::<R>),
        )
        .route(
            "/realms/:realm/session/check",
            get(check_session_iframe_for_realm::<R>),
        )
        .route(&paths.authorize, get(authorize_get).post(authorize_post))
        .route(
            &format!("{}/push/decision", paths.authorize),
            post(crate::provider::push::decision::<R>),
        )
        .route(
            &format!("{}/push/resend", paths.authorize),
            post(crate::provider::push::resend::<R>),
        )
        .route(
            &format!("{}/push/complete", paths.authorize),
            post(crate::provider::push::complete::<R>),
        )
        .route(&paths.userinfo, get(userinfo))
        .route(
            &paths.logout,
            get(logout_get)
                .head(|| async { axum::http::StatusCode::METHOD_NOT_ALLOWED })
                .post(logout),
        )
        .route(&paths.backchannel_logout, post(backchannel_logout))
        .route("/session/check", get(check_session_iframe::<R>))
        .route("/.well-known/webfinger", get(webfinger::<R>))
        .merge(crate::aauth::routes::<R>())
        .layer(Extension(limiter))
}

async fn openid_configuration<R: Repository>(State(state): State<Arc<SharedState<R>>>) -> Response {
    openid_configuration_response(&state, None)
}

async fn openid_configuration_for_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
) -> Response {
    openid_configuration_response(&state, Some(&realm))
}

fn openid_configuration_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: Option<&str>,
) -> Response {
    let base = state.plan.public_base_url.trim_end_matches('/');
    let realm = match metadata_realm(state, realm_id) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let issuer = realm.issuer.clone();
    let oauth = Some(&realm.protocols.oauth);
    let oidc = Some(&realm.protocols.oidc);
    let oidc_config = &realm.protocols.oidc;
    if !oidc_config.enabled {
        return qid_http::error_response(bad_request("OIDC is disabled"));
    }
    let grant_types =
        grant_types_supported(oauth, Some(oidc_config), realm.protocols.federation.enabled);
    let auth_methods = token_endpoint_auth_methods_supported(oauth);
    let mut metadata = Map::new();
    metadata.insert("issuer".to_string(), json!(issuer));
    if oidc_config.authorization_code.enabled {
        metadata.insert(
            "authorization_endpoint".to_string(),
            json!(format!("{}{}", base, state.paths.authorize)),
        );
    }
    metadata.insert(
        "token_endpoint".to_string(),
        json!(format!("{}{}", base, state.paths.token)),
    );
    if oidc_config.userinfo {
        metadata.insert(
            "userinfo_endpoint".to_string(),
            json!(format!("{}{}", base, state.paths.userinfo)),
        );
    }
    metadata.insert(
        "jwks_uri".to_string(),
        json!(format!("{}{}", base, state.paths.jwks)),
    );
    if oidc_config.session_management {
        let check_session_iframe = if realm_id.is_some() {
            format!("{}/realms/{}/session/check", base, realm.id)
        } else {
            format!("{}/session/check", base)
        };
        metadata.insert(
            "check_session_iframe".to_string(),
            json!(check_session_iframe),
        );
    }
    insert_optional_oauth_endpoints(&mut metadata, base, &state.paths, realm);
    if oidc_config.logout.backchannel || oidc_config.logout.frontchannel {
        metadata.insert(
            "end_session_endpoint".to_string(),
            json!(format!("{}{}", base, state.paths.logout)),
        );
    }
    metadata.insert(
        "backchannel_logout_supported".to_string(),
        json!(oidc_config.logout.backchannel),
    );
    metadata.insert(
        "frontchannel_logout_supported".to_string(),
        json!(oidc_config.logout.frontchannel),
    );
    metadata.insert(
        "response_types_supported".to_string(),
        if oidc_config.authorization_code.enabled {
            json!(["code"])
        } else {
            json!([])
        },
    );
    metadata.insert("grant_types_supported".to_string(), json!(grant_types));
    metadata.insert(
        "subject_types_supported".to_string(),
        json!(["public", "pairwise"]),
    );
    metadata.insert(
        "id_token_signing_alg_values_supported".to_string(),
        json!(["ES256"]),
    );
    metadata.insert(
        "acr_values_supported".to_string(),
        json!([
            "phr",
            "urn:qid:acr:password",
            "urn:qid:acr:totp",
            "urn:qid:acr:email_magic_link",
            "urn:qid:acr:ciba"
        ]),
    );
    metadata.insert(
        "token_endpoint_auth_methods_supported".to_string(),
        json!(auth_methods),
    );
    metadata.insert(
        "code_challenge_methods_supported".to_string(),
        json!(["S256"]),
    );
    metadata.insert(
        "scopes_supported".to_string(),
        json!(
            oidc_config
                .default_scope
                .split_whitespace()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        ),
    );
    metadata.insert("request_parameter_supported".to_string(), json!(true));
    metadata.insert("request_uri_parameter_supported".to_string(), json!(true));
    metadata.insert(
        "request_object_signing_alg_values_supported".to_string(),
        json!(request_object_alg_values_supported(oidc)),
    );
    metadata.insert(
        "response_modes_supported".to_string(),
        json!(response_modes_supported(oauth, true)),
    );
    insert_attestation_metadata(&mut metadata, realm);
    Json(Value::Object(metadata)).into_response()
}

fn insert_attestation_metadata(
    metadata: &mut Map<String, Value>,
    realm: &qid_core::config::RealmConfig,
) {
    let oidc_config = &realm.protocols.oidc;
    if realm.protocols.ciam.identity_proofing
        && realm.protocols.ciam.consent
        && oidc_config.enabled
        && oidc_config.authorization_code.enabled
        && !realm
            .protocols
            .ciam
            .attestation
            .allowed_frameworks
            .is_empty()
        && !realm.protocols.ciam.attestation.allowed_claims.is_empty()
        && !realm
            .protocols
            .ciam
            .attestation
            .release_client_ids
            .is_empty()
    {
        let mut frameworks = realm.protocols.ciam.attestation.allowed_frameworks.clone();
        frameworks.sort();
        frameworks.dedup();
        let mut claims = realm.protocols.ciam.attestation.allowed_claims.clone();
        claims.sort();
        claims.dedup();
        metadata.insert("trust_frameworks_supported".to_string(), json!(frameworks));
        metadata.insert(
            "claims_in_verified_claims_supported".to_string(),
            json!(claims),
        );
    }
}

async fn oauth_authorization_server<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
) -> Response {
    oauth_authorization_server_response(&state, None)
}

async fn oauth_authorization_server_for_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
) -> Response {
    oauth_authorization_server_response(&state, Some(&realm))
}

fn oauth_authorization_server_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: Option<&str>,
) -> Response {
    let base = state.plan.public_base_url.trim_end_matches('/');
    let realm = match metadata_realm(state, realm_id) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let issuer = realm.issuer.clone();
    let oauth = Some(&realm.protocols.oauth);
    let oidc = Some(&realm.protocols.oidc);
    let grant_types = grant_types_supported(oauth, oidc, realm.protocols.federation.enabled);
    let auth_methods = token_endpoint_auth_methods_supported(oauth);
    let subject_token_types = subject_token_types_supported(realm.protocols.federation.enabled);
    let protected_resources =
        protected_resource_identifiers(&realm.protocols.oauth.resource_servers);
    let mut metadata = Map::new();
    metadata.insert("issuer".to_string(), json!(issuer));
    metadata.insert(
        "token_endpoint".to_string(),
        json!(format!("{}{}", base, state.paths.token)),
    );
    metadata.insert(
        "authorization_endpoint".to_string(),
        json!(format!("{}{}", base, state.paths.authorize)),
    );
    insert_optional_oauth_endpoints(&mut metadata, base, &state.paths, realm);
    if oauth.is_some_and(|o| o.introspection.enabled) {
        metadata.insert(
            "introspection_endpoint".to_string(),
            json!(format!("{}{}", base, state.paths.introspect)),
        );
        if let Some(algorithm) = realm
            .protocols
            .oauth
            .introspection
            .supported_signing_algorithm(state.signer.as_ref())
        {
            metadata.insert(
                "introspection_signing_alg_values_supported".to_string(),
                json!([algorithm]),
            );
        }
    }
    if oauth.is_some_and(|o| o.revocation.enabled) {
        metadata.insert(
            "revocation_endpoint".to_string(),
            json!(format!("{}{}", base, state.paths.revoke)),
        );
    }
    metadata.insert(
        "jwks_uri".to_string(),
        json!(format!("{}{}", base, state.paths.jwks)),
    );
    metadata.insert("grant_types_supported".to_string(), json!(grant_types));
    metadata.insert(
        "token_endpoint_auth_methods_supported".to_string(),
        json!(auth_methods),
    );
    metadata.insert(
        "code_challenge_methods_supported".to_string(),
        json!(["S256"]),
    );
    metadata.insert(
        "token_endpoint_auth_signing_alg_values_supported".to_string(),
        json!(["ES256"]),
    );
    metadata.insert(
        "subject_token_types_supported".to_string(),
        json!(subject_token_types),
    );
    metadata.insert(
        "protected_resources".to_string(),
        json!(protected_resources),
    );
    metadata.insert(
        "authorization_response_iss_parameter_supported".to_string(),
        json!(true),
    );
    // draft-ietf-oauth-refresh-token-expiration-03 (work in progress, not an
    // RFC): qid always returns both refresh expiration values with every
    // refresh token, so both types are unconditionally advertised.
    metadata.insert(
        "refresh_token_expiration_types_supported".to_string(),
        json!(["authorization", "token_timeout"]),
    );
    metadata.insert(
        "dpop_signing_alg_values_supported".to_string(),
        if oauth.is_some_and(|o| o.dpop.enabled) {
            json!(["ES256", "EdDSA", "RS256"])
        } else {
            json!([])
        },
    );
    metadata.insert("request_parameter_supported".to_string(), json!(true));
    metadata.insert("request_uri_parameter_supported".to_string(), json!(true));
    metadata.insert(
        "request_object_signing_alg_values_supported".to_string(),
        json!(request_object_alg_values_supported(oidc)),
    );
    metadata.insert(
        "response_modes_supported".to_string(),
        json!(response_modes_supported(oauth, false)),
    );
    Json(Value::Object(metadata)).into_response()
}

fn insert_optional_oauth_endpoints(
    metadata: &mut Map<String, Value>,
    base: &str,
    paths: &ServerPaths,
    realm: &qid_core::config::RealmConfig,
) {
    if qid_oauth::client_metadata::supported(realm) {
        metadata.insert("client_id_metadata_document_supported".into(), json!(true));
    }
    let oauth = &realm.protocols.oauth;
    if oauth.par.enabled {
        metadata.insert(
            "pushed_authorization_request_endpoint".to_string(),
            json!(format!("{}{}", base, paths.par)),
        );
        if oauth.require_pushed_authorization_requests {
            metadata.insert(
                "require_pushed_authorization_requests".to_string(),
                json!(true),
            );
        }
    }
    if oauth.device_authorization.enabled {
        metadata.insert(
            "device_authorization_endpoint".to_string(),
            json!(format!("{}{}", base, paths.device_authorization)),
        );
    }
    if oauth.ciba.enabled {
        metadata.insert(
            "backchannel_authentication_endpoint".to_string(),
            json!(format!("{}{}", base, paths.backchannel_authentication)),
        );
    }
    if oauth.dynamic_client_registration.enabled {
        metadata.insert(
            "registration_endpoint".to_string(),
            json!(format!("{}{}", base, paths.dynamic_client_registration)),
        );
        metadata.insert(
            "registration_management_endpoint".to_string(),
            json!(format!(
                "{}{}",
                base, paths.dynamic_client_registration_management
            )),
        );
    }
}

fn metadata_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm_id: Option<&str>,
) -> QidResult<&'a qid_core::config::RealmConfig> {
    if let Some(realm_id) = realm_id {
        return state
            .config
            .realms
            .iter()
            .find(|realm| realm.id == realm_id)
            .ok_or_else(|| not_found(format!("realm {realm_id}")));
    }
    let mut realms = state.config.realms.iter();
    let Some(first) = realms.next() else {
        return Err(bad_request("no realm is configured"));
    };
    if realms.next().is_some() {
        return Err(bad_request(
            "global OIDC/OAuth metadata is ambiguous for multiple realms; use realm-scoped discovery",
        ));
    }
    let global_issuer = state.plan.public_base_url.trim_end_matches('/');
    if first.issuer.trim_end_matches('/') != global_issuer {
        return Err(bad_request(
            "global OIDC/OAuth metadata is only available when the realm issuer matches server.public_base_url; use realm-scoped discovery",
        ));
    }
    Ok(first)
}

fn realm_by_issuer<'a, R: Repository>(
    state: &'a SharedState<R>,
    issuer: &str,
) -> Option<&'a qid_core::config::RealmConfig> {
    state
        .config
        .realms
        .iter()
        .find(|realm| realm.issuer == issuer)
}

fn grant_types_supported(
    oauth: Option<&OAuthProtocolConfig>,
    oidc: Option<&OidcProtocolConfig>,
    federation_enabled: bool,
) -> Vec<&'static str> {
    // The token endpoint implements the advanced subject grants whenever a
    // client lists them in its grant_types allowlist; like
    // client_credentials they are realm-level supported grants (RFC 8414),
    // while per-client authorization stays enforced at the token endpoint.
    // The SAML2 bearer grant is the exception: the token endpoint rejects
    // every SAML assertion while inbound federation is disabled, so it is
    // advertised only with the federation functionality switch on (trust
    // providers are per-assertion material, not realm functionality).
    let mut grant_types = vec![
        "client_credentials",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:token-exchange",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
    ];
    if federation_enabled {
        grant_types.push("urn:ietf:params:oauth:grant-type:saml2-bearer");
    }
    if oidc.is_some_and(|o| o.enabled && o.authorization_code.enabled) {
        grant_types.push("authorization_code");
    }
    if oauth.is_some_and(|o| o.device_authorization.enabled) {
        grant_types.push("urn:ietf:params:oauth:grant-type:device_code");
    }
    if oauth.is_some_and(|o| o.ciba.enabled) {
        grant_types.push("urn:openid:params:grant-type:ciba");
    }
    grant_types
}

fn token_endpoint_auth_methods_supported(oauth: Option<&OAuthProtocolConfig>) -> Vec<&'static str> {
    let mut auth_methods = vec!["client_secret_basic", "client_secret_post", "none"];
    if oauth.is_some_and(|o| o.private_key_jwt.enabled) {
        auth_methods.push("private_key_jwt");
    }
    if oauth.is_some_and(|o| o.mtls.enabled) {
        auth_methods.push("tls_client_auth");
        auth_methods.push("self_signed_tls_client_auth");
    }
    auth_methods
}

fn response_modes_supported(
    oauth: Option<&OAuthProtocolConfig>,
    include_form_post: bool,
) -> Vec<&'static str> {
    if oauth.is_some_and(|oauth| oauth.jarm.enabled) {
        return vec!["jwt"];
    }
    let mut modes = vec!["query"];
    if include_form_post {
        modes.push("form_post");
    }
    modes
}

fn request_object_alg_values_supported(oidc: Option<&OidcProtocolConfig>) -> Vec<String> {
    oidc.map(|oidc| {
        oidc.authorization_code
            .request_object_signing_alg_values
            .clone()
    })
    .unwrap_or_default()
}

fn subject_token_types_supported(federation_enabled: bool) -> Vec<&'static str> {
    let mut subject_token_types = vec![
        "urn:ietf:params:oauth:token-type:access_token",
        "urn:ietf:params:oauth:token-type:jwt",
    ];
    if federation_enabled {
        subject_token_types.push("urn:ietf:params:oauth:token-type:saml2");
    }
    subject_token_types
}

#[derive(Debug, Deserialize)]
struct ProtectedResourceQuery {
    resource: Option<String>,
    audience: Option<String>,
}

async fn oauth_protected_resource<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Query(query): Query<ProtectedResourceQuery>,
) -> Response {
    let Some((realm, resource_server)) = select_realm_resource_server(&state, &query) else {
        return qid_http::error_response(bad_request(
            "resource or audience must identify a configured protected resource",
        ));
    };
    protected_resource_response(&state, realm, resource_server)
}

/// RFC 9728 §3.1 path-inserted metadata: the resource path suffix after the
/// configured well-known base must derive the exact configured resource
/// identifier, e.g. `/.well-known/oauth-protected-resource/mcp` for resource
/// `https://id.example.com/mcp`. Query identifiers on the inserted URL are
/// ignored; anything else fails closed with 400.
async fn oauth_protected_resource_path_inserted<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(suffix): Path<String>,
    Query(query): Query<ProtectedResourceQuery>,
) -> Response {
    let base = state.plan.public_base_url.trim_end_matches('/');
    let suffix = suffix.trim_matches('/');
    if !suffix.is_empty() {
        let candidate = format!("{base}/{suffix}");
        let path_query = ProtectedResourceQuery {
            resource: Some(candidate),
            audience: None,
        };
        let Some((realm, resource_server)) = select_realm_resource_server(&state, &path_query)
        else {
            return qid_http::error_response(bad_request(
                "resource or audience must identify a configured protected resource",
            ));
        };
        return protected_resource_response(&state, realm, resource_server);
    }
    let Some((realm, resource_server)) = select_realm_resource_server(&state, &query) else {
        return qid_http::error_response(bad_request(
            "resource or audience must identify a configured protected resource",
        ));
    };
    protected_resource_response(&state, realm, resource_server)
}

fn protected_resource_response<R: Repository>(
    state: &SharedState<R>,
    realm: &qid_core::config::RealmConfig,
    resource_server: &OAuthResourceServerConfig,
) -> Response {
    let base = state.plan.public_base_url.trim_end_matches('/');
    let jwks_uri = format!("{}{}", base, state.paths.jwks);
    Json(json!({
        "resource": resource_server
            .resources
            .first()
            .cloned()
            .unwrap_or_else(|| resource_server.audience.clone()),
        "audience": resource_server.audience.clone(),
        "resource_indicators_supported": resource_server.resources.clone(),
        "authorization_servers": [realm.issuer.clone()],
        "jwks_uri": jwks_uri,
        "bearer_methods_supported": ["header"],
        "scopes_supported": resource_server.scopes.clone(),
        "sender_constrained_access_tokens": resource_server.require_sender_constraint || resource_server.high_risk,
        "resource_signing_alg_values_supported": ["ES256"],
        "dpop_signing_alg_values_supported": if realm.protocols.oauth.dpop.enabled { json!(["ES256", "EdDSA", "RS256"]) } else { json!([]) },
        "mtls_endpoint_aliases_supported": realm.protocols.oauth.mtls.enabled,
    }))
    .into_response()
}

/// RFC 9728 §5 pointer for the userinfo resource. Returns `None` unless the
/// userinfo endpoint URL itself is a configured protected-resource identifier
/// that selects unambiguously; a bare well-known URL would 400 under multi-RS
/// and a foreign `resource` value would mismatch the requesting resource.
fn userinfo_resource_metadata_url<R: Repository>(state: &SharedState<R>) -> Option<String> {
    let base = state.plan.public_base_url.trim_end_matches('/');
    let userinfo_url = format!("{base}{}", state.paths.userinfo);
    let query = ProtectedResourceQuery {
        resource: Some(userinfo_url.clone()),
        audience: None,
    };
    select_realm_resource_server(state, &query)?;
    Some(format!(
        "{}{}?resource={}",
        base,
        state.paths.well_known_oauth_protected_resource,
        urlencoding::encode(&userinfo_url)
    ))
}

fn select_realm_resource_server<'a, R: Repository>(
    state: &'a SharedState<R>,
    query: &ProtectedResourceQuery,
) -> Option<(
    &'a qid_core::config::RealmConfig,
    &'a OAuthResourceServerConfig,
)> {
    let mut found = None;
    for realm in &state.config.realms {
        if let Some(resource_server) =
            select_resource_server(&realm.protocols.oauth.resource_servers, query)
        {
            if found.is_some() {
                return None;
            }
            found = Some((realm, resource_server));
        }
    }
    found
}

fn protected_resource_identifiers(resource_servers: &[OAuthResourceServerConfig]) -> Vec<String> {
    resource_servers
        .iter()
        .flat_map(|server| {
            let mut identifiers = Vec::with_capacity(server.resources.len() + 1);
            identifiers.push(server.audience.clone());
            identifiers.extend(server.resources.iter().cloned());
            identifiers
        })
        .collect()
}

fn select_resource_server<'a>(
    resource_servers: &'a [OAuthResourceServerConfig],
    query: &ProtectedResourceQuery,
) -> Option<&'a OAuthResourceServerConfig> {
    if let Some(audience) = &query.audience {
        return resource_servers
            .iter()
            .find(|server| server.audience == *audience);
    }
    if let Some(resource) = &query.resource {
        return resource_servers.iter().find(|server| {
            server.audience == *resource
                || server
                    .resources
                    .iter()
                    .any(|candidate| candidate == resource)
        });
    }
    if resource_servers.len() == 1 {
        resource_servers.first()
    } else {
        None
    }
}

/// Extract the UserInfo access token, accepting the `Bearer` and `DPoP`
/// authorization schemes (RFC 9449 section 7.1). Binding enforcement stays in
/// `enforce_sender_constrained_access_token`; other credential surfaces keep
/// using the shared Bearer-only extractor unchanged.
fn extract_userinfo_token(headers: &axum::http::HeaderMap) -> QidResult<(&str, bool)> {
    let value = qid_http::sole_header_value(headers, &axum::http::header::AUTHORIZATION)
        .map_err(|_| unauthorized("ambiguous Authorization header"))?
        .ok_or_else(|| unauthorized("bearer access token is required"))?
        .trim();
    let Some((scheme, token)) = value.split_once(' ') else {
        return Err(unauthorized(
            "Authorization header must use the Bearer or DPoP scheme",
        ));
    };
    let is_dpop = scheme.eq_ignore_ascii_case("DPoP");
    if !is_dpop && !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(unauthorized(
            "Authorization header must use the Bearer or DPoP scheme",
        ));
    }
    let token = token.trim();
    if token.is_empty() || token.contains(' ') {
        return Err(unauthorized("access token is malformed"));
    }
    Ok((token, is_dpop))
}

async fn userinfo<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: axum::http::HeaderMap,
) -> Response {
    if !userinfo_enabled(&state) {
        return qid_http::error_response(bad_request("OIDC UserInfo is disabled"));
    }
    let resource_metadata = userinfo_resource_metadata_url(&state);
    let invalid_token = |description: &str| {
        qid_http::oauth_error_response_with_bearer_and_metadata(
            axum::http::StatusCode::UNAUTHORIZED,
            "invalid_token",
            description,
            resource_metadata.as_deref(),
        )
    };
    let (token, is_dpop_scheme) = match extract_userinfo_token(&headers) {
        Ok(parsed) => parsed,
        Err(_) => return invalid_token("missing bearer access token"),
    };
    let decoded = match qid_oauth::endpoints::decode_access_token(&state, token).await {
        Ok(data) => data,
        Err(_) => return invalid_token("failed to verify access token"),
    };
    let Some(realm) = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == decoded.realm_id)
    else {
        return invalid_token("token realm is not configured");
    };
    let dpop_binding = decoded.cnf.as_ref().and_then(|cnf| cnf.get("jkt"));
    if is_dpop_scheme && dpop_binding.is_none() {
        return invalid_token("DPoP scheme requires a sender-constrained access token");
    }
    if !is_dpop_scheme && dpop_binding.is_some() {
        return invalid_token("sender-constrained access token requires the DPoP scheme");
    }
    if !realm.protocols.oidc.enabled || !realm.protocols.oidc.userinfo {
        return qid_http::error_response(bad_request("OIDC UserInfo is disabled for token realm"));
    }
    let htu = format!(
        "{}{}",
        state.plan.public_base_url.trim_end_matches('/'),
        state.paths.userinfo
    );
    if !userinfo_resource_eligible(&decoded, realm, &htu) {
        return invalid_token("access token is not valid for UserInfo");
    }
    if let Some(response) = enforce_userinfo_dpop(&state, &headers, &htu, token, &decoded, realm) {
        return response;
    }
    let user_id = decoded.user_id.clone();
    let sub = match qid_oauth::endpoints::userinfo_subject(
        &state,
        realm,
        &decoded.client_id,
        &user_id,
        decoded.pairwise_subject.as_deref(),
    )
    .await
    {
        Ok(subject) => subject,
        Err(_) => return invalid_token("access token client is not valid for UserInfo"),
    };

    let mut result = serde_json::Map::new();
    result.insert("sub".to_string(), serde_json::Value::String(sub));

    let scopes: Vec<&str> = decoded.scope.split(' ').collect();
    // Opt-in verified_claims for UserInfo only. The presented access token
    // stays bound to its refresh family; absence omits silently and never
    // changes the existing error behavior. Selectors and envelopes never
    // enter introspection, audit, or logs.
    if let Some(envelope) = userinfo_verified_claims(&state, realm, &decoded).await {
        result.insert("verified_claims".to_string(), envelope);
    }
    if scopes.contains(&"email")
        && let Ok(Some(user)) = state.repo.get_user_by_id(&user_id).await
        && let Some(email) = user.email
    {
        result.insert("email".to_string(), serde_json::Value::String(email));
    }
    if scopes.contains(&"profile")
        && let Ok(Some(user)) = state.repo.get_user_by_id(&user_id).await
        && let Some(name) = user.display_name
    {
        result.insert("name".to_string(), serde_json::Value::String(name));
    }

    Json(result).into_response()
}
fn userinfo_enabled<R: Repository>(state: &SharedState<R>) -> bool {
    state
        .config
        .realms
        .iter()
        .any(|realm| realm.protocols.oidc.enabled && realm.protocols.oidc.userinfo)
}

fn userinfo_resource_eligible(
    decoded: &qid_oauth::endpoints::DecodedAccessToken,
    realm: &qid_core::config::RealmConfig,
    htu: &str,
) -> bool {
    let htu = htu.to_string();
    let servers = &realm.protocols.oauth.resource_servers;
    let is_userinfo = |server: &&OAuthResourceServerConfig| {
        server.audience == htu || server.resources.contains(&htu)
    };
    let mut mappings = servers.iter().filter(is_userinfo);
    let mapping = mappings.next();
    let mapping_is_unique = mappings.next().is_none();
    if !decoded.resource.is_empty() {
        mapping_is_unique
            && mapping.is_some_and(|server| {
                decoded.resource.contains(&htu) && decoded.aud.contains(&server.audience)
            })
    } else {
        // An ambiguous UserInfo mapping prevents resource-target authorization, but does not
        // revoke the ordinary OIDC client audience, which does not rely on that mapping.
        let has_userinfo_audience = mapping_is_unique
            && mapping.is_some_and(|server| decoded.aud.contains(&server.audience));
        (has_userinfo_audience || decoded.aud == [decoded.client_id.clone()])
            && decoded.aud.iter().all(|audience| {
                (audience == &decoded.client_id
                    || (mapping_is_unique
                        && mapping.is_some_and(|server| audience == &server.audience)))
                    && !servers
                        .iter()
                        .any(|server| audience == &server.audience && !is_userinfo(&server))
            })
    }
}

fn enforce_userinfo_dpop<R: Repository>(
    state: &SharedState<R>,
    headers: &axum::http::HeaderMap,
    htu: &str,
    token: &str,
    decoded: &qid_oauth::endpoints::DecodedAccessToken,
    realm: &qid_core::config::RealmConfig,
) -> Option<Response> {
    let resource_metadata = userinfo_resource_metadata_url(state);
    let dpop_binding = decoded.cnf.as_ref().and_then(|cnf| cnf.get("jkt"));
    let invalid_token = |description: &str| {
        qid_http::oauth_error_response_with_bearer_and_metadata(
            axum::http::StatusCode::UNAUTHORIZED,
            "invalid_token",
            description,
            resource_metadata.as_deref(),
        )
    };
    // RFC 9449 section 9: when the token realm requires a DPoP nonce, a
    // DPoP-bound presentation without a usable nonce answers 401 with a DPoP
    // `use_dpop_nonce` challenge and a fresh `DPoP-Nonce` instead of user claims.
    // Other validation failures keep the existing `invalid_token` response,
    // and certificate-only presentations are unchanged.
    if realm.protocols.oauth.dpop.nonce && dpop_binding.is_some() {
        let proof_token = match qid_oauth::dpop::extract_dpop_header(headers) {
            Ok(header) => match header
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some(proof) => match qid_oauth::dpop::extract_dpop_jkt(proof) {
                    Ok(token) => Some(token),
                    Err(error) => return Some(invalid_token(&error.to_string())),
                },
                None => None,
            },
            Err(error) => return Some(invalid_token(&error.to_string())),
        };
        match proof_token {
            None => {
                if let Err(error) = qid_oauth::endpoints::enforce_sender_constrained_access_token(
                    state,
                    headers,
                    &Method::GET,
                    htu,
                    token,
                    decoded,
                ) {
                    return Some(invalid_token(&error.to_string()));
                }
            }
            Some(proof) => {
                let required_nonce = match qid_oauth::dpop::dpop_nonce_from_proof(&proof) {
                    Ok(nonce) => nonce,
                    Err(error) => return Some(invalid_token(&error.to_string())),
                };
                match required_nonce {
                    None => {
                        let fresh = state
                            .dpop_state
                            .issue_nonce(util::now_seconds())
                            .ok();
                        return Some(qid_http::dpop_nonce_challenge_response(
                            "DPoP proof nonce is required",
                            fresh.as_deref(),
                        ));
                    }
                    Some(required) => {
                        match qid_oauth::endpoints::enforce_sender_constrained_access_token_with_nonce(
                            state,
                            headers,
                            &Method::GET,
                            htu,
                            token,
                            decoded,
                            Some(&required),
                        ) {
                            Ok(()) => {}
                            Err(qid_core::error::QidError::DpopNonce { message }) => {
                                let fresh = state
                                    .dpop_state
                                    .issue_nonce(util::now_seconds())
                                    .ok();
                                return Some(qid_http::dpop_nonce_challenge_response(
                                    &message,
                                    fresh.as_deref(),
                                ));
                            }
                            Err(error) => return Some(invalid_token(&error.to_string())),
                        }
                    }
                }
            }
        }
    } else if let Err(error) = qid_oauth::endpoints::enforce_sender_constrained_access_token(
        state,
        headers,
        &Method::GET,
        htu,
        token,
        decoded,
    ) {
        return Some(invalid_token(&error.to_string()));
    }
    None
}

/// Project the family-bound `userinfo` selector for the presented access token.
/// Returns `None` (omit silently) when the family, policy, attestation, or
/// consent state does not permit release. Storage errors omit as well so the
/// existing UserInfo behavior is unchanged.
async fn userinfo_verified_claims<R: Repository>(
    state: &SharedState<R>,
    realm: &qid_core::config::RealmConfig,
    decoded: &qid_oauth::endpoints::DecodedAccessToken,
) -> Option<Value> {
    let family_id = decoded.family_id.as_deref()?;
    let family = state.repo.get_token_family(family_id).await.ok()??;
    if family.revoked
        || family.realm_id != decoded.realm_id
        || family.realm_id != realm.id
        || family.user_id != decoded.user_id
        || family.client_id != decoded.client_id
    {
        return None;
    }
    let deadline = family.refresh_expires_at?;
    let now = util::now_seconds();
    if now >= deadline {
        return None;
    }
    let selector = family.userinfo_verified_claims.clone()?;
    if !family.scopes.iter().any(|s| s == "openid")
        || !decoded.scope.split(' ').any(|s| s == "openid")
    {
        return None;
    }
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from(realm.id.clone()), &decoded.client_id)
        .await
        .ok()?
        .filter(|client| client.realm_id == realm.id && client.client_id == decoded.client_id)?;
    if !qid_core::oauth::client_registration_matches(
        family.client_registration_id.as_deref(),
        &client,
    ) {
        return None;
    }
    let policy =
        qid_core::identity_assurance::release_policy(realm, &client, &family.scopes, false)?;
    let narrowed = qid_core::identity_assurance::select(selector.0, policy)?;
    let snapshot = state
        .repo
        .current_ciam_attestation(&RealmId::from(realm.id.clone()), &decoded.user_id, now)
        .await
        .ok()??;
    let grants = state
        .repo
        .list_ciam_consent_grants(
            &RealmId::from(realm.id.clone()),
            &decoded.user_id,
            Some(decoded.client_id.as_str()),
        )
        .await
        .ok()?
        .into_iter()
        .filter(|grant| {
            qid_core::oauth::client_registration_matches(
                grant.client_registration_id.as_deref(),
                &client,
            )
        })
        .collect::<Vec<_>>();
    let allowed_frameworks: Vec<&str> = policy
        .allowed_frameworks
        .iter()
        .map(String::as_str)
        .collect();
    let allowed_claims: Vec<&str> = policy.allowed_claims.iter().map(String::as_str).collect();
    let context = qid_core::identity_assurance::Release {
        realm_id: &realm.id,
        user_id: &decoded.user_id,
        client_id: &decoded.client_id,
        allowed_frameworks: &allowed_frameworks,
        allowed_claims: &allowed_claims,
        grants: &grants,
        now_epoch_seconds: now,
    };
    qid_core::identity_assurance::release(&Value::Object(narrowed.0), Some(&snapshot), &context)
}

/// WebFinger (RFC 7033) endpoint for OIDC issuer discovery.
/// Supports `resource=acct:user@domain` and
/// `rel=http://openid.net/specs/connect/1.0/issuer`.
#[derive(Debug, Deserialize)]
struct WebFingerQuery {
    resource: Option<String>,
    rel: Option<String>,
}

async fn webfinger<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Query(query): Query<WebFingerQuery>,
) -> Response {
    let resource = match query.resource {
        Some(r) => r,
        None => {
            return qid_http::error_response(bad_request(
                "WebFinger requires a resource parameter",
            ));
        }
    };
    let rel = query.rel.unwrap_or_default();
    let issuer = match issuer_for_webfinger_resource(&state, &resource) {
        Ok(issuer) => issuer,
        Err(error) => return qid_http::error_response(error),
    };
    let mut links: Vec<serde_json::Value> = Vec::new();
    if rel.is_empty() || rel == "http://openid.net/specs/connect/1.0/issuer" {
        links.push(serde_json::json!({
            "rel": "http://openid.net/specs/connect/1.0/issuer",
            "href": issuer,
        }));
    }
    Json(serde_json::json!({
        "subject": resource,
        "links": links,
    }))
    .into_response()
}

fn issuer_for_webfinger_resource<R: Repository>(
    state: &SharedState<R>,
    resource: &str,
) -> QidResult<String> {
    let domain = resource
        .strip_prefix("acct:")
        .and_then(|acct| acct.rsplit_once('@').map(|(_, domain)| domain))
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
        .ok_or_else(|| bad_request("WebFinger resource must be acct:user@domain"))?;
    let mut matched = None;
    for realm in &state.config.realms {
        let issuer_host = issuer_host(&realm.issuer);
        if issuer_host.as_deref() == Some(domain) || realm.id == domain {
            if matched.is_some() {
                return Err(bad_request(
                    "WebFinger resource domain matches multiple realms",
                ));
            }
            matched = Some(realm.issuer.clone());
        }
    }
    matched.ok_or_else(|| not_found(format!("issuer for WebFinger resource {resource}")))
}

fn issuer_host(issuer: &str) -> Option<String> {
    let without_scheme = issuer.split_once("://")?.1;
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let host = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.split_once(']').map(|(host, _)| host))
        .unwrap_or_else(|| host.split_once(':').map(|(host, _)| host).unwrap_or(host));
    (!host.trim().is_empty()).then(|| host.trim().to_string())
}

async fn check_session_iframe<R: Repository>(State(state): State<Arc<SharedState<R>>>) -> Response {
    let realm = match metadata_realm(&state, None) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    check_session_iframe_response(&state, &realm.id)
}

async fn check_session_iframe_for_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
) -> Response {
    check_session_iframe_response(&state, &realm)
}

fn check_session_iframe_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
) -> Response {
    let cookie_name = match state.realm(realm_id) {
        Some(realm) => realm.browser_session.cookie_name.clone(),
        None => {
            return qid_http::error_response(not_found(format!("realm {realm_id}")));
        }
    };
    let html = format!(
        r#"<!doctype html>
<html>
  <body>
    <script>
      window.addEventListener("message", function(e) {{
        if (typeof e.data !== "object") return;
        switch (e.data.type) {{
          case "op.si.check":
            var sid = readCookie("{cookie_name}");
            setTimeout(function() {{
              if (sid && e.data.sid && sid === e.data.sid) {{
                e.source.postMessage("unchanged", e.origin);
              }} else if (sid && e.data.sid) {{
                e.source.postMessage("changed", e.origin);
              }} else {{
                e.source.postMessage("unchanged", e.origin);
              }}
            }}, 0);
            break;
        }}
      }});
      function readCookie(name) {{
        var match = document.cookie.match(new RegExp("(^| )" + name + "=([^;]+)"));
        return match ? decodeURIComponent(match[2]) : null;
      }}
    </script>
  </body>
</html>"#
    );
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
}

#[cfg(test)]
mod logout_tests;
