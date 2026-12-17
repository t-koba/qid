//! OIDC Provider routes.

use crate::provider::{authorize_get, authorize_post};
use crate::{bad_request, internal_error, not_found, unauthorized};
use axum::{
    Extension, Form, Json, Router,
    extract::{OriginalUri, Path, Query, State},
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

const BACKCHANNEL_LOGOUT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn build_logout_token<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    subject: Option<&str>,
    sid: Option<&str>,
    client_id: &str,
) -> Option<String> {
    let now = util::now_seconds() as usize;

    let claims = JwtClaims {
        iss: Some(issuer.to_string()),
        sub: subject.map(str::to_owned),
        aud: Some(Audience::single(client_id.to_string())),
        exp: Some(now + 300), // 5 minutes
        nbf: Some(now),
        iat: Some(now),
        jti: Some(ulid::Ulid::new().to_string()),
        extra: {
            let mut extra = HashMap::new();
            extra.insert(
                "events".to_string(),
                json!({
                    "http://schemas.openid.net/event/backchannel-logout": {}
                }),
            );
            if let Some(sid) = sid {
                extra.insert("sid".to_string(), json!(sid));
            }
            extra
        },
    };

    state.signer.sign(&claims).ok()
}

struct BackchannelLogoutDelivery {
    client_id: String,
    uri: String,
    token: String,
    policy: qid_core::config::DestinationPolicyConfig,
}

async fn send_backchannel_logout(
    client: &reqwest::Client,
    logout_uri: &str,
    logout_token: &str,
    policy: &qid_core::config::DestinationPolicyConfig,
) -> Result<(), String> {
    let destination = policy
        .authorize(logout_uri)
        .map_err(|reason| reason.to_string())?;
    let response = client
        .post(destination)
        .form(&[("logout_token", logout_token)])
        .send()
        .await
        .map_err(|_| "transport_failed".to_string())?;
    if !response.status().is_success() {
        return Err("endpoint_status_failed".to_string());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallbackAdmissionError {
    AdmissionCapacityFull,
    WaitExpired,
    Closed,
}

impl CallbackAdmissionError {
    fn reason(self) -> &'static str {
        match self {
            Self::AdmissionCapacityFull => "delivery_admission_full",
            Self::WaitExpired => "delivery_admission_timeout",
            Self::Closed => "delivery_budget_closed",
        }
    }
}

async fn admit_callback_fanout(
    slots: Arc<tokio::sync::Semaphore>,
    admission_slots: Arc<tokio::sync::Semaphore>,
    timeout: std::time::Duration,
) -> Result<
    (
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    ),
    CallbackAdmissionError,
> {
    let admission = match admission_slots.try_acquire_owned() {
        Ok(permit) => permit,
        Err(tokio::sync::TryAcquireError::NoPermits) => {
            return Err(CallbackAdmissionError::AdmissionCapacityFull);
        }
        Err(tokio::sync::TryAcquireError::Closed) => {
            return Err(CallbackAdmissionError::Closed);
        }
    };
    let callback = match slots.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(tokio::sync::TryAcquireError::Closed) => {
            return Err(CallbackAdmissionError::Closed);
        }
        Err(tokio::sync::TryAcquireError::NoPermits) => {
            match tokio::time::timeout(timeout, slots.acquire_owned()).await {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => return Err(CallbackAdmissionError::Closed),
                Err(_) => return Err(CallbackAdmissionError::WaitExpired),
            }
        }
    };
    Ok((admission, callback))
}

async fn send_backchannel_logout_batch(
    realm_id: &str,
    client: reqwest::Client,
    slots: Arc<tokio::sync::Semaphore>,
    concurrency: usize,
    deliveries: Vec<BackchannelLogoutDelivery>,
    _admission: tokio::sync::OwnedSemaphorePermit,
    first_slot: tokio::sync::OwnedSemaphorePermit,
) {
    let mut deliveries = deliveries.into_iter();
    let mut first_slot = Some(first_slot);
    let mut tasks = tokio::task::JoinSet::new();
    let mut slots_closed = false;

    loop {
        while !slots_closed && tasks.len() < concurrency {
            let Some(delivery) = deliveries.next() else {
                break;
            };
            let slot = match first_slot.take() {
                Some(slot) => slot,
                None => match slots.clone().acquire_owned().await {
                    Ok(slot) => slot,
                    Err(error) => {
                        tracing::warn!(
                            realm_id = %realm_id,
                            client_id = %delivery.client_id,
                            purpose = "backchannel_logout",
                            reason = "delivery_budget_closed",
                            error = %error,
                            "callback delivery failed"
                        );
                        slots_closed = true;
                        break;
                    }
                },
            };
            let client = client.clone();
            let task_realm_id = realm_id.to_owned();
            tasks.spawn(async move {
                let _slot = slot;
                let client_id = delivery.client_id;
                let result = send_backchannel_logout(
                    &client,
                    &delivery.uri,
                    &delivery.token,
                    &delivery.policy,
                )
                .await;
                (task_realm_id, client_id, result)
            });
        }

        let Some(result) = tasks.join_next().await else {
            break;
        };
        match result {
            Ok((task_realm_id, client_id, Err(reason))) => tracing::warn!(
                realm_id = %task_realm_id,
                client_id = %client_id,
                purpose = "backchannel_logout",
                reason = %reason,
                "callback delivery failed"
            ),
            Ok((_task_realm_id, _client_id, Ok(()))) => {}
            Err(error) => tracing::warn!(
                realm_id = %realm_id,
                purpose = "backchannel_logout",
                reason = "callback_task_failed",
                error = %error,
                "callback delivery failed"
            ),
        }
    }
}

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
        .route(&paths.frontchannel_logout, get(frontchannel_logout))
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
    Json(Value::Object(metadata)).into_response()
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
    if !state
        .config
        .realms
        .iter()
        .any(|realm| realm.protocols.oidc.enabled && realm.protocols.oidc.userinfo)
    {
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
    let servers = &realm.protocols.oauth.resource_servers;
    let is_userinfo = |server: &&OAuthResourceServerConfig| {
        server.audience == htu || server.resources.contains(&htu)
    };
    let mut mappings = servers.iter().filter(is_userinfo);
    let mapping = mappings.next();
    let mapping_is_unique = mappings.next().is_none();
    let eligible = if !decoded.resource.is_empty() {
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
    };
    if !eligible {
        return invalid_token("access token is not valid for UserInfo");
    }
    // RFC 9449 section 9: when the token realm requires a DPoP nonce, a
    // DPoP-bound presentation without a usable nonce answers 401 with a DPoP
    // `use_dpop_nonce` challenge and a fresh `DPoP-Nonce` instead of user claims.
    // Other validation failures keep the existing `invalid_token` response,
    // and certificate-only presentations are unchanged.
    if realm.protocols.oauth.dpop.nonce && dpop_binding.is_some() {
        let proof_token = match qid_oauth::dpop::extract_dpop_header(&headers) {
            Ok(header) => match header
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some(proof) => match qid_oauth::dpop::extract_dpop_jkt(proof) {
                    Ok(token) => Some(token),
                    Err(error) => return invalid_token(&error.to_string()),
                },
                None => None,
            },
            Err(error) => return invalid_token(&error.to_string()),
        };
        match proof_token {
            None => {
                if let Err(error) = qid_oauth::endpoints::enforce_sender_constrained_access_token(
                    &state,
                    &headers,
                    &Method::GET,
                    &htu,
                    token,
                    &decoded,
                ) {
                    return invalid_token(&error.to_string());
                }
            }
            Some(proof) => {
                let required_nonce = match qid_oauth::dpop::dpop_nonce_from_proof(&proof) {
                    Ok(nonce) => nonce,
                    Err(error) => return invalid_token(&error.to_string()),
                };
                match required_nonce {
                    None => {
                        let fresh = state
                            .dpop_state
                            .issue_nonce(util::now_seconds())
                            .ok();
                        return qid_http::dpop_nonce_challenge_response(
                            "DPoP proof nonce is required",
                            fresh.as_deref(),
                        );
                    }
                    Some(required) => {
                        match qid_oauth::endpoints::enforce_sender_constrained_access_token_with_nonce(
                            &state,
                            &headers,
                            &Method::GET,
                            &htu,
                            token,
                            &decoded,
                            Some(&required),
                        ) {
                            Ok(()) => {}
                            Err(qid_core::error::QidError::DpopNonce { message }) => {
                                let fresh = state
                                    .dpop_state
                                    .issue_nonce(util::now_seconds())
                                    .ok();
                                return qid_http::dpop_nonce_challenge_response(
                                    &message,
                                    fresh.as_deref(),
                                );
                            }
                            Err(error) => return invalid_token(&error.to_string()),
                        }
                    }
                }
            }
        }
    } else if let Err(error) = qid_oauth::endpoints::enforce_sender_constrained_access_token(
        &state,
        &headers,
        &Method::GET,
        &htu,
        token,
        &decoded,
    ) {
        return invalid_token(&error.to_string());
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

#[derive(Debug, Deserialize)]
struct LogoutRequest {
    id_token_hint: Option<String>,
    client_id: Option<String>,
    post_logout_redirect_uri: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BackchannelLogoutRequest {
    logout_token: String,
}

// Only authoritative local termination is fallible here. RP notifications remain
// a separate, best-effort phase after these operations succeed.
async fn terminate_backchannel_sessions<S: SessionRepository>(
    repo: &S,
    realm_id: &str,
    sid: Option<&str>,
    sub: Option<&str>,
    invalidate: impl Fn(&str),
) -> QidResult<()> {
    if let Some(sid) = sid {
        let revoked = repo.revoke_session(sid, Some(realm_id)).await?;
        if revoked
            || repo
                .get_session(sid)
                .await?
                .is_some_and(|session| session.realm_id == realm_id)
        {
            invalidate(sid);
        }
    }
    if let Some(sub) = sub {
        let sessions = repo.list_sessions(realm_id, Some(sub)).await?;
        #[cfg(test)]
        let repo = logout_tests::ObservedSessions(repo);
        for session in sessions.iter().filter(|session| !session.revoked) {
            repo.revoke_session(&session.id, Some(realm_id)).await?;
            invalidate(&session.id);
        }
    }
    Ok(())
}

const LOGOUT_CONFIRMATION_TYP: &str = "qid-logout-confirmation+jwt";

// Direct POST retains its original form and redirect semantics. Confirmation
// resumes the GET flow, using only the signed round-trip parameters.
#[derive(Deserialize)]
struct LogoutPost {
    confirm_token: Option<String>,
    #[serde(flatten)]
    request: LogoutRequest,
}

#[derive(Deserialize)]
struct LogoutState {
    state: Option<String>,
    #[serde(skip)]
    confirmation: Option<LogoutBinding>,
}

struct LogoutBinding {
    issuer: String,
    session_id_hash: Option<String>,
}

/// SHA-256 of the session id, base64url-encoded without padding.
///
/// The confirmation token binds to this hash so it never carries the raw
/// session credential (the `HttpOnly` cookie value). Same encoding as the
/// DPoP `jkt` thumbprint via [`util::sha256_base64url`].
fn session_id_hash(id: &str) -> String {
    util::sha256_base64url(id.as_bytes())
}

fn logout_confirmation<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    client_id: &str,
    redirect: Option<&str>,
    round_trip: &LogoutState,
    session_id_hash: Option<&str>,
) -> Response {
    let now = util::now_seconds() as usize;
    let claims = JwtClaims {
        iss: Some(issuer.into()),
        sub: None,
        aud: None,
        iat: Some(now),
        nbf: Some(now),
        exp: Some(now + 300),
        jti: Some(ulid::Ulid::new().to_string()),
        extra: HashMap::from([
            ("client_id".into(), json!(client_id)),
            ("post_logout_redirect_uri".into(), json!(redirect)),
            ("state".into(), json!(round_trip.state)),
            ("session_id_hash".into(), json!(session_id_hash)),
        ]),
    };
    let Ok(token) = state.signer.sign_with_typ(&claims, LOGOUT_CONFIRMATION_TYP) else {
        return qid_http::error_response(internal_error("failed to sign logout confirmation"));
    };
    let action = escape_html_attr(&state.paths.logout);
    let client = escape_html_attr(client_id);
    let page = format!(
        r#"<!doctype html><title>Confirm logout</title>
<p>Logging out of {client} will end your session.</p>
<form method="POST" action="{action}">
<input type="hidden" name="confirm_token" value="{token}">
<button type="submit">Log out</button></form>"#
    );
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_SECURITY_POLICY,
                "frame-ancestors 'none'; base-uri 'none'",
            ),
        ],
        axum::response::Html(page),
    )
        .into_response()
}

fn confirmed_logout<R: Repository>(
    state: &SharedState<R>,
    token: &str,
) -> Option<(LogoutRequest, LogoutState)> {
    let data = state.signer.decode_signature_only(token).ok()?;
    let claims = data.claims;
    let now = util::now_seconds() as usize;
    if data.header.typ.as_deref() != Some(LOGOUT_CONFIRMATION_TYP)
        || claims.exp? <= now
        || claims.nbf? > now
    {
        return None;
    }
    let mut extra = claims.extra;
    Some((
        LogoutRequest {
            id_token_hint: None,
            client_id: Some(extra.get("client_id")?.as_str()?.to_owned()),
            post_logout_redirect_uri: serde_json::from_value(
                extra.remove("post_logout_redirect_uri")?,
            )
            .ok()?,
        },
        LogoutState {
            state: serde_json::from_value(extra.remove("state")?).ok()?,
            confirmation: Some(LogoutBinding {
                issuer: claims.iss?,
                session_id_hash: serde_json::from_value(extra.remove("session_id_hash")?).ok()?,
            }),
        },
    ))
}

async fn logout_get<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(original_uri): OriginalUri,
    headers: axum::http::HeaderMap,
    Query(form): Query<LogoutRequest>,
    Query(round_trip): Query<LogoutState>,
) -> Response {
    let mut form = form;
    form.id_token_hint = form.id_token_hint.filter(|hint| !hint.is_empty());
    logout_with_sessions(
        &state,
        state.repo.as_ref(),
        original_uri,
        headers,
        form,
        Some(round_trip),
    )
    .await
}

async fn logout<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(original_uri): OriginalUri,
    headers: axum::http::HeaderMap,
    Form(post): Form<LogoutPost>,
) -> Response {
    let (form, round_trip) = if let Some(token) = post.confirm_token {
        let Some((form, bound)) = confirmed_logout(&state, &token) else {
            return qid_http::error_response(bad_request("invalid logout confirmation"));
        };
        (form, Some(bound))
    } else {
        (post.request, None)
    };
    logout_with_sessions(
        &state,
        state.repo.as_ref(),
        original_uri,
        headers,
        form,
        round_trip,
    )
    .await
}

async fn logout_with_sessions<R: Repository, S: SessionRepository>(
    state: &SharedState<R>,
    sessions: &S,
    original_uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    mut form: LogoutRequest,
    round_trip: Option<LogoutState>,
) -> Response {
    let mut logout_realm_id = None;
    let mut logout_issuer = None;

    let cookie_header = qid_http::combined_cookie_header(&headers);

    // RP-Initiated Logout 1.0 §2.4: validate id_token_hint if present
    if let Some(ref hint) = form.id_token_hint {
        match state.signer.decode_signature_only(hint) {
            Ok(data) => {
                let claims = &data.claims;
                let Some(realm) = claims
                    .iss
                    .as_deref()
                    .and_then(|iss| realm_by_issuer(state, iss))
                else {
                    return qid_http::error_response(bad_request(
                        "id_token_hint iss does not match a configured realm issuer",
                    ));
                };
                logout_realm_id = Some(realm.id.clone());
                logout_issuer = Some(realm.issuer.clone());
                // Validate sub is present
                if claims.sub.is_none() {
                    return qid_http::error_response(bad_request("id_token_hint missing sub"));
                }
                // Validate aud if client_id is provided
                if let Some(ref client_id) = form.client_id
                    && !claims.aud_contains(client_id)
                {
                    return qid_http::error_response(bad_request(
                        "id_token_hint aud does not match client_id",
                    ));
                }
                // Only an unambiguous audience identifies the redirect client.
                if round_trip.is_some() && form.client_id.is_none() {
                    form.client_id = match claims.aud.as_ref() {
                        Some(Audience::Single(id)) => Some(id.clone()),
                        Some(Audience::Multiple(ids)) if ids.len() == 1 => ids.first().cloned(),
                        _ => None,
                    };
                }
                // RP-Initiated Logout 1.0 §2.5: if id_token_hint contains a sid claim,
                // validate it matches the current browser session.
                if let Some(claims_sid) = claims.extra.get("sid").and_then(|v| v.as_str()) {
                    let current_sid = state.realm(&realm.id).and_then(|runtime_realm| {
                        cookie_header.as_deref().and_then(|cookie| {
                            qid_http::parse_cookie(
                                cookie,
                                &runtime_realm.browser_session.cookie_name,
                            )
                        })
                    });
                    if let Some(current_sid) = current_sid
                        && claims_sid != current_sid.as_str()
                    {
                        return qid_http::error_response(bad_request(
                            "id_token_hint sid does not match current session",
                        ));
                    }
                }
            }
            Err(e) => {
                return qid_http::error_response(bad_request(format!(
                    "id_token_hint signature validation failed: {e}"
                )));
            }
        }
    }
    if logout_realm_id.is_none()
        && let Some(client_id) = form.client_id.as_deref()
    {
        let realm = match logout_client_realm(state, client_id).await {
            Ok(realm) => realm,
            Err(error) => return qid_http::error_response(error),
        };
        logout_realm_id = Some(realm.id.clone());
        logout_issuer = Some(realm.issuer.clone());
    }
    let Some(realm_id) = logout_realm_id.as_deref() else {
        return qid_http::error_response(bad_request(
            "logout requires id_token_hint or client_id to determine realm",
        ));
    };
    let logout_enabled = state
        .config
        .realms
        .iter()
        .filter(|realm| {
            logout_realm_id
                .as_deref()
                .is_none_or(|realm_id| realm.id == realm_id)
        })
        .any(|realm| {
            realm.protocols.oidc.enabled && {
                let path = original_uri.path();
                if path == state.paths.backchannel_logout {
                    realm.protocols.oidc.logout.backchannel
                } else if path == state.paths.frontchannel_logout {
                    realm.protocols.oidc.logout.frontchannel
                } else {
                    realm.protocols.oidc.logout.backchannel
                        || realm.protocols.oidc.logout.frontchannel
                }
            }
        });
    if !logout_enabled {
        return qid_http::error_response(bad_request("OIDC logout is disabled"));
    }

    let confirmation = round_trip.as_ref().and_then(|q| q.confirmation.as_ref());
    if let Some(bound) = confirmation
        && Some(bound.issuer.as_str()) != logout_issuer.as_deref()
    {
        return qid_http::error_response(bad_request("invalid logout confirmation issuer"));
    }
    let Some(realm) = state.realm(realm_id) else {
        return qid_http::error_response(bad_request("logout realm is not available at runtime"));
    };
    let cookie_name = &realm.browser_session.cookie_name;
    let mut session_id = cookie_header
        .as_deref()
        .and_then(|c| qid_http::parse_cookie(c, cookie_name));
    let session = match session_id.as_deref() {
        Some(sid) => match sessions.get_session(sid).await {
            Ok(session) => session,
            Err(error) => return qid_http::error_response(error),
        },
        None => None,
    };
    let foreign_session = session.as_ref().is_some_and(|s| s.realm_id != realm_id);
    let mut session = session.filter(|s| s.realm_id == realm_id);
    if foreign_session {
        session_id = None;
    }

    // Bind the prompt and its answer to the same live session, not a stale cookie.
    if form.id_token_hint.is_none()
        && let (Some(query), Some(client_id), Some(issuer)) = (
            &round_trip,
            form.client_id.as_deref(),
            logout_issuer.as_deref(),
        )
    {
        session = session.filter(|s| s.is_active(util::now_seconds()));
        session_id = session.as_ref().map(|s| s.id.clone());
        let current_hash = session_id.as_deref().map(session_id_hash);
        let Some(bound) = confirmation else {
            return logout_confirmation(
                state,
                issuer,
                client_id,
                form.post_logout_redirect_uri.as_deref(),
                query,
                current_hash.as_deref(),
            );
        };
        if bound.session_id_hash != current_hash {
            return qid_http::error_response(bad_request("invalid logout confirmation"));
        }
    }

    let user_id = session.as_ref().map(|session| session.user_id.clone());

    // Get all clients with logout URIs for OP-initiated logout
    let mut clients_with_logout_uris = Vec::new();
    for realm in &state.config.realms {
        if logout_realm_id
            .as_deref()
            .is_some_and(|realm_id| realm.id != realm_id)
        {
            continue;
        }
        clients_with_logout_uris.extend(
            state
                .repo
                .list_clients(&RealmId::from(realm.id.clone()))
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|c| {
                    c.backchannel_logout_uri.is_some() || c.frontchannel_logout_uri.is_some()
                }),
        );
    }

    let (mut redirect_uri, redirect_error) = match validate_post_logout_redirect_uri(
        state,
        round_trip.as_ref().map(|_| realm_id),
        form.client_id.as_deref(),
        form.post_logout_redirect_uri.as_deref(),
    )
    .await
    {
        Ok(redirect_uri) => (redirect_uri, None),
        Err(error) => (None, Some(error)),
    };

    if let (Some(uri), Some(value)) = (
        &mut redirect_uri,
        round_trip.as_ref().and_then(|q| q.state.as_deref()),
    ) {
        uri.push(if uri.contains('?') { '&' } else { '?' });
        uri.push_str("state=");
        uri.push_str(&urlencoding::encode(value));
    }

    // Reserve a bounded fanout and one callback slot before local revocation,
    // so overload can return a retryable response without losing notifications.
    // The bounded attempts run after revocation; remote failures remain best-effort.
    let sid = session_id.as_deref();
    let mut iframes = String::new();
    if let Some(issuer) = logout_issuer.as_deref() {
        for client in &clients_with_logout_uris {
            if let Some(uri) = &client.frontchannel_logout_uri {
                // `sid` is an unvalidated request cookie: URL-encode the query
                // components and HTML-escape the full `src` so a crafted value
                // cannot break out of the attribute.
                let iframe_src = match sid {
                    Some(sid) => format!(
                        "{}?iss={}&sid={}",
                        uri,
                        urlencoding::encode(issuer),
                        urlencoding::encode(sid)
                    ),
                    None => format!("{}?iss={}", uri, urlencoding::encode(issuer)),
                };
                iframes.push_str(&format!(
                    r#"<iframe src="{}" style="display:none;"></iframe>"#,
                    escape_html_attr(&iframe_src)
                ));
            }
        }
    }

    let mut callback_fanout = None;
    if let Some(ref user_id) = user_id
        && let Some(issuer) = logout_issuer.as_deref()
    {
        let mut eligible = Vec::new();
        for client in &clients_with_logout_uris {
            let Some(uri) = &client.backchannel_logout_uri else {
                continue;
            };
            let policy = state
                .config
                .realms
                .iter()
                .find(|realm| realm.id == client.realm_id && realm.id == realm_id)
                .map(|realm| {
                    realm
                        .client_callback_destinations
                        .backchannel_logout
                        .clone()
                });
            let Some(policy) = policy else {
                tracing::warn!(realm_id = %realm_id, client_id = %client.client_id,
                    purpose = "backchannel_logout", reason = "realm_mismatch",
                    "callback delivery skipped");
                continue;
            };
            if let Err(reason) = policy.authorize(uri) {
                tracing::warn!(
                    realm_id = %realm_id,
                    client_id = %client.client_id,
                    purpose = "backchannel_logout",
                    reason = %reason,
                    "callback delivery skipped"
                );
                continue;
            }
            eligible.push((client.client_id.clone(), uri.clone(), policy));
        }

        if !eligible.is_empty() {
            let subject = state
                .repo
                .get_user_by_id(user_id)
                .await
                .ok()
                .flatten()
                .map(|user| user.id);
            let deliveries: Vec<_> = eligible
                .into_iter()
                .filter_map(|(client_id, uri, policy)| {
                    let token =
                        build_logout_token(state, issuer, subject.as_deref(), sid, &client_id)?;
                    Some(BackchannelLogoutDelivery {
                        client_id,
                        uri,
                        token,
                        policy,
                    })
                })
                .collect();
            if !deliveries.is_empty() {
                let client = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(BACKCHANNEL_LOGOUT_TIMEOUT)
                    .build();
                match client {
                    Ok(client) => match admit_callback_fanout(
                        state.callback_delivery_slots.clone(),
                        state.callback_admission_slots.clone(),
                        BACKCHANNEL_LOGOUT_TIMEOUT,
                    )
                    .await
                    {
                        Ok((admission, first_slot)) => {
                            callback_fanout = Some((client, deliveries, admission, first_slot));
                        }
                        Err(error) => {
                            tracing::warn!(
                                realm_id = %realm_id,
                                purpose = "backchannel_logout",
                                reason = error.reason(),
                                "callback fanout admission failed"
                            );
                            return qid_http::error_response(
                                qid_core::error::QidError::TooManyRequests {
                                    message: "logout callback capacity is busy; retry logout"
                                        .to_string(),
                                },
                            );
                        }
                    },
                    Err(_) => {
                        for delivery in deliveries {
                            tracing::warn!(realm_id = %realm_id, client_id = %delivery.client_id,
                                purpose = "backchannel_logout", reason = "client_build_failed",
                                "callback delivery failed");
                        }
                    }
                }
            }
        }
    }

    if let Some(session) = &session {
        match sessions.revoke_session(&session.id, Some(realm_id)).await {
            Ok(true) => state.session_cache_delete(&session.id),
            Ok(false) if confirmation.is_some() => {
                return qid_http::error_response(bad_request("invalid logout confirmation"));
            }
            Ok(false) => {}
            Err(error) => return qid_http::error_response(error),
        }
    }

    if let Some((client, deliveries, admission, first_slot)) = callback_fanout {
        send_backchannel_logout_batch(
            realm_id,
            client,
            state.callback_delivery_slots.clone(),
            state.delivery_capacity_per_pool,
            deliveries,
            admission,
            first_slot,
        )
        .await;
    }

    if let Some(error) = redirect_error {
        return qid_http::error_response(error);
    }

    let clear_cookie = match HeaderValue::from_str(&format!(
        "{}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax; Secure",
        cookie_name
    )) {
        Ok(value) => value,
        Err(err) => {
            return qid_http::error_response(internal_error(format!(
                "failed to build logout cookie header: {err}"
            )));
        }
    };

    // A validated redirect is the completion target, not a shortcut: without
    // frontchannel work the browser redirects immediately, otherwise it visits
    // the RP logout pages first via a best-effort completion page.
    let mut resp = if let (Some(_), Some(uri)) = (form.client_id.as_ref(), redirect_uri.as_ref()) {
        if iframes.is_empty() {
            let mut response = Redirect::temporary(uri).into_response();
            if round_trip.is_some() {
                *response.status_mut() = axum::http::StatusCode::FOUND;
            }
            response
        } else {
            let target = escape_html_attr(uri);
            let html = format!(
                r#"<!doctype html>
<html>
  <head><meta http-equiv="refresh" content="1;url={target}"></head>
  <body>
    {iframes}
    <p><a href="{target}">Continue</a></p>
  </body>
</html>"#,
            );
            ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
        }
    } else {
        let html = format!(
            r#"<!doctype html>
<html>
  <body>
    {}
  </body>
</html>"#,
            iframes
        );
        ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
    };
    if !foreign_session {
        resp.headers_mut().insert(header::SET_COOKIE, clear_cookie);
    }
    resp
}

pub(crate) fn escape_html_attr(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn backchannel_logout<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Form(form): Form<BackchannelLogoutRequest>,
) -> Response {
    backchannel_logout_with_sessions(&state, state.repo.as_ref(), form).await
}

async fn backchannel_logout_with_sessions<R: Repository, S: SessionRepository>(
    state: &SharedState<R>,
    sessions: &S,
    form: BackchannelLogoutRequest,
) -> Response {
    // OIDC Back-Channel Logout 1.0 §2.2 mandates signature verification using the
    // issuer's published key material. The decode() call below verifies the
    // signature with the OP's active signer and enforces exp validation
    // (default behaviour of jsonwebtoken::Validation).
    let token_data = match state.signer.decode_signature_only(&form.logout_token) {
        Ok(d) => d,
        Err(e) => {
            return qid_http::oauth_error_response_with_description(
                axum::http::StatusCode::UNAUTHORIZED,
                "invalid_token",
                &format!("invalid logout_token signature: {e}"),
            );
        }
    };
    let claims = &token_data.claims;

    let iss = match claims.iss.as_deref() {
        Some(v) => v,
        None => {
            return qid_http::oauth_error_response_with_description(
                axum::http::StatusCode::BAD_REQUEST,
                "invalid_request",
                "logout_token missing iss",
            );
        }
    };

    // The logout_token's `iss` MUST identify a realm of this OP.
    let Some(logout_realm) = realm_by_issuer(state, iss) else {
        return qid_http::oauth_error_response_with_description(
            axum::http::StatusCode::UNAUTHORIZED,
            "invalid_token",
            "logout_token iss does not match any configured realm",
        );
    };
    if !logout_realm.protocols.oidc.enabled || !logout_realm.protocols.oidc.logout.backchannel {
        return qid_http::error_response(bad_request("OIDC backchannel logout is disabled"));
    }

    // The logout_token's `aud` MUST identify a registered client of this OP.
    let mut aud_known = false;
    for aud in claims.audiences() {
        aud_known = aud_known
            || state
                .repo
                .get_client_by_client_id(&RealmId::from(logout_realm.id.clone()), aud)
                .await
                .ok()
                .flatten()
                .is_some();
    }
    if !aud_known {
        return qid_http::oauth_error_response_with_description(
            axum::http::StatusCode::UNAUTHORIZED,
            "invalid_token",
            "logout_token aud does not match any registered client",
        );
    }

    // OIDC Back-Channel Logout 1.0 §2.6: logout_token MUST NOT contain a nonce.
    if claims.extra.contains_key("nonce") {
        return qid_http::oauth_error_response_with_description(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_request",
            "logout_token must not contain nonce",
        );
    }

    // OIDC Back-Channel Logout 1.0 §2.2: events claim must contain
    // http://schemas.openid.net/event/backchannel-logout.
    let events_valid = claims
        .extra
        .get("events")
        .and_then(|events| events.get("http://schemas.openid.net/event/backchannel-logout"))
        .is_some();
    if !events_valid {
        return qid_http::oauth_error_response_with_description(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_request",
            "logout_token events claim missing backchannel-logout",
        );
    }

    // Extract sid or sub from the logout_token claims
    let sid = claims.extra.get("sid").and_then(|v| v.as_str());
    let sub = claims.sub.as_deref();

    if sid.is_none() && sub.is_none() {
        return qid_http::error_response(bad_request("logout_token must contain sid or sub"));
    }

    if let Err(error) =
        terminate_backchannel_sessions(sessions, &logout_realm.id, sid, sub, |sid| {
            state.session_cache_delete(sid)
        })
        .await
    {
        return qid_http::error_response(error);
    }

    tracing::info!(
        sid = sid,
        sub = sub,
        iss = iss,
        "backchannel_logout: sessions revoked"
    );

    Json(json!({ "result": "acknowledged" })).into_response()
}

async fn frontchannel_logout<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(_original_uri): OriginalUri,
    Query(query): Query<FrontchannelLogoutQuery>,
) -> Response {
    let Some(iss) = query.iss.as_deref() else {
        return qid_http::error_response(bad_request("frontchannel logout requires iss"));
    };
    let Some(realm) = realm_by_issuer(&state, iss) else {
        return qid_http::error_response(bad_request(
            "frontchannel logout iss does not match any configured realm",
        ));
    };
    if !realm.protocols.oidc.enabled || !realm.protocols.oidc.logout.frontchannel {
        return qid_http::error_response(bad_request("OIDC frontchannel logout is disabled"));
    }

    // Frontchannel logout endpoint - renders an iframe for the RP
    // The OP redirects the user's browser here for frontchannel logout
    // This is typically called by the OP when user logs out at the OP
    // `sid` is caller-supplied and reflected into markup: escape it alongside
    // `iss` so a crafted value cannot break out of the script string.
    let iss = escape_html_attr(iss);
    let sid = escape_html_attr(&query.sid.unwrap_or_default());

    let html = format!(
        r#"<!doctype html>
<html>
  <body>
    <script>
      // Frontchannel logout - notify parent window
      window.parent.postMessage({{
        type: "logout",
        iss: "{}",
        sid: "{}"
      }}, "*");
    </script>
  </body>
</html>"#,
        iss, sid
    );

    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
}

#[derive(Debug, Deserialize)]
struct FrontchannelLogoutQuery {
    iss: Option<String>,
    sid: Option<String>,
}

async fn validate_post_logout_redirect_uri<R: Repository>(
    state: &SharedState<R>,
    expected_realm: Option<&str>,
    client_id: Option<&str>,
    redirect_uri: Option<&str>,
) -> QidResult<Option<String>> {
    let Some(redirect_uri) = redirect_uri else {
        return Ok(None);
    };
    let client_id = client_id
        .ok_or_else(|| bad_request("client_id is required for post_logout_redirect_uri"))?;
    let mut found = None;
    for realm in &state.config.realms {
        if let Some(client) = state
            .repo
            .get_client_by_client_id(&RealmId::from(realm.id.clone()), client_id)
            .await?
        {
            if found.is_some() {
                return Err(bad_request("logout client realm is ambiguous"));
            }
            found = Some(client);
        }
    }
    let client = found
        .filter(|client| expected_realm.is_none_or(|realm| client.realm_id == realm))
        .ok_or_else(|| bad_request("unknown logout client"))?;
    if !client
        .post_logout_redirect_uris
        .iter()
        .any(|registered| registered == redirect_uri)
    {
        return Err(bad_request(
            "post_logout_redirect_uri is not registered for client",
        ));
    }
    Ok(Some(redirect_uri.to_string()))
}

async fn logout_client_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    client_id: &str,
) -> QidResult<&'a qid_core::config::RealmConfig> {
    let mut found = None;
    for realm in &state.config.realms {
        if state
            .repo
            .get_client_by_client_id(&RealmId::from(realm.id.clone()), client_id)
            .await?
            .is_some()
        {
            if found.is_some() {
                return Err(bad_request("logout client realm is ambiguous"));
            }
            found = Some(realm);
        }
    }
    found.ok_or_else(|| bad_request("unknown logout client"))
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
