//! OAuth 2.0 endpoints.

mod saml_decrypt_limit;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::{HeaderValue, header},
    middleware,
    response::Response,
    routing::{get, post},
};
use qid_core::config::{OAuthProtocolConfig, RealmConfig, TokenTtlConfig};
use qid_core::error::{QidError, QidResult};
use qid_core::models::{Client, Session};
use qid_core::tenant::RealmId;
use qid_core::{config::ServerPaths, state::SharedState};
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

async fn no_store_device_flow_response(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

macro_rules! error_response_or_return {
    ($result:expr) => {
        match ($result) {
            Ok(value) => value,
            Err(error) => return qid_http::error_response(error),
        }
    };
}
pub(crate) use error_response_or_return;

/// Return only the configured sector, after checking that client metadata
/// agrees with it. Non-pairwise subjects do not need a binding.
///
/// The binding key is the immutable client record ID (`Client.id`), never the
/// caller-chosen public `client_id`: public IDs are reusable across DCR
/// records, so a name match must not transfer sector membership.
pub(crate) fn trusted_pairwise_sector<'a>(
    realm: &'a RealmConfig,
    client: &Client,
) -> Result<Option<&'a str>, &'static str> {
    if client.subject_type.as_deref() != Some("pairwise") {
        return Ok(None);
    }
    let sector = realm
        .pairwise_sector_memberships
        .get(&client.id)
        .ok_or("pairwise_sector_memberships must bind this pairwise client record")?;
    if qid_core::sector_identifier_for_client(client).as_deref() != Some(sector.as_str()) {
        return Err("client metadata does not match the sector in pairwise_sector_memberships");
    }
    Ok(Some(sector))
}

/// Add OAuth endpoint routes with configurable paths.
///
/// The DCR body limit is operator configuration
/// (`server.max_dcr_request_bytes`); requests over the limit are rejected
/// before parsing.
pub fn routes<R: Repository>(
    paths: &ServerPaths,
    max_dcr_request_bytes: usize,
) -> Router<Arc<SharedState<R>>> {
    signed_routes::<R>(paths, max_dcr_request_bytes).merge(unsigned_routes::<R>(paths))
}

/// Routes that may be placed behind RFC 9421 HTTP Message Signature
/// verification for FAPI-style back-channel ingress. Public metadata and
/// browser front-channel endpoints must stay outside this router.
///
/// The DCR body limit is operator configuration
/// (`server.max_dcr_request_bytes`); requests over the limit are rejected
/// before parsing.
pub fn signed_routes<R: Repository>(
    paths: &ServerPaths,
    max_dcr_request_bytes: usize,
) -> Router<Arc<SharedState<R>>> {
    Router::new()
        .route(&paths.token, post(token))
        .route(&paths.introspect, post(introspect))
        .route(&paths.revoke, post(revoke))
        .route(
            &paths.dynamic_client_registration,
            post(dynamic_client_registration).layer(DefaultBodyLimit::max(max_dcr_request_bytes)),
        )
        .route(
            &paths.dynamic_client_registration_management,
            get(dynamic_client_registration_get)
                .put(dynamic_client_registration_update)
                .delete(dynamic_client_registration_delete)
                .layer(DefaultBodyLimit::max(max_dcr_request_bytes)),
        )
}

/// OAuth routes that must remain reachable without message signatures.
pub fn unsigned_routes<R: Repository>(paths: &ServerPaths) -> Router<Arc<SharedState<R>>> {
    let device_approval_path = format!("{}/approve", paths.device_authorization);
    let device_denial_path = format!("{}/deny", paths.device_authorization);
    let ciba_approval_path = format!("{}/approve", paths.backchannel_authentication);
    let ciba_denial_path = format!("{}/deny", paths.backchannel_authentication);
    let no_store_device_flow = middleware::map_response(no_store_device_flow_response);
    Router::new()
        .route(
            &paths.device_authorization,
            post(device_authorization).layer(no_store_device_flow.clone()),
        )
        .route(
            &device_approval_path,
            post(device_authorization_approve).layer(no_store_device_flow.clone()),
        )
        .route(
            &device_denial_path,
            post(device_authorization_deny).layer(no_store_device_flow.clone()),
        )
        .route(
            &paths.device_verification,
            get(device_verification_page).layer(no_store_device_flow.clone()),
        )
        .route(
            &paths.backchannel_authentication,
            post(backchannel_authentication),
        )
        .route(
            &ciba_approval_path,
            get(backchannel_authentication_context).post(backchannel_authentication_approve),
        )
        .route(&ciba_denial_path, post(backchannel_authentication_deny))
        .route("/oauth2/challenge", post(challenge::<R>))
}

#[derive(Debug, Deserialize, Default)]
pub struct TokenRequest {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub scope: Option<String>,
    pub refresh_token: Option<String>,
    pub client_assertion: Option<String>,
    pub client_assertion_type: Option<String>,
    pub device_code: Option<String>,
    pub auth_req_id: Option<String>,
    pub assertion: Option<String>,
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub requested_token_type: Option<String>,
    pub audience: Option<String>,
    pub resource: Option<String>,
    pub authorization_details: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Idle window before the returned refresh token expires. Always present
    /// exactly when `refresh_token` is present (draft-ietf-oauth-refresh-token-expiration-03 `token_timeout`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token_timeout: Option<u64>,
    /// Remaining lifetime of the whole grant. Always present exactly when
    /// `refresh_token` is present (draft-ietf-oauth-refresh-token-expiration-03 `authorization`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_expires_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct IntrospectRequest {
    pub token: String,
    pub response_format: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub audience: Option<String>,
    pub resource: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct IntrospectResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amr: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_format: Option<qid_core::models::TokenFormat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_introspection: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    pub token: String,
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

pub(crate) async fn find_client_across_realms<R: Repository>(
    state: &SharedState<R>,
    client_id: &str,
) -> QidResult<Client> {
    find_client_across_realms_with_messages(
        state,
        client_id,
        "client realm is ambiguous",
        "unknown client",
    )
    .await
}

pub(crate) async fn find_client_across_realms_with_messages<R: Repository>(
    state: &SharedState<R>,
    client_id: &str,
    ambiguous_message: &str,
    unknown_message: &str,
) -> QidResult<Client> {
    // One read answers the client id in every realm the deployment
    // configures; no other realm is read.
    let realm_ids: Vec<RealmId> = state
        .config
        .realms
        .iter()
        .map(|realm_config| RealmId::from(realm_config.id.clone()))
        .collect();
    match qid_storage::lookup_client_across_realms(state.repo.as_ref(), &realm_ids, client_id)
        .await?
    {
        qid_storage::ClientLookup::Found(client) => Ok(*client),
        qid_storage::ClientLookup::Unknown => Err(QidError::Unauthorized {
            message: unknown_message.to_string(),
        }),
        qid_storage::ClientLookup::Ambiguous => Err(QidError::Unauthorized {
            message: ambiguous_message.to_string(),
        }),
    }
}

/// Resolve the UserInfo subject stored with this access token after validating
/// the current client registration and trusted sector binding. Public clients
/// keep the canonical user ID; pairwise tokens without an issued subject fail
/// closed rather than guessing from current metadata.
pub async fn userinfo_subject<R: Repository>(
    state: &SharedState<R>,
    realm: &RealmConfig,
    client_id: &str,
    user_id: &str,
    issued_pairwise_subject: Option<&str>,
) -> QidResult<String> {
    let realm_id = RealmId::from(realm.id.clone());
    let client = state
        .repo
        .get_client_by_client_id(&realm_id, client_id)
        .await?
        .filter(|client| client.realm_id == realm.id && client.client_id == client_id)
        .ok_or_else(|| QidError::Unauthorized {
            message: "UserInfo client registration is unavailable".to_string(),
        })?;
    Ok(
        token::issued_pairwise_subject(realm, &client, user_id, issued_pairwise_subject)?
            .unwrap_or_else(|| user_id.to_string()),
    )
}

pub(crate) fn token_ttl<R: Repository>(state: &SharedState<R>, realm_id: &str) -> TokenTtlConfig {
    state
        .realm(realm_id)
        .map(|realm| realm.token_ttl.clone())
        .unwrap_or_default()
}

pub(crate) fn oauth_feature_enabled<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    feature: impl FnOnce(&OAuthProtocolConfig) -> bool,
) -> bool {
    state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .is_some_and(|realm| feature(&realm.protocols.oauth))
}

mod challenge;
mod ciba;
mod dcr;
mod device_flow;
mod grant_approval;
mod introspect;
mod revoke;
mod token;
mod token_grant;
mod token_issue;

pub use challenge::challenge;
pub(crate) use ciba::ciba_grant;
pub use ciba::{
    backchannel_authentication, backchannel_authentication_approve,
    backchannel_authentication_context, backchannel_authentication_deny,
};
pub use dcr::{
    dynamic_client_registration, dynamic_client_registration_delete,
    dynamic_client_registration_get, dynamic_client_registration_update,
};
pub(crate) use device_flow::device_code_grant;
pub use device_flow::{
    device_authorization, device_authorization_approve, device_authorization_deny,
    device_verification_page,
};
pub use introspect::{
    DecodedAccessToken, bearer_token_from_value, decode_access_token,
    enforce_sender_constrained_access_token, enforce_sender_constrained_access_token_with_nonce,
    extract_bearer_token, introspect,
};
pub use revoke::revoke;
pub use token::token;
pub(crate) use token::{
    ClientCredentials, client_assertion_client_id, extract_basic_client_auth,
    extract_mtls_client_thumbprint, reject_client_id_mismatch, validate_client_authentication,
    verify_client_secret,
};
pub use token_grant::{authorization_code_grant, client_credentials_grant, refresh_token_grant};
pub use token_issue::{
    TokenIssueClaims, access_token_type_for_cnf, decode_opaque_access_token,
    encode_opaque_access_token, format_access_token, issue_access_token, issue_id_token,
    issue_token_pair, release_verified_claims, sign_access_token, sign_refresh_token,
};

pub(crate) use token_issue::{
    checked_capped_token_expiry, checked_token_expiry, generate_jti,
    issue_access_token_bound_to_code, issue_token_pair_bound_to_code,
};

/// Polling cannot replace the authorization context. Revalidate current policy
/// and real sender proof before the caller atomically consumes the grant.
fn validate_grant_target(
    realm: &qid_core::config::RealmConfig,
    req: &TokenRequest,
    client_id: &str,
    resource: &[String],
    audience: &[String],
    granted_scopes: &[String],
    cnf: Option<&serde_json::Value>,
) -> QidResult<Vec<String>> {
    let scopes = req
        .scope
        .as_deref()
        .map(|s| s.split_whitespace().map(String::from).collect::<Vec<_>>())
        .unwrap_or_else(|| granted_scopes.to_vec());
    let requested_audience = req
        .audience
        .as_deref()
        .map(|s| s.split_whitespace().map(String::from).collect::<Vec<_>>());
    let effective_audience = if audience.is_empty() {
        vec![client_id.to_string()]
    } else {
        audience.to_vec()
    };
    if req
        .resource
        .as_ref()
        .is_some_and(|r| resource != [r.clone()])
        || requested_audience
            .as_ref()
            .is_some_and(|a| a != &effective_audience)
        || scopes.iter().any(|scope| !granted_scopes.contains(scope))
    {
        return Err(QidError::BadRequest {
            message: "token request exceeds the approved target or scopes".to_string(),
        });
    }
    // Resolve from the resource again: a changed registration must not silently
    // redirect an already approved grant to a new audience.
    let current = qid_core::oauth::resolve_token_audience(realm, &[], resource, &scopes, cnf)?;
    qid_core::oauth::require_resource_target(realm, &current)?;
    if current != audience {
        return Err(QidError::Unauthorized {
            message: "approved target audience has changed".to_string(),
        });
    }
    Ok(scopes)
}

fn pending_response(outcome: qid_storage::PollOutcome) -> QidError {
    let message = match outcome {
        qid_storage::PollOutcome::Pending => "authorization_pending",
        qid_storage::PollOutcome::SlowDown => "slow_down",
    };
    QidError::Unauthorized {
        message: message.into(),
    }
}
