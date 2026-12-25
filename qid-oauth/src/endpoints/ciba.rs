use axum::{
    Form, Json,
    extract::{Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use qid_core::web::JsonObject;
use qid_core::{
    config::CibaMode,
    error::{QidError, QidResult},
    models::{BackchannelAuthenticationGrant, ClientNotificationToken, ClientType},
    state::SharedState,
    tenant::RealmId,
};
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use super::{
    TokenIssueClaims, TokenRequest, TokenResponse, checked_token_expiry,
    grant_approval::{
        ensure_grant_is_live, ensure_registration_is_current, require_browser_session,
    },
    issue_id_token, issue_token_pair, oauth_feature_enabled, verify_client_secret,
};

#[derive(Deserialize)]
pub struct BackchannelAuthenticationRequest {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_notification_token: Option<String>,
    pub scope: Option<String>,
    pub resource: Option<String>,
    pub login_hint: String,
    pub binding_message: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct BackchannelAuthenticationResponse {
    pub auth_req_id: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Debug, Deserialize)]
pub struct BackchannelAuthenticationApprovalRequest {
    pub auth_req_id: String,
    pub user_id: String,
}

#[derive(Debug, Serialize)]
pub struct BackchannelAuthenticationApprovalResponse {
    pub approved: bool,
}

#[derive(Debug, Deserialize)]
pub struct BackchannelAuthenticationContextQuery {
    pub auth_req_id: String,
}

#[derive(Debug, Serialize)]
pub struct BackchannelAuthenticationContextResponse {
    pub client_id: String,
    pub scopes: Vec<String>,
    pub resource: Vec<String>,
    pub audience: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding_message: Option<String>,
}

pub async fn backchannel_authentication<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Form(req): Form<BackchannelAuthenticationRequest>,
) -> Response {
    match create_backchannel_authentication_grant(&state, req).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

async fn create_backchannel_authentication_grant<R: Repository>(
    state: &SharedState<R>,
    req: BackchannelAuthenticationRequest,
) -> QidResult<BackchannelAuthenticationResponse> {
    let client = super::find_client_across_realms_with_messages(
        state,
        &req.client_id,
        "CIBA client realm is ambiguous",
        "unknown client",
    )
    .await?;
    let realm = state
        .realm(&client.realm_id)
        .ok_or_else(|| QidError::Config {
            message: format!("realm {} not found for CIBA client", client.realm_id),
        })?;
    let ciba_enabled = state
        .config
        .realms
        .iter()
        .find(|candidate| candidate.id == realm.id)
        .is_some_and(|candidate| candidate.protocols.oauth.ciba.enabled);
    if !ciba_enabled {
        return Err(QidError::BadRequest {
            message: "CIBA is disabled".to_string(),
        });
    }
    if client.client_type != ClientType::Confidential {
        return Err(QidError::Unauthorized {
            message: "CIBA requires a confidential client".to_string(),
        });
    }
    if !client
        .grant_types
        .iter()
        .any(|grant| grant == "urn:openid:params:grant-type:ciba")
    {
        return Err(QidError::Unauthorized {
            message: "CIBA grant not allowed for client".to_string(),
        });
    }
    if client.token_endpoint_auth_method != "client_secret_post" {
        return Err(QidError::Unauthorized {
            message: "CIBA client must authenticate with client_secret_post".to_string(),
        });
    }
    verify_client_secret(&client, req.client_secret.as_deref())?;
    let ping_mode = state
        .config
        .realms
        .iter()
        .find(|candidate| candidate.id == realm.id)
        .is_some_and(|candidate| candidate.protocols.oauth.ciba.mode == CibaMode::Ping);
    let client_notification_token = if ping_mode {
        if client
            .backchannel_client_notification_endpoint
            .as_deref()
            .is_none_or(|endpoint| endpoint.trim().is_empty())
        {
            return Err(QidError::BadRequest {
                message: "CIBA Ping requires a registered client notification endpoint".to_string(),
            });
        }
        Some(parse_client_notification_token(
            req.client_notification_token,
        )?)
    } else {
        None
    };
    let user = state
        .repo
        .get_user_by_email(&RealmId::from(realm.id.clone()), &req.login_hint)
        .await?
        .ok_or_else(|| QidError::Unauthorized {
            message: "unknown login_hint".to_string(),
        })?;
    let auth_req_id = format!("ciba_{}", ulid::Ulid::new());
    let now = qid_core::util::now_seconds();
    let ttl_seconds = realm.token_ttl.backchannel_authentication_ttl_seconds;
    // Stored expiries are `i64` epoch seconds: fail closed before storage
    // when `now + ttl_seconds` leaves the signed range.
    let expires_at = checked_token_expiry(now, ttl_seconds, "backchannel authentication")?;
    let scopes = req
        .scope
        .as_deref()
        .unwrap_or(realm.oidc_default_scope.as_str())
        .split(' ')
        .map(String::from)
        .collect::<Vec<_>>();
    let resource = req.resource.iter().cloned().collect::<Vec<_>>();
    let realm_config = super::token::oauth_realm_config(state, &realm.id)?;
    let audience =
        qid_core::oauth::resolve_authorization_audience(realm_config, &[], &resource, &scopes)?;
    qid_core::oauth::require_resource_target(realm_config, &audience)?;
    let grant = BackchannelAuthenticationGrant {
        auth_req_id_hash: qid_core::util::sha256_base64url(&auth_req_id),
        client_id: req.client_id,
        client_registration_id: Some(client.id.clone()),
        realm_id: realm.id.clone(),
        login_hint: req.login_hint,
        binding_message: req.binding_message,
        client_notification_token,
        scopes,
        resource,
        audience,
        user_id: Some(user.id),
        expires_at,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: now,
    };
    state
        .repo
        .store_backchannel_authentication_grant(&grant)
        .await?;
    Ok(BackchannelAuthenticationResponse {
        auth_req_id,
        expires_in: ttl_seconds,
        interval: 5,
    })
}

pub async fn backchannel_authentication_approve<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<BackchannelAuthenticationApprovalRequest>,
) -> Response {
    decide_backchannel_authentication(&state, &headers, &req, true).await
}

pub async fn backchannel_authentication_deny<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<BackchannelAuthenticationApprovalRequest>,
) -> Response {
    decide_backchannel_authentication(&state, &headers, &req, false).await
}

async fn decide_backchannel_authentication<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    req: &BackchannelAuthenticationApprovalRequest,
    approved: bool,
) -> Response {
    let auth_req_id_hash = qid_core::util::sha256_base64url(&req.auth_req_id);
    let grant = match state
        .repo
        .get_backchannel_authentication_grant(&auth_req_id_hash)
        .await
    {
        Ok(Some(grant)) => grant,
        Ok(None) => {
            return qid_http::error_response(QidError::NotFound {
                resource: "backchannel authentication grant".to_string(),
            });
        }
        Err(error) => return qid_http::error_response(error),
    };
    super::error_response_or_return!(ensure_grant_is_live(
        grant.consumed,
        grant.expires_at,
        qid_core::util::now_seconds(),
        "backchannel authentication grant",
    ));
    super::error_response_or_return!(
        ensure_registration_is_current(
            state,
            &grant.realm_id,
            &grant.client_id,
            grant.client_registration_id.as_deref(),
            "backchannel authentication grant",
        )
        .await
    );
    if grant.user_id.as_deref() != Some(req.user_id.as_str()) {
        return qid_http::error_response(QidError::Unauthorized {
            message: "approval subject does not match login_hint".to_string(),
        });
    }
    if let Err(error) = authorize_ciba_browser_session(state, headers, &grant, &req.user_id).await {
        return qid_http::error_response(error);
    }
    let notification_token = if approved {
        super::error_response_or_return!(
            state
                .repo
                .approve_backchannel_authentication_grant(
                    &auth_req_id_hash,
                    &req.user_id,
                    qid_core::util::now_seconds(),
                )
                .await
        )
    } else {
        super::error_response_or_return!(
            state
                .repo
                .deny_backchannel_authentication_grant(
                    &auth_req_id_hash,
                    &req.user_id,
                    qid_core::util::now_seconds(),
                )
                .await
        )
    };
    tracing::info!(
        target: "audit",
        event = "ciba.decision",
        realm_id = %grant.realm_id,
        client_id = %grant.client_id,
        subject = %req.user_id,
        decision = if approved { "approved" } else { "denied" },
    );
    notify_ciba_client(state, &grant, &req.auth_req_id, notification_token).await;
    Json(BackchannelAuthenticationApprovalResponse { approved }).into_response()
}

async fn notify_ciba_client<R: Repository>(
    state: &SharedState<R>,
    grant: &BackchannelAuthenticationGrant,
    auth_req_id: &str,
    notification_token: Option<ClientNotificationToken>,
) {
    let realm = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == grant.realm_id);
    if realm
        .as_ref()
        .is_some_and(|realm| realm.protocols.oauth.ciba.mode == CibaMode::Ping)
        && notification_token.is_none()
    {
        tracing::warn!(realm_id = %grant.realm_id, client_id = %grant.client_id,
            purpose = "ciba_notification", reason = "missing_notification_token",
            "callback delivery skipped");
    }
    if let Some(realm) = realm
        && realm.protocols.oauth.ciba.mode == CibaMode::Ping
        && let Ok(Some(client)) = state
            .repo
            .get_client_by_client_id(&RealmId::from(grant.realm_id.clone()), &grant.client_id)
            .await
        && let Some(endpoint) = client.backchannel_client_notification_endpoint
        && let Some(notification_token) = notification_token.as_ref()
    {
        if client.realm_id != grant.realm_id {
            tracing::warn!(realm_id = %grant.realm_id, client_id = %grant.client_id,
                purpose = "ciba_notification", reason = "realm_mismatch", "callback delivery skipped");
        } else {
            let policy = realm.client_callback_destinations.ciba_notification.clone();
            let auth_req_id = auth_req_id.to_string();
            let notification_token = notification_token.clone();
            let realm_id = grant.realm_id.clone();
            let client_id = grant.client_id.clone();
            tokio::spawn(async move {
                let client = match reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                {
                    Ok(client) => client,
                    Err(_) => {
                        tracing::warn!(%realm_id, %client_id, purpose = "ciba_notification",
                            reason = "client_build_failed", "callback delivery failed");
                        return;
                    }
                };
                let payload = serde_json::json!({ "auth_req_id": auth_req_id });
                let destination = match policy.authorize(&endpoint) {
                    Ok(destination) => destination,
                    Err(reason) => {
                        tracing::warn!(%realm_id, %client_id, purpose = "ciba_notification",
                            reason = %reason, "callback delivery skipped");
                        return;
                    }
                };
                match client
                    .post(destination)
                    .bearer_auth(notification_token.as_str())
                    .json(&payload)
                    .timeout(std::time::Duration::from_secs(10))
                    .send()
                    .await
                {
                    Ok(response) if response.status().is_success() => {}
                    _ => {
                        tracing::warn!(%realm_id, %client_id, purpose = "ciba_notification",
                            reason = "delivery_failed", "callback delivery failed");
                    }
                }
            });
        }
    }
}

fn parse_client_notification_token(value: Option<String>) -> QidResult<ClientNotificationToken> {
    const MAX_TOKEN_LENGTH: usize = 1024;
    let value = value.ok_or_else(|| QidError::BadRequest {
        message: "client_notification_token is required for CIBA Ping".to_string(),
    })?;
    let bytes = value.as_bytes();
    let payload_length = bytes
        .iter()
        .position(|byte| *byte == b'=')
        .unwrap_or(bytes.len());
    let valid_payload = bytes[..payload_length].iter().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
    });
    let valid_padding = bytes[payload_length..].iter().all(|byte| *byte == b'=');
    if value.is_empty()
        || value.len() > MAX_TOKEN_LENGTH
        || payload_length == 0
        || !valid_payload
        || !valid_padding
    {
        return Err(QidError::BadRequest {
            message: "client_notification_token must be an RFC 6750 bearer token of at most 1024 characters".to_string(),
        });
    }
    Ok(ClientNotificationToken::new(value))
}

async fn authorize_ciba_browser_session<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    grant: &BackchannelAuthenticationGrant,
    decision_user_id: &str,
) -> QidResult<()> {
    let user = state
        .repo
        .get_user_by_id(decision_user_id)
        .await?
        .ok_or_else(|| QidError::NotFound {
            resource: "user".to_string(),
        })?;
    if user.realm_id != grant.realm_id {
        return Err(QidError::Unauthorized {
            message: "decision user realm does not match CIBA grant".to_string(),
        });
    }
    // Require a live browser session whose user and realm match the grant.
    let realm_cfg = state.plan.realms.iter().find(|r| r.id == grant.realm_id);
    let Some(realm_cfg) = realm_cfg else {
        return Err(QidError::Config {
            message: format!("realm '{}' not found for CIBA grant", grant.realm_id),
        });
    };
    let session = require_browser_session(state, headers, realm_cfg).await?;
    if session.user_id != decision_user_id {
        return Err(QidError::Unauthorized {
            message: "session user does not match decision user".to_string(),
        });
    }
    if session.realm_id != grant.realm_id {
        return Err(QidError::Unauthorized {
            message: "session realm does not match CIBA grant".to_string(),
        });
    }
    Ok(())
}

/// Read-only decision context for the CIBA authorization path. It returns the
/// immutable stored target before approval or denial and never mutates the grant.
pub async fn backchannel_authentication_context<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Query(query): Query<BackchannelAuthenticationContextQuery>,
) -> Response {
    let auth_req_id_hash = qid_core::util::sha256_base64url(&query.auth_req_id);
    let grant = match state
        .repo
        .get_backchannel_authentication_grant(&auth_req_id_hash)
        .await
    {
        Ok(Some(grant)) => grant,
        Ok(None) => {
            return qid_http::error_response(QidError::NotFound {
                resource: "backchannel authentication grant".to_string(),
            });
        }
        Err(error) => return qid_http::error_response(error),
    };
    if let Err(error) = ensure_grant_is_live(
        grant.consumed,
        grant.expires_at,
        qid_core::util::now_seconds(),
        "backchannel authentication grant",
    ) {
        return qid_http::error_response(error);
    }
    if let Err(error) = ensure_registration_is_current::<R>(
        &state,
        &grant.realm_id,
        &grant.client_id,
        grant.client_registration_id.as_deref(),
        "backchannel authentication grant",
    )
    .await
    {
        return qid_http::error_response(error);
    }
    let Some(approval_user_id) = grant.user_id.clone() else {
        return qid_http::error_response(QidError::Unauthorized {
            message: "approval subject does not match login_hint".to_string(),
        });
    };
    if let Err(error) =
        authorize_ciba_browser_session(&state, &headers, &grant, &approval_user_id).await
    {
        return qid_http::error_response(error);
    }
    Json(BackchannelAuthenticationContextResponse {
        client_id: grant.client_id.clone(),
        scopes: grant.scopes.clone(),
        resource: grant.resource.clone(),
        audience: grant.audience.clone(),
        binding_message: grant.binding_message.clone(),
    })
    .into_response()
}

pub(crate) async fn ciba_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    cnf: Option<&serde_json::Value>,
) -> QidResult<TokenResponse> {
    let (auth_req_id_hash, grant) = load_ciba_grant(state, req).await?;
    let user_id = grant
        .user_id
        .clone()
        .ok_or_else(|| QidError::Unauthorized {
            message: "authorization_pending".to_string(),
        })?;
    let user = state
        .repo
        .get_user_by_id(&user_id)
        .await?
        .ok_or_else(|| QidError::NotFound {
            resource: "user".to_string(),
        })?;
    if user.realm_id != grant.realm_id {
        return Err(QidError::Unauthorized {
            message: "CIBA grant user realm mismatch".to_string(),
        });
    }
    let realm = state.require_realm(&grant.realm_id)?;
    if !oauth_feature_enabled(state, &grant.realm_id, |oauth| oauth.ciba.enabled) {
        return Err(QidError::BadRequest {
            message: "CIBA is disabled".to_string(),
        });
    }
    let realm_config = super::token::oauth_realm_config(state, &grant.realm_id)?;
    let scopes = super::validate_grant_target(
        realm_config,
        req,
        &grant.client_id,
        &grant.resource,
        &grant.audience,
        &grant.scopes,
        cnf,
    )?;
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from(grant.realm_id.clone()), &grant.client_id)
        .await?
        .ok_or_else(|| QidError::NotFound {
            resource: format!("client {}", grant.client_id),
        })?;
    if !qid_core::oauth::client_registration_matches(
        grant.client_registration_id.as_deref(),
        &client,
    ) {
        return Err(QidError::Unauthorized {
            message: "client_id does not match auth_req_id".to_string(),
        });
    }
    let sub_override = super::token::pairwise_sub_override(realm_config, &client, &user.id)?;
    state
        .repo
        .consume_backchannel_authentication_grant(&auth_req_id_hash)
        .await?;
    let ciba_amr = vec!["ciba".to_string()];
    let pair = issue_token_pair(
        state,
        &realm.issuer,
        &user,
        &grant.client_id,
        &grant.realm_id,
        &client.id,
        &scopes,
        TokenIssueClaims {
            audience: Some(&grant.audience),
            resource: Some(&grant.resource),
            authorization_details: None,
            cnf,
            auth_time: grant.approved_at,
            acr: Some("urn:qid:acr:ciba"),
            amr: Some(&ciba_amr),
            nonce: None,
            act: None,
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
        },
        sub_override.as_deref(),
        None,
    )
    .await?;

    let id_token = issue_id_token(
        state,
        &realm.issuer,
        &user,
        &grant.client_id,
        &grant.realm_id,
        &scopes,
        TokenIssueClaims {
            audience: None,
            resource: None,
            authorization_details: None,
            cnf,
            auth_time: grant.approved_at,
            acr: Some("urn:qid:acr:ciba"),
            amr: Some(&ciba_amr),
            nonce: None,
            act: None,
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
        },
        sub_override.as_deref(),
    )?;
    Ok(TokenResponse::from_pair(
        pair,
        cnf,
        Some(id_token),
        &scopes,
        qid_core::util::now_seconds(),
    ))
}

async fn load_ciba_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
) -> QidResult<(String, qid_core::models::BackchannelAuthenticationGrant)> {
    let auth_req_id = req
        .auth_req_id
        .as_deref()
        .ok_or_else(|| QidError::BadRequest {
            message: "auth_req_id required".to_string(),
        })?;
    let auth_req_id_hash = qid_core::util::sha256_base64url(auth_req_id);
    let grant = state
        .repo
        .get_backchannel_authentication_grant(&auth_req_id_hash)
        .await?
        .ok_or_else(|| QidError::Unauthorized {
            message: "invalid auth_req_id".to_string(),
        })?;
    let now = qid_core::util::now_seconds();
    if grant.expires_at <= now {
        return Err(QidError::Unauthorized {
            message: "expired_token".to_string(),
        });
    }
    if grant.consumed {
        return Err(QidError::Unauthorized {
            message: "invalid auth_req_id".to_string(),
        });
    }
    if req.client_id.as_deref() != Some(grant.client_id.as_str()) {
        return Err(QidError::Unauthorized {
            message: "client_id does not match auth_req_id".to_string(),
        });
    }
    if grant.denied_at.is_some() {
        return Err(QidError::AccessDenied {
            message: "CIBA authorization request was denied".to_string(),
        });
    }
    if grant.approved_at.is_none() {
        super::polling::record_poll_and_enforce(
            grant.last_poll_at,
            grant.poll_interval_seconds,
            now,
            |next_interval| {
                state.repo.record_backchannel_authentication_poll(
                    &auth_req_id_hash,
                    now,
                    next_interval,
                )
            },
        )
        .await?;
        return Err(QidError::Unauthorized {
            message: "authorization_pending".to_string(),
        });
    }
    Ok((auth_req_id_hash, grant))
}
