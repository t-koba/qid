use axum::{
    Form, Json,
    extract::{Query, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use qid_core::web::JsonObject;
use qid_core::{
    error::{QidError, QidResult},
    models::{Client, ClientType, DeviceAuthorizationGrant},
    state::SharedState,
    tenant::RealmId,
    util::html_escape,
};
use qid_storage::prelude::*;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use super::{
    ClientCredentials, TokenIssueClaims, TokenRequest, TokenResponse, checked_token_expiry,
    client_assertion_client_id, extract_basic_client_auth, extract_mtls_client_thumbprint,
    issue_token_pair, oauth_feature_enabled, reject_client_id_mismatch,
    validate_client_authentication,
};

#[derive(Debug, Deserialize)]
pub struct DeviceAuthorizationRequest {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_assertion: Option<String>,
    pub client_assertion_type: Option<String>,
    pub scope: Option<String>,
    pub resource: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DeviceAuthorizationResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Debug, Deserialize)]
pub struct DeviceAuthorizationApprovalRequest {
    pub user_code: String,
}

#[derive(Debug, Serialize)]
pub struct DeviceAuthorizationApprovalResponse {
    pub approved: bool,
    pub user_code: String,
}

pub async fn device_authorization<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Form(req): Form<DeviceAuthorizationRequest>,
) -> Response {
    let client =
        super::error_response_or_return!(authenticate_device_client(&state, &headers, &req).await);
    let realm = match state.realm(&client.realm_id) {
        Some(realm) => realm,
        None => {
            return qid_http::error_response(QidError::Config {
                message: format!("realm {} not found for device client", client.realm_id),
            });
        }
    };
    if !oauth_feature_enabled(&state, &realm.id, |oauth| {
        oauth.device_authorization.enabled
    }) {
        return qid_http::error_response(QidError::BadRequest {
            message: "device authorization is disabled".to_string(),
        });
    }
    if !client
        .grant_types
        .iter()
        .any(|grant| grant == "urn:ietf:params:oauth:grant-type:device_code")
    {
        return qid_http::error_response(QidError::Unauthorized {
            message: "device grant not allowed for client".to_string(),
        });
    }
    let device_code = new_device_code();
    let user_code = new_user_code();
    let base = state.plan.public_base_url.trim_end_matches('/');
    let verification_uri = format!("{base}{}", state.paths.device_verification);
    let verification_uri_complete = format!("{verification_uri}?user_code={user_code}");
    let scope = req
        .scope
        .as_deref()
        .unwrap_or(realm.oauth_default_scope.as_str())
        .split(' ')
        .map(String::from)
        .collect::<Vec<_>>();
    let now = qid_core::util::now_seconds();
    let ttl_seconds = state
        .realm(&client.realm_id)
        .map(|realm| realm.token_ttl.device_code_ttl_seconds)
        .unwrap_or_else(|| qid_core::config::TokenTtlConfig::default().device_code_ttl_seconds);
    let resource = req.resource.iter().cloned().collect::<Vec<_>>();
    let realm_config = super::token::oauth_realm_config(&state, &realm.id);
    let realm_config = super::error_response_or_return!(realm_config);
    let audience = super::error_response_or_return!(
        qid_core::oauth::resolve_authorization_audience(realm_config, &[], &resource, &scope)
    );
    super::error_response_or_return!(qid_core::oauth::require_resource_target(
        realm_config,
        &audience
    ));
    // Stored expiries are `i64` epoch seconds: fail closed before storage
    // when `now + ttl_seconds` leaves the signed range.
    let expires_at = super::error_response_or_return!(checked_token_expiry(
        now,
        ttl_seconds,
        "device authorization",
    ));
    let grant = DeviceAuthorizationGrant {
        device_code_hash: qid_core::util::sha256_base64url(&device_code),
        user_code: user_code.clone(),
        client_id: client.client_id.clone(),
        client_registration_id: Some(client.id.clone()),
        realm_id: realm.id.clone(),
        scopes: scope,
        resource,
        audience,
        user_id: None,
        expires_at,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: now,
    };
    super::error_response_or_return!(state.repo.store_device_authorization_grant(&grant).await);
    Json(DeviceAuthorizationResponse {
        device_code,
        user_code,
        verification_uri,
        verification_uri_complete,
        expires_in: ttl_seconds,
        interval: 5,
    })
    .into_response()
}

/// Authenticate the client at device authorization with the same credentials
/// and precedence the token endpoint accepts (RFC 8628 §3.1, scoped to this
/// endpoint). The form `client_id` only routes the lookup: a Basic or JWT
/// credential that names a different client is refused before a grant exists.
async fn authenticate_device_client<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    req: &DeviceAuthorizationRequest,
) -> QidResult<Client> {
    let basic_client_auth = extract_basic_client_auth(headers)?;
    let mtls_x5t_s256 = extract_mtls_client_thumbprint(state, headers)?;
    let assertion_client_id = client_assertion_client_id(
        req.client_assertion.as_deref(),
        req.client_assertion_type.as_deref(),
    )?;
    let credentials = ClientCredentials {
        client_assertion: req.client_assertion.as_deref(),
        asserted_client_id: assertion_client_id.as_deref(),
        basic: basic_client_auth.as_ref(),
        form_client_secret: req.client_secret.as_deref(),
        mtls_x5t_s256: mtls_x5t_s256.as_deref(),
    };
    let authenticated_client_id = credentials
        .routed_client_id(Some(req.client_id.as_str()))
        .unwrap_or(req.client_id.as_str());
    reject_client_id_mismatch(authenticated_client_id, Some(req.client_id.as_str()))?;
    let client = super::find_client_across_realms(state, authenticated_client_id).await?;
    let used_auth_method = credentials.used_auth_method(&client);

    // Device authorization refuses any second credential, even at the token
    // endpoint's preferred precedence.
    if req.client_secret.is_some() && basic_client_auth.is_some() {
        return Err(QidError::Unauthorized {
            message: "multiple client authentication methods are not allowed".to_string(),
        });
    }
    if req.client_assertion.is_some()
        && (used_auth_method != "private_key_jwt"
            || basic_client_auth.is_some()
            || req.client_secret.is_some())
    {
        return Err(QidError::Unauthorized {
            message: "invalid client assertion authentication".to_string(),
        });
    }

    // Unlike the token endpoint, device authorization has no use for an
    // unauthenticated confidential client, whatever its registered method.
    if client.client_type == ClientType::Confidential
        && !matches!(
            client.token_endpoint_auth_method.as_str(),
            "client_secret_basic"
                | "client_secret_post"
                | "private_key_jwt"
                | "tls_client_auth"
                | "self_signed_tls_client_auth"
        )
    {
        return Err(QidError::Unauthorized {
            message: format!(
                "device authorization does not support client authentication method {}",
                client.token_endpoint_auth_method
            ),
        });
    }
    validate_client_authentication(state, &client, &credentials)?;
    Ok(client)
}

/// Opaque device secret with 128 independent random bits. It shares nothing
/// with the user code, so disclosing the user-facing code reveals nothing
/// about the device secret (RFC 8628 §5.2).
fn new_device_code() -> String {
    let mut secret = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    format!("dc_{}", qid_core::util::base64_url_encode(&secret))
}

/// Separately drawn user code in the Crockford alphabet (no I, L, O, U).
fn new_user_code() -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut raw = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let code: String = raw
        .iter()
        .map(|byte| ALPHABET[(byte % 32) as usize] as char)
        .collect();
    format!("QID-{code}")
}

#[derive(Debug, Deserialize)]
pub struct DeviceVerificationQuery {
    pub user_code: Option<String>,
}

/// Browser verification surface for device authorization (RFC 8628 §3.2).
/// This is deliberately separate from the POST-only device authorization
/// endpoint: following the returned verification URI must reach a user
/// interaction, never grant creation.
pub async fn device_verification_page<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Query(query): Query<DeviceVerificationQuery>,
) -> Response {
    // A grant is shown only while it is live: unconsumed, unexpired and
    // still bound to the current registration for its public client id.
    // Anything else reuses the expired/unknown-usercode refusal below.
    async fn grant_is_live<R: Repository>(
        state: &SharedState<R>,
        grant: &DeviceAuthorizationGrant,
        now: u64,
    ) -> bool {
        if grant.consumed || grant.expires_at <= now {
            return false;
        }
        match state
            .repo
            .get_client_by_client_id(&RealmId::from(grant.realm_id.clone()), &grant.client_id)
            .await
        {
            Ok(Some(client)) => qid_core::oauth::client_registration_matches(
                grant.client_registration_id.as_deref(),
                &client,
            ),
            _ => false,
        }
    }
    let grant = match query.user_code.as_deref() {
        None => None,
        Some(code) => match super::error_response_or_return!(
            state
                .repo
                .get_device_authorization_grant_by_user_code(code)
                .await
        ) {
            Some(grant)
                if oauth_feature_enabled(&state, &grant.realm_id, |oauth| {
                    oauth.device_authorization.enabled
                }) =>
            {
                if !grant_is_live(&state, &grant, qid_core::util::now_seconds()).await {
                    return qid_http::error_response(QidError::NotFound {
                        resource: "device authorization grant".to_string(),
                    });
                }
                Some(grant)
            }
            _ => {
                return qid_http::error_response(QidError::NotFound {
                    resource: "device authorization grant".to_string(),
                });
            }
        },
    };
    let page = match grant {
        Some(grant) => verification_page_for_grant(
            &format!("{}/approve", state.paths.device_authorization),
            &grant.client_id,
            &grant.scopes,
            &grant.resource,
            &grant.user_code,
        ),
        None => verification_code_entry_page(&state.paths.device_verification),
    };
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], page).into_response()
}

fn verification_code_entry_page(verification_path: &str) -> String {
    format!(
        "<!doctype html><html><body><h1>Authorize a device</h1><form method=\"GET\" action=\"{}\"><input name=\"user_code\"/><button>Continue</button></form></body></html>",
        html_escape(verification_path),
    )
}

fn verification_page_for_grant(
    approval_path: &str,
    client_id: &str,
    scopes: &[String],
    resource: &[String],
    user_code: &str,
) -> String {
    // JSON supplies JavaScript string escaping; escaping '<' also prevents an
    // embedded value from closing the HTML script element.
    let approval_request = serde_json::json!({
        "path": approval_path,
        "body": {"user_code": user_code},
    })
    .to_string()
    .replace('<', "\\u003c")
    .replace('\u{2028}', "\\u2028")
    .replace('\u{2029}', "\\u2029");
    format!(
        "<!doctype html><html><body><h1>Authorize device?</h1><p>Client <b>{}</b> requests access with scopes: {}.</p><p>Resource: {}</p><p>Confirm the code on your device matches: <b>{}</b></p><button id=\"approve\">Approve</button> <span id=\"result\"></span><script>const request={};const approve=document.getElementById(\"approve\"),result=document.getElementById(\"result\");approve.onclick=async()=>{{const r=await fetch(request.path,{{method:\"POST\",headers:{{\"Content-Type\":\"application/json\"}},body:JSON.stringify(request.body),credentials:\"same-origin\"}});result.textContent=r.ok?\"Approved. You may close this page.\":\"Approval failed: \"+r.status;}};</script></body></html>",
        html_escape(client_id),
        html_escape(&scopes.join(" ")),
        html_escape(&resource.join(" ")),
        html_escape(user_code),
        approval_request,
    )
}

pub async fn device_authorization_approve<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<DeviceAuthorizationApprovalRequest>,
) -> Response {
    match approve_device_authorization(&state, &req, &headers).await {
        Ok(()) => Json(DeviceAuthorizationApprovalResponse {
            approved: true,
            user_code: req.user_code,
        })
        .into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

async fn approve_device_authorization<R: Repository>(
    state: &SharedState<R>,
    req: &DeviceAuthorizationApprovalRequest,
    headers: &HeaderMap,
) -> QidResult<()> {
    let grant = state
        .repo
        .get_device_authorization_grant_by_user_code(&req.user_code)
        .await?
        .ok_or_else(|| QidError::NotFound {
            resource: "device authorization grant".to_string(),
        })?;

    let realm_cfg = state
        .realm(&grant.realm_id)
        .ok_or_else(|| QidError::Config {
            message: format!("realm {} not found", grant.realm_id),
        })?;

    if !oauth_feature_enabled(state, &grant.realm_id, |oauth| {
        oauth.device_authorization.enabled
    }) {
        return Err(QidError::BadRequest {
            message: "device authorization is disabled".to_string(),
        });
    }

    // Browser approval handles only live grants: unconsumed, unexpired and
    // still bound to the current registration. A swept or replaced grant
    // refuses like an unknown user code; the storage write below rechecks
    // the same conditions atomically.
    {
        let now = qid_core::util::now_seconds();
        if grant.consumed || grant.expires_at <= now {
            return Err(QidError::NotFound {
                resource: "device authorization grant".to_string(),
            });
        }
        let live = state
            .repo
            .get_client_by_client_id(&RealmId::from(grant.realm_id.clone()), &grant.client_id)
            .await?
            .is_some_and(|client| {
                qid_core::oauth::client_registration_matches(
                    grant.client_registration_id.as_deref(),
                    &client,
                )
            });
        if !live {
            return Err(QidError::NotFound {
                resource: "device authorization grant".to_string(),
            });
        }
    }

    let cookie_name = &realm_cfg.browser_session.cookie_name;
    let session_id =
        qid_http::extract_cookie(headers, cookie_name).ok_or_else(|| QidError::Unauthorized {
            message: "authentication required: missing session cookie".to_string(),
        })?;

    let session =
        state
            .repo
            .get_session(&session_id)
            .await?
            .ok_or_else(|| QidError::Unauthorized {
                message: "invalid or expired session".to_string(),
            })?;

    if !qid_session::browser::session_is_active(&session, qid_core::util::now_seconds()) {
        return Err(QidError::Unauthorized {
            message: "session is no longer active".to_string(),
        });
    }

    let user_id = session.user_id;
    let user = state
        .repo
        .get_user_by_id(&user_id)
        .await?
        .ok_or_else(|| QidError::NotFound {
            resource: "user".to_string(),
        })?;

    if user.realm_id != grant.realm_id {
        return Err(QidError::Unauthorized {
            message: "approval subject does not belong to the same realm as the device authorization grant"
                .to_string(),
        });
    }

    state
        .repo
        .approve_device_authorization_grant(&req.user_code, &user_id, qid_core::util::now_seconds())
        .await
}

pub(crate) async fn device_code_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    cnf: Option<&serde_json::Value>,
) -> QidResult<TokenResponse> {
    let device_code = req
        .device_code
        .as_deref()
        .ok_or_else(|| QidError::BadRequest {
            message: "device_code required".to_string(),
        })?;
    let device_code_hash = qid_core::util::sha256_base64url(device_code);
    let grant = state
        .repo
        .get_device_authorization_grant(&device_code_hash)
        .await?
        .ok_or_else(|| QidError::Unauthorized {
            message: "invalid device_code".to_string(),
        })?;
    let now = qid_core::util::now_seconds();
    if grant.expires_at <= now {
        return Err(QidError::Unauthorized {
            message: "expired_token".to_string(),
        });
    }
    if grant.consumed {
        return Err(QidError::Unauthorized {
            message: "invalid device_code".to_string(),
        });
    }
    if req.client_id.as_deref() != Some(grant.client_id.as_str()) {
        return Err(QidError::Unauthorized {
            message: "client_id does not match device_code".to_string(),
        });
    }
    if grant.user_id.is_none() {
        enforce_device_poll_interval(state, &device_code_hash, &grant, now).await?;
    }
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
            message: "user realm does not match device authorization grant realm".to_string(),
        });
    }
    let realm = state.require_realm(&grant.realm_id)?;
    if !oauth_feature_enabled(state, &grant.realm_id, |oauth| {
        oauth.device_authorization.enabled
    }) {
        return Err(QidError::BadRequest {
            message: "device authorization is disabled".to_string(),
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
            message: "client_id does not match device_code".to_string(),
        });
    }
    let pairwise_subject = super::token::pairwise_sub_override(realm_config, &client, &user.id)?;
    state
        .repo
        .consume_device_authorization_grant(&device_code_hash)
        .await?;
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
            acr: None,
            amr: None,
            nonce: None,
            act: None,
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
        },
        pairwise_subject.as_deref(),
        None,
    )
    .await?;
    Ok(TokenResponse::from_pair(
        pair,
        cnf,
        None,
        &scopes,
        qid_core::util::now_seconds(),
    ))
}

const MAX_POLL_INTERVAL_SECONDS: u64 = 60;

async fn enforce_device_poll_interval<R: Repository>(
    state: &SharedState<R>,
    device_code_hash: &str,
    grant: &DeviceAuthorizationGrant,
    now: u64,
) -> QidResult<()> {
    let next_interval = if let Some(last_poll_at) = grant.last_poll_at {
        let earliest_next_poll = last_poll_at.saturating_add(grant.poll_interval_seconds);
        if now < earliest_next_poll {
            grant
                .poll_interval_seconds
                .saturating_add(5)
                .min(MAX_POLL_INTERVAL_SECONDS)
        } else {
            grant.poll_interval_seconds
        }
    } else {
        grant.poll_interval_seconds
    };
    state
        .repo
        .record_device_authorization_poll(device_code_hash, now, next_interval)
        .await?;
    if grant
        .last_poll_at
        .is_some_and(|last_poll_at| now < last_poll_at.saturating_add(grant.poll_interval_seconds))
    {
        return Err(QidError::Unauthorized {
            message: "slow_down".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
