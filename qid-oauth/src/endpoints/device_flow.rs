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
};
use qid_storage::prelude::*;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use super::{
    ClientCredentials, TokenIssueClaims, TokenRequest, TokenResponse, access_token_type_for_cnf,
    checked_token_expiry, client_assertion_client_id, extract_basic_client_auth,
    extract_mtls_client_thumbprint, issue_token_pair, oauth_feature_enabled,
    reject_client_id_mismatch, validate_client_authentication,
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

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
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
    // Sample after all issuance work so storage/signer latency cannot stale.
    let (refresh_token_timeout, authorization_expires_in) =
        qid_crypto::jwt::refresh_expiration_values(
            qid_core::util::now_seconds(),
            pair.refresh_token_expires_at,
            pair.authorization_expires_at,
        );
    Ok(TokenResponse {
        access_token: pair.access_token,
        token_type: access_token_type_for_cnf(cnf).to_string(),
        expires_in: pair.expires_in,
        refresh_token: Some(pair.refresh_token),
        refresh_token_timeout: Some(refresh_token_timeout),
        authorization_expires_in: Some(authorization_expires_in),
        id_token: None,
        scope: Some(scopes.join(" ")),
        issued_token_type: None,
    })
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
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
        middleware,
    };
    use http_body_util::BodyExt;
    use qid_core::{
        models::{Client, ClientType, User},
        test_helpers,
    };
    use qid_crypto::LocalSigner;
    use qid_session::browser::SessionManager;
    use qid_storage::FileRepository;
    use tower::ServiceExt;

    // Remove the file store and its lock even if an assertion fails.
    struct TestDirectory(std::path::PathBuf);
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // Parse the page's request literal and its fetch body expression, rather
    // than constructing an unrelated approval payload in the endpoint test.
    fn page_submission(html: &str) -> (String, String) {
        let script = html
            .split_once("<script>const request=")
            .unwrap()
            .1
            .split_once("</script>")
            .unwrap()
            .0;
        let mut json = serde_json::Deserializer::from_str(script).into_iter::<serde_json::Value>();
        let request = json.next().unwrap().unwrap();
        let handler = &script[json.byte_offset()..];
        assert!(handler.starts_with(";const approve="));
        assert!(handler.contains(
            "fetch(request.path,{method:\"POST\",headers:{\"Content-Type\":\"application/json\"},body:JSON.stringify(request.body),credentials:\"same-origin\"})"
        ));
        (
            request["path"].as_str().unwrap().to_string(),
            serde_json::to_string(&request["body"]).unwrap(),
        )
    }

    #[test]
    fn verification_submission_serializes_json_without_script_injection() {
        let hostile = "\"\\\n&</script><script>alert('x')</script><!--\u{2028}\u{2029}";
        let path = format!("/device/{hostile}/approve");
        let page = verification_page_for_grant(
            &path,
            hostile,
            &[hostile.to_string()],
            &[hostile.to_string()],
            hostile,
        );
        assert_eq!(page.matches("<script>").count(), 1);
        assert_eq!(page.matches("</script>").count(), 1);
        assert!(page.contains(&html_escape(hostile)));
        let script = page.split_once("<script>").unwrap().1;
        assert!(!script.contains(hostile));
        assert!(script.contains("\\u003c/script>"));
        assert!(script.contains("\\u2028\\u2029"));
        let (actual_path, body) = page_submission(&page);
        assert_eq!(actual_path, path);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"user_code": hostile})
        );
    }

    async fn response_text(response: Response) -> String {
        String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn device_token_auth_time_is_the_approval_time_not_redemption_time() {
        let dir = TestDirectory(
            std::env::temp_dir().join(format!("qid_device_authtime_{}", ulid::Ulid::new())),
        );
        let repo = Arc::new(
            FileRepository::new(dir.0.join("store.json").to_str().unwrap())
                .await
                .unwrap(),
        );
        repo.migrate().await.unwrap();
        let mut config = test_helpers::test_config();
        config.realms[0]
            .protocols
            .oauth
            .device_authorization
            .enabled = true;
        repo.create_realm(
            &"tenant".into(),
            &"test".into(),
            &config.realms[0].issuer,
            None,
        )
        .await
        .unwrap();
        repo.create_user(&User {
            id: "test-user".into(),
            realm_id: "test".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
        repo.create_client(&Client {
            id: "device-client-id".into(),
            realm_id: "test".into(),
            client_id: "device-client".into(),
            client_type: ClientType::Public,
            token_endpoint_auth_method: "none".into(),
            client_secret_hash: None,
            mtls_certificate_thumbprints: Vec::new(),
            jwks: serde_json::json!({"keys": []}),
            redirect_uris: Vec::new(),
            grant_types: vec!["urn:ietf:params:oauth:grant-type:device_code".into()],
            client_name: None,
            client_uri: None,
            logo_uri: None,
            contacts: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            default_max_age: None,
            require_auth_time: false,
            sector_identifier_uri: None,
            subject_type: None,
            backchannel_logout_uri: None,
            frontchannel_logout_uri: None,
            backchannel_client_notification_endpoint: None,
            require_pushed_authorization_requests: false,
        })
        .await
        .unwrap();
        let state = Arc::new(
            SharedState::new(
                config,
                repo.clone(),
                Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests")),
                serde_json::json!({"keys": []}),
            )
            .unwrap(),
        );

        let now = qid_core::util::now_seconds();
        let approved_at = now - 600;
        let device_code = "device-code-with-old-approval";
        let grant = DeviceAuthorizationGrant {
            client_registration_id: Some("device-client-id".into()),
            device_code_hash: qid_core::util::sha256_base64url(device_code),
            user_code: "ABCD-EFGH".into(),
            client_id: "device-client".into(),
            realm_id: "test".into(),
            scopes: vec![],
            resource: vec![],
            audience: vec![],
            user_id: Some("test-user".into()),
            expires_at: now + 600,
            approved_at: Some(approved_at),
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now - 1200,
        };
        repo.store_device_authorization_grant(&grant).await.unwrap();

        let response = device_code_grant(
            &state,
            &TokenRequest {
                grant_type: "urn:ietf:params:oauth:grant-type:device_code".into(),
                client_id: Some("device-client".into()),
                device_code: Some(device_code.into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        let claims = state
            .signer
            .decode_signature_only(&response.access_token)
            .unwrap()
            .claims;
        assert_eq!(
            claims.extra["auth_time"],
            serde_json::json!(approved_at),
            "device token auth_time must be the approval time, not the redemption time"
        );
    }

    #[tokio::test]
    async fn verification_payload_approves_authenticated_session_then_redeems_device_token() {
        let dir = TestDirectory(
            std::env::temp_dir().join(format!("qid_device_page_{}", ulid::Ulid::new())),
        );
        let repo = Arc::new(
            FileRepository::new(dir.0.join("store.json").to_str().unwrap())
                .await
                .unwrap(),
        );
        repo.migrate().await.unwrap();
        let mut config = test_helpers::test_config();
        config.realms[0]
            .protocols
            .oauth
            .device_authorization
            .enabled = true;
        let mut other = config.realms[0].clone();
        other.id = "other".into();
        other.issuer = "https://other.example.com".into();
        config.realms.push(other);
        for realm in &config.realms {
            repo.create_realm(
                &"tenant".into(),
                &realm.id.as_str().into(),
                &realm.issuer,
                None,
            )
            .await
            .unwrap();
            repo.create_user(&User {
                id: format!("{}-user", realm.id),
                realm_id: realm.id.clone(),
                email: None,
                email_verified: false,
                display_name: None,
                failed_login_attempts: 0,
                locked_until: None,
                org: None,
            })
            .await
            .unwrap();
        }
        let mut client = Client {
            id: "device-client-id".into(),
            realm_id: "test".into(),
            client_id: "device-client".into(),
            client_type: ClientType::Public,
            token_endpoint_auth_method: "none".into(),
            client_secret_hash: None,
            mtls_certificate_thumbprints: Vec::new(),
            jwks: serde_json::json!({"keys": []}),
            redirect_uris: Vec::new(),
            grant_types: vec!["urn:ietf:params:oauth:grant-type:device_code".into()],
            client_name: None,
            client_uri: None,
            logo_uri: None,
            contacts: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            default_max_age: None,
            require_auth_time: false,
            sector_identifier_uri: None,
            subject_type: None,
            backchannel_logout_uri: None,
            frontchannel_logout_uri: None,
            backchannel_client_notification_endpoint: None,
            require_pushed_authorization_requests: false,
        };
        repo.create_client(&client).await.unwrap();
        client.id = "wrong-client-id".into();
        client.client_id = "wrong-client".into();
        repo.create_client(&client).await.unwrap();
        let state = Arc::new(
            SharedState::new(
                config,
                repo.clone(),
                Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests")),
                serde_json::json!({"keys": []}),
            )
            .unwrap(),
        );
        let app = super::super::routes(&state.paths, state.config.server.max_dcr_request_bytes)
            .layer(middleware::from_fn_with_state(
                qid_http::CsrfConfig::new(state.paths.clone(), "https"),
                qid_http::csrf_protection_layer,
            ))
            .with_state(state.clone());
        let authorization = app
            .clone()
            .oneshot(
                Request::post(&state.paths.device_authorization)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("client_id=device-client&scope=api"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authorization.status(), StatusCode::OK);
        let authorization: serde_json::Value =
            serde_json::from_str(&response_text(authorization).await).unwrap();
        let page = app
            .clone()
            .oneshot(
                Request::get(authorization["verification_uri_complete"].as_str().unwrap())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        let (path, body) = page_submission(&response_text(page).await);
        assert_eq!(
            path,
            format!("{}/approve", state.paths.device_authorization)
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"user_code": authorization["user_code"]})
        );
        let sessions = SessionManager::new(repo.clone(), 60, 24);
        let active = sessions
            .create("test", "test-user", "password", &[])
            .await
            .unwrap();
        let wrong_realm = sessions
            .create("other", "other-user", "password", &[])
            .await
            .unwrap();
        let revoked = sessions
            .create("test", "test-user", "password", &[])
            .await
            .unwrap();
        repo.revoke_session(&revoked.id, None).await.unwrap();
        let cookie_name = &state
            .require_realm("test")
            .unwrap()
            .browser_session
            .cookie_name;
        for (cookie_header, site, expected) in [
            (None, "same-origin", StatusCode::UNAUTHORIZED),
            (
                Some(format!("{cookie_name}=missing")),
                "same-origin",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Some(format!("{cookie_name}={}", revoked.id)),
                "same-origin",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Some(format!("{cookie_name}={}", wrong_realm.id)),
                "same-origin",
                StatusCode::UNAUTHORIZED,
            ),
            // A repeated name is ambiguous, so not even a valid first value is accepted.
            (
                Some(format!(
                    "{cookie_name}={}; {cookie_name}={}",
                    active.id, wrong_realm.id
                )),
                "same-origin",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Some(format!("{cookie_name}={}", active.id)),
                "cross-site",
                StatusCode::FORBIDDEN,
            ),
            (
                Some(format!("{cookie_name}={}", active.id)),
                "same-origin",
                StatusCode::OK,
            ),
        ] {
            let mut request = Request::post(&path)
                .header(header::CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", site);
            if let Some(cookie_header) = cookie_header {
                request = request.header(header::COOKIE, cookie_header);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::from(body.clone())).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            let grant = repo
                .get_device_authorization_grant_by_user_code(
                    authorization["user_code"].as_str().unwrap(),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                grant.user_id.as_deref(),
                (expected == StatusCode::OK).then_some("test-user")
            );
        }
        // Wrong-client redemption must not consume the approved grant; the
        // rightful client gets tokens once and replay is rejected.
        for (client, expected) in [
            ("wrong-client", StatusCode::UNAUTHORIZED),
            ("device-client", StatusCode::OK),
            ("device-client", StatusCode::UNAUTHORIZED),
        ] {
            let form = format!(
                "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id={client}&device_code={}",
                authorization["device_code"].as_str().unwrap(),
            );
            let response = app
                .clone()
                .oneshot(
                    Request::post(&state.paths.token)
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(form))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
            if expected == StatusCode::OK {
                let token: serde_json::Value =
                    serde_json::from_str(&response_text(response).await).unwrap();
                assert!(!token["access_token"].as_str().unwrap().is_empty());
                assert!(!token["refresh_token"].as_str().unwrap().is_empty());
                assert_eq!(token["scope"], "api");
            }
        }
    }

    fn reuse_test_client(id: &str, client_id: &str) -> Client {
        Client {
            id: id.to_string(),
            realm_id: "test".to_string(),
            client_id: client_id.to_string(),
            client_type: ClientType::Public,
            token_endpoint_auth_method: "none".to_string(),
            client_secret_hash: None,
            mtls_certificate_thumbprints: Vec::new(),
            jwks: serde_json::json!({"keys": []}),
            redirect_uris: Vec::new(),
            grant_types: vec![
                "urn:ietf:params:oauth:grant-type:device_code".into(),
                "urn:openid:params:grant-type:ciba".into(),
            ],
            client_name: None,
            client_uri: None,
            logo_uri: None,
            contacts: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            default_max_age: None,
            require_auth_time: false,
            sector_identifier_uri: None,
            subject_type: None,
            backchannel_logout_uri: None,
            frontchannel_logout_uri: None,
            backchannel_client_notification_endpoint: None,
            require_pushed_authorization_requests: false,
        }
    }

    fn reuse_test_config() -> qid_core::config::QidConfig {
        let mut config = test_helpers::test_config();
        config.realms[0]
            .protocols
            .oauth
            .device_authorization
            .enabled = true;
        config.realms[0].protocols.oauth.ciba.enabled = true;
        config
    }

    fn reuse_test_state_from_repo(repo: &Arc<FileRepository>) -> Arc<SharedState<FileRepository>> {
        Arc::new(
            SharedState::new(
                reuse_test_config(),
                repo.clone(),
                Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests")),
                serde_json::json!({"keys": []}),
            )
            .unwrap(),
        )
    }

    async fn reuse_test_state() -> (
        TestDirectory,
        Arc<SharedState<FileRepository>>,
        Arc<FileRepository>,
    ) {
        let dir = TestDirectory(
            std::env::temp_dir().join(format!("qid_device_reuse_{}", ulid::Ulid::new())),
        );
        let repo = Arc::new(
            FileRepository::new(dir.0.join("store.json").to_str().unwrap())
                .await
                .unwrap(),
        );
        repo.migrate().await.unwrap();
        let config = reuse_test_config();
        repo.create_realm(
            &"tenant".into(),
            &"test".into(),
            &config.realms[0].issuer,
            None,
        )
        .await
        .unwrap();
        repo.create_user(&User {
            id: "reuse-user".into(),
            realm_id: "test".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
        let state = reuse_test_state_from_repo(&repo);
        // Retain the guard for the whole test: dropping it deletes the store
        // out from under the repository, and later writes then recreate
        // leaked qid_device_reuse_* directories in the system temp dir.
        (dir, state, repo)
    }

    /// Reopen the file store at the same path after every repository handle
    /// was dropped (the process lock forbids two concurrent opens).
    async fn reopen_reuse_test_state(
        dir: &TestDirectory,
    ) -> (Arc<SharedState<FileRepository>>, Arc<FileRepository>) {
        let repo = Arc::new(
            FileRepository::new(dir.0.join("store.json").to_str().unwrap())
                .await
                .unwrap(),
        );
        repo.migrate().await.unwrap();
        let state = reuse_test_state_from_repo(&repo);
        (state, repo)
    }

    /// Clear the deletion sweep's `consumed` flag on one persisted grant so
    /// the test redeems a surviving unconsumed old-registration row. The
    /// sweep only flips `consumed` and keeps the registration binding, so
    /// assert both before reviving. Callers must have dropped every
    /// repository handle first so the on-disk store is quiescent.
    fn revive_swept_grant(dir: &TestDirectory, map: &str, key: &str, registration: &str) {
        let path = dir.0.join("store.json");
        let raw = std::fs::read_to_string(&path).unwrap();
        let mut store: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let grants = store
            .get_mut(map)
            .and_then(|value| value.as_object_mut())
            .unwrap_or_else(|| panic!("file store must persist {map}"));
        let grant = grants
            .get_mut(key)
            .unwrap_or_else(|| panic!("swept grant must be persisted under {map}"));
        assert_eq!(
            grant["client_registration_id"],
            serde_json::json!(registration),
            "sweep must keep the old registration binding"
        );
        assert_eq!(
            grant["consumed"],
            serde_json::Value::Bool(true),
            "client deletion must have swept the old grant"
        );
        grant["consumed"] = serde_json::Value::Bool(false);
        std::fs::write(&path, serde_json::to_string_pretty(&store).unwrap()).unwrap();
    }

    #[tokio::test]
    async fn reregistered_client_cannot_redeem_deleted_device_grant() {
        let (dir, state, repo) = reuse_test_state().await;
        repo.create_client(&reuse_test_client("reg-a", "reuse-client"))
            .await
            .unwrap();
        let now = qid_core::util::now_seconds();
        let stale_code = "reuse-device-code-stale";
        let stale_hash = qid_core::util::sha256_base64url(stale_code);
        repo.store_device_authorization_grant(&DeviceAuthorizationGrant {
            client_registration_id: Some("reg-a".into()),
            device_code_hash: stale_hash.clone(),
            user_code: "ABCD-EFGH".into(),
            client_id: "reuse-client".into(),
            realm_id: "test".into(),
            scopes: vec![],
            resource: vec![],
            audience: vec![],
            user_id: Some("reuse-user".into()),
            expires_at: now + 600,
            approved_at: Some(now),
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now,
        })
        .await
        .unwrap();
        repo.delete_client(&RealmId::from("test"), "reg-a")
            .await
            .unwrap();
        repo.create_client(&reuse_test_client("reg-b", "reuse-client"))
            .await
            .unwrap();
        // Live control on the same path: the recreated registration redeems
        // a grant carrying its own registration id.
        let live_code = "reuse-device-code-live";
        repo.store_device_authorization_grant(&DeviceAuthorizationGrant {
            client_registration_id: Some("reg-b".into()),
            device_code_hash: qid_core::util::sha256_base64url(live_code),
            user_code: "IJKL-MNOP".into(),
            client_id: "reuse-client".into(),
            realm_id: "test".into(),
            scopes: vec![],
            resource: vec![],
            audience: vec![],
            user_id: Some("reuse-user".into()),
            expires_at: now + 600,
            approved_at: Some(now),
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now,
        })
        .await
        .unwrap();
        // The deletion sweep already consumed the stale grant, which would
        // refuse redemption before the registration check runs. Revive it as
        // a surviving unconsumed old-registration row so this test exercises
        // the registration check itself.
        drop(state);
        drop(repo);
        revive_swept_grant(&dir, "device_authorization_grants", &stale_hash, "reg-a");
        let (state, _repo) = reopen_reuse_test_state(&dir).await;
        let error = device_code_grant(
            &state,
            &TokenRequest {
                grant_type: "urn:ietf:params:oauth:grant-type:device_code".into(),
                client_id: Some("reuse-client".into()),
                device_code: Some(stale_code.into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("recreated registration must not redeem the deleted device grant");
        assert!(
            matches!(error, QidError::Unauthorized { ref message } if message == "client_id does not match device_code"),
            "device grant reuse must fail on the registration binding, got {error:?}"
        );
        device_code_grant(
            &state,
            &TokenRequest {
                grant_type: "urn:ietf:params:oauth:grant-type:device_code".into(),
                client_id: Some("reuse-client".into()),
                device_code: Some(live_code.into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reregistered_client_browser_verification_refuses_swept_grant() {
        let (dir, state, repo) = reuse_test_state().await;
        repo.create_client(&reuse_test_client("reg-a", "reuse-client"))
            .await
            .unwrap();
        let now = qid_core::util::now_seconds();
        repo.store_device_authorization_grant(&DeviceAuthorizationGrant {
            client_registration_id: Some("reg-a".into()),
            device_code_hash: qid_core::util::sha256_base64url("reuse-device-code-stale-page"),
            user_code: "STALE-PAGE".into(),
            client_id: "reuse-client".into(),
            realm_id: "test".into(),
            scopes: vec![],
            resource: vec![],
            audience: vec![],
            user_id: None,
            expires_at: now + 600,
            approved_at: None,
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now,
        })
        .await
        .unwrap();
        repo.delete_client(&RealmId::from("test"), "reg-a")
            .await
            .unwrap();
        repo.create_client(&reuse_test_client("reg-b", "reuse-client"))
            .await
            .unwrap();
        repo.store_device_authorization_grant(&DeviceAuthorizationGrant {
            client_registration_id: Some("reg-b".into()),
            device_code_hash: qid_core::util::sha256_base64url("reuse-device-code-live-page"),
            user_code: "LIVE-PAGE".into(),
            client_id: "reuse-client".into(),
            realm_id: "test".into(),
            scopes: vec![],
            resource: vec![],
            audience: vec![],
            user_id: None,
            expires_at: now + 600,
            approved_at: None,
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now,
        })
        .await
        .unwrap();
        // Revive the swept stale row as a surviving unconsumed
        // old-registration grant so the browser checks face it directly.
        let stale_hash = qid_core::util::sha256_base64url("reuse-device-code-stale-page");
        drop(state);
        drop(repo);
        revive_swept_grant(&dir, "device_authorization_grants", &stale_hash, "reg-a");
        let (state, repo) = reopen_reuse_test_state(&dir).await;
        // Stale grant: the browser page refuses like an unknown user code.
        let stale_page = device_verification_page(
            State(state.clone()),
            Query(DeviceVerificationQuery {
                user_code: Some("STALE-PAGE".into()),
            }),
        )
        .await;
        assert_eq!(stale_page.status(), StatusCode::NOT_FOUND);
        // Live grant: the browser page renders the approval form.
        let live_page = device_verification_page(
            State(state.clone()),
            Query(DeviceVerificationQuery {
                user_code: Some("LIVE-PAGE".into()),
            }),
        )
        .await;
        assert_eq!(live_page.status(), StatusCode::OK);
        assert!(response_text(live_page).await.contains("LIVE-PAGE"));
        // Browser approval needs an active session for the same realm user.
        let sessions = SessionManager::new(repo.clone(), 60, 24);
        let active = sessions
            .create("test", "reuse-user", "password", &[])
            .await
            .unwrap();
        let cookie_name = state
            .require_realm("test")
            .unwrap()
            .browser_session
            .cookie_name
            .clone();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("{cookie_name}={}", active.id).parse().unwrap(),
        );
        let stale = approve_device_authorization(
            &state,
            &DeviceAuthorizationApprovalRequest {
                user_code: "STALE-PAGE".into(),
            },
            &headers,
        )
        .await
        .expect_err("swept grant must not approve");
        assert!(
            matches!(stale, QidError::NotFound { .. }),
            "swept grant approval must look like an unknown user code, got {stale:?}"
        );
        approve_device_authorization(
            &state,
            &DeviceAuthorizationApprovalRequest {
                user_code: "LIVE-PAGE".into(),
            },
            &headers,
        )
        .await
        .expect("live grant must approve");
        device_code_grant(
            &state,
            &TokenRequest {
                grant_type: "urn:ietf:params:oauth:grant-type:device_code".into(),
                client_id: Some("reuse-client".into()),
                device_code: Some("reuse-device-code-live-page".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("approved live grant must redeem");
    }

    #[tokio::test]
    async fn reregistered_client_cannot_redeem_deleted_ciba_grant() {
        use qid_core::models::BackchannelAuthenticationGrant;
        let (dir, state, repo) = reuse_test_state().await;
        repo.create_client(&reuse_test_client("reg-a", "reuse-client"))
            .await
            .unwrap();
        let now = qid_core::util::now_seconds();
        let stale_req_id = "reuse-auth-req-id-stale";
        let stale_hash = qid_core::util::sha256_base64url(stale_req_id);
        repo.store_backchannel_authentication_grant(&BackchannelAuthenticationGrant {
            client_registration_id: Some("reg-a".into()),
            auth_req_id_hash: stale_hash.clone(),
            client_id: "reuse-client".into(),
            realm_id: "test".into(),
            login_hint: "reuse-user".into(),
            binding_message: None,
            scopes: vec![],
            resource: vec![],
            audience: vec![],
            user_id: Some("reuse-user".into()),
            expires_at: now + 600,
            approved_at: Some(now),
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now,
        })
        .await
        .unwrap();
        repo.delete_client(&RealmId::from("test"), "reg-a")
            .await
            .unwrap();
        repo.create_client(&reuse_test_client("reg-b", "reuse-client"))
            .await
            .unwrap();
        // Live control on the same path: the recreated registration redeems
        // a grant carrying its own registration id.
        let live_req_id = "reuse-auth-req-id-live";
        repo.store_backchannel_authentication_grant(&BackchannelAuthenticationGrant {
            client_registration_id: Some("reg-b".into()),
            auth_req_id_hash: qid_core::util::sha256_base64url(live_req_id),
            client_id: "reuse-client".into(),
            realm_id: "test".into(),
            login_hint: "reuse-user".into(),
            binding_message: None,
            scopes: vec![],
            resource: vec![],
            audience: vec![],
            user_id: Some("reuse-user".into()),
            expires_at: now + 600,
            approved_at: Some(now),
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now,
        })
        .await
        .unwrap();
        // The deletion sweep already consumed the stale grant, which would
        // refuse redemption before the registration check runs. Revive it as
        // a surviving unconsumed old-registration row so this test exercises
        // the registration check itself.
        drop(state);
        drop(repo);
        revive_swept_grant(
            &dir,
            "backchannel_authentication_grants",
            &stale_hash,
            "reg-a",
        );
        let (state, _repo) = reopen_reuse_test_state(&dir).await;
        let error = super::super::ciba_grant(
            &state,
            &TokenRequest {
                grant_type: "urn:openid:params:grant-type:ciba".into(),
                client_id: Some("reuse-client".into()),
                auth_req_id: Some(stale_req_id.into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("recreated registration must not redeem the deleted CIBA grant");
        assert!(
            matches!(error, QidError::Unauthorized { ref message } if message == "client_id does not match auth_req_id"),
            "CIBA grant reuse must fail on the registration binding, got {error:?}"
        );
        super::super::ciba_grant(
            &state,
            &TokenRequest {
                grant_type: "urn:openid:params:grant-type:ciba".into(),
                client_id: Some("reuse-client".into()),
                auth_req_id: Some(live_req_id.into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    }
}
