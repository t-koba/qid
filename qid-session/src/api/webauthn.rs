//! WebAuthn handlers.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use qid_core::web::JsonObject;
use qid_core::{error::QidError, state::SharedState, tenant::RealmId};
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use super::{build_webauthn_service, extract_cookie};
use crate::browser::SessionManager;
use crate::webauthn::WebAuthnState;

use axum::Extension;
use rand::RngCore;
use sha2::Digest;

#[derive(Debug, Deserialize)]
pub struct WebAuthnStartRequest {
    email: String,
    display_name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WebAuthnStartResponse {
    challenge: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct WebAuthnFinishRequest {
    user_id: String,
    #[serde(deserialize_with = "qid_core::web::deserialize_preserved_value")]
    response: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct WebAuthnAuthStartRequest {
    email: String,
}

#[derive(Debug, Deserialize)]
pub struct WebAuthnAuthFinishRequest {
    email: String,
    #[serde(deserialize_with = "qid_core::web::deserialize_preserved_value")]
    response: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct WebAuthnDiscoverableStartResponse {
    ceremony_id: String,
    challenge: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct WebAuthnDiscoverableFinishRequest {
    ceremony_id: String,
    #[serde(deserialize_with = "qid_core::web::deserialize_preserved_value")]
    response: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct WebAuthnDiscoverableFinishResponse {
    session: String,
    user: DiscoverableUserResponse,
}

#[derive(Debug, Serialize)]
pub struct DiscoverableUserResponse {
    id: String,
    email: Option<String>,
}

pub async fn webauthn_register_start<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Extension(webauthn_state): Extension<Arc<WebAuthnState>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<WebAuthnStartRequest>,
) -> Response {
    let webauthn = match build_webauthn_service(&state, &realm) {
        Ok(w) => w,
        Err(e) => return qid_http::error_response(e),
    };

    let user = match state
        .repo
        .get_user_by_email(&RealmId(realm.clone()), &req.email)
        .await
    {
        Ok(Some(u)) => u,
        Ok(None) => {
            return qid_http::error_response(QidError::NotFound {
                resource: format!("user with email {}", req.email),
            });
        }
        Err(e) => return qid_http::error_response(e),
    };
    let session_user_id =
        match require_webauthn_registration_session(&state, &realm, &headers).await {
            Ok(user_id) => user_id,
            Err(response) => return response,
        };
    if user.realm_id != realm || user.id != session_user_id {
        return qid_http::error_response(QidError::Unauthorized {
            message: "session user does not match WebAuthn registration user".to_string(),
        });
    }

    let display_name = req.display_name.as_deref().unwrap_or(&req.email);
    match webauthn.start_registration(&webauthn_state, &realm, &user.id, &req.email, display_name) {
        Ok(challenge) => {
            let body = Json(WebAuthnStartResponse { challenge });
            (StatusCode::OK, body).into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

pub async fn webauthn_register_finish<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Extension(webauthn_state): Extension<Arc<WebAuthnState>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<WebAuthnFinishRequest>,
) -> Response {
    let session_user_id =
        match require_webauthn_registration_session(&state, &realm, &headers).await {
            Ok(user_id) => user_id,
            Err(response) => return response,
        };
    if session_user_id != req.user_id {
        return qid_http::error_response(QidError::Unauthorized {
            message: "session user does not match WebAuthn registration user".to_string(),
        });
    }
    let user = match state.repo.get_user_by_id(&req.user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return qid_http::error_response(QidError::NotFound {
                resource: format!("user {}", req.user_id),
            });
        }
        Err(e) => return qid_http::error_response(e),
    };
    if user.realm_id != realm {
        return qid_http::error_response(QidError::Unauthorized {
            message: "WebAuthn registration user does not belong to request realm".to_string(),
        });
    }

    let webauthn = match build_webauthn_service(&state, &realm) {
        Ok(w) => w,
        Err(e) => return qid_http::error_response(e),
    };

    match webauthn.finish_registration(&webauthn_state, &realm, &user.id, req.response) {
        Ok(cred) => {
            metrics::counter!("qid_webauthn_ceremonies_total", "ceremony" => "register")
                .increment(1);
            if let Err(e) = state.repo.store_webauthn_credential(&cred).await {
                return qid_http::error_response(e);
            }
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "credential_id": cred.id })),
            )
                .into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

async fn require_webauthn_registration_session<R: Repository>(
    state: &Arc<SharedState<R>>,
    realm: &str,
    headers: &HeaderMap,
) -> Result<String, Response> {
    let realm_config = state
        .require_realm(realm)
        .map_err(qid_http::error_response)?;
    let cookie_name = &realm_config.browser_session.cookie_name;
    let session_id = extract_cookie(headers, cookie_name).ok_or_else(|| {
        qid_http::error_response(QidError::Unauthorized {
            message: "missing session cookie".to_string(),
        })
    })?;
    let manager = SessionManager::from_browser_session_config(
        state.repo.clone(),
        &realm_config.browser_session,
        state.clone(),
    );
    let session = manager
        .get(&session_id)
        .await
        .map_err(qid_http::error_response)?
        .ok_or_else(|| {
            qid_http::error_response(QidError::Unauthorized {
                message: "invalid or expired session".to_string(),
            })
        })?;
    if session.realm_id != realm {
        return Err(qid_http::error_response(QidError::Unauthorized {
            message: "session realm does not match request realm".to_string(),
        }));
    }
    Ok(session.user_id)
}

pub async fn webauthn_auth_start<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Extension(webauthn_state): Extension<Arc<WebAuthnState>>,
    Path(realm): Path<String>,
    JsonObject(req): JsonObject<WebAuthnAuthStartRequest>,
) -> Response {
    let user = match state
        .repo
        .get_user_by_email(&RealmId(realm.clone()), &req.email)
        .await
    {
        Ok(user) => user,
        Err(e) => return qid_http::error_response(e),
    };

    let webauthn = match build_webauthn_service(&state, &realm) {
        Ok(w) => w,
        Err(e) => return qid_http::error_response(e),
    };

    let (user_id, creds) = match user {
        Some(user) => {
            let creds = match state.repo.get_webauthn_credentials(&user.id).await {
                Ok(c) => c,
                Err(e) => return qid_http::error_response(e),
            };
            (user.id, creds)
        }
        None => (
            format!(
                "unknown:{}",
                qid_core::util::sha256_base64url(format!("{}:{}", realm, req.email))
            ),
            Vec::new(),
        ),
    };

    match webauthn.start_authentication(&webauthn_state, &realm, &user_id, &creds) {
        Ok(challenge) => {
            let body = Json(WebAuthnStartResponse { challenge });
            (StatusCode::OK, body).into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

/// AMR a WebAuthn ceremony establishes: the `webauthn` method marker that risk
/// and step-up checks recognise. Attestation is not evaluated, so no
/// credential carries trusted hardware classification: never claim `hwk`
/// (RFC 8176 §2). Absence of hardware evidence is not evidence of
/// software-only keys, so never claim `swk` either.
fn webauthn_session_amr() -> Vec<String> {
    vec!["webauthn".to_string()]
}

async fn accept_webauthn_assertion<R: CredentialRepository>(
    repo: &R,
    user_id: &str,
    creds: &[qid_core::models::WebAuthnCredential],
    auth_result: &crate::webauthn::WebAuthnAuthOutcome,
) -> qid_core::error::QidResult<()> {
    let cred = creds
        .iter()
        .find(|credential| credential.credential_id == auth_result.credential_id)
        .ok_or_else(|| QidError::Crypto {
            message: "authenticated WebAuthn credential is not registered".to_string(),
        })?;
    // WebAuthn L3 §6.1.1: authenticators that do not implement a signature
    // counter always return 0. Allow 0→0, then atomically recheck the current
    // row so a stale completion or a credential deleted before this claim fails
    // before session creation.
    if (auth_result.counter != 0 || cred.counter != 0) && auth_result.counter <= cred.counter {
        return Err(QidError::Crypto {
            message: "credential cloning detected: signCount did not increase".to_string(),
        });
    }
    if !repo
        .accept_webauthn_credential_counter(
            user_id,
            &cred.id,
            &auth_result.credential_id,
            auth_result.counter,
        )
        .await?
    {
        return Err(QidError::Crypto {
            message: "WebAuthn credential counter claim was not accepted".to_string(),
        });
    }
    Ok(())
}

async fn complete_webauthn_authentication<R: Repository>(
    state: &Arc<SharedState<R>>,
    realm: &str,
    user_id: &str,
    session_config: &qid_core::config::BrowserSessionConfig,
    headers: &HeaderMap,
    creds: &[qid_core::models::WebAuthnCredential],
    auth_result: &crate::webauthn::WebAuthnAuthOutcome,
) -> qid_core::error::QidResult<(HeaderMap, qid_core::models::Session)> {
    accept_webauthn_assertion(state.repo.as_ref(), user_id, creds, auth_result).await?;

    let session = SessionManager::from_browser_session_config(
        state.repo.clone(),
        session_config,
        state.clone(),
    )
    .create_with_regeneration(
        realm,
        user_id,
        "phr", // ACR = phishing-resistant
        &webauthn_session_amr(),
        extract_cookie(headers, &session_config.cookie_name).as_deref(),
    )
    .await?;

    let mut headers = HeaderMap::new();
    super::set_session_cookie(
        &mut headers,
        session_config,
        &session.id,
        "failed to build session cookie header",
    )?;

    Ok((headers, session))
}

pub async fn webauthn_auth_finish<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Extension(webauthn_state): Extension<Arc<WebAuthnState>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<WebAuthnAuthFinishRequest>,
) -> Response {
    let realm_config = match state.require_realm(&realm) {
        Ok(config) => config,
        Err(error) => return qid_http::error_response(error),
    };

    let webauthn = match build_webauthn_service(&state, &realm) {
        Ok(w) => w,
        Err(e) => return qid_http::error_response(e),
    };

    let user = match state
        .repo
        .get_user_by_email(&RealmId(realm.clone()), &req.email)
        .await
    {
        Ok(Some(u)) => u,
        Ok(None) => {
            return qid_http::error_response(QidError::NotFound {
                resource: format!("user with email {}", req.email),
            });
        }
        Err(e) => return qid_http::error_response(e),
    };

    let creds = match state.repo.get_webauthn_credentials(&user.id).await {
        Ok(c) => c,
        Err(e) => return qid_http::error_response(e),
    };
    let auth_result = match webauthn.finish_authentication(
        &webauthn_state,
        &realm,
        &user.id,
        req.response,
        &creds,
    ) {
        Ok(r) => {
            metrics::counter!("qid_webauthn_ceremonies_total", "ceremony" => "authenticate")
                .increment(1);
            r
        }
        Err(e) => return qid_http::error_response(e),
    };

    let (headers, session) = match complete_webauthn_authentication(
        &state,
        &realm,
        &user.id,
        &realm_config.browser_session,
        &headers,
        &creds,
        &auth_result,
    )
    .await
    {
        Ok(result) => result,
        Err(error) => return qid_http::error_response(error),
    };

    let body = Json(serde_json::json!({
        "session": session.id,
        "user": {
            "id": user.id,
            "email": user.email,
        }
    }));

    (headers, body).into_response()
}

pub async fn webauthn_discoverable_auth_start<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Extension(webauthn_state): Extension<Arc<WebAuthnState>>,
    Path(realm): Path<String>,
) -> Response {
    let _realm_config = match state.require_realm(&realm) {
        Ok(config) => config,
        Err(error) => return qid_http::error_response(error),
    };

    let webauthn = match build_webauthn_service(&state, &realm) {
        Ok(w) => w,
        Err(e) => return qid_http::error_response(e),
    };

    let ceremony_id = format!("disc_{:016x}", rand::thread_rng().next_u64());

    match webauthn.start_discoverable_authentication(&webauthn_state, &realm, &ceremony_id) {
        Ok(challenge) => {
            let body = Json(WebAuthnDiscoverableStartResponse {
                ceremony_id,
                challenge,
            });
            (StatusCode::OK, body).into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

pub async fn webauthn_discoverable_auth_finish<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Extension(webauthn_state): Extension<Arc<WebAuthnState>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<WebAuthnDiscoverableFinishRequest>,
) -> Response {
    let realm_config = match state.require_realm(&realm) {
        Ok(config) => config,
        Err(error) => return qid_http::error_response(error),
    };

    let webauthn = match build_webauthn_service(&state, &realm) {
        Ok(w) => w,
        Err(e) => return qid_http::error_response(e),
    };

    // Consume the ceremony before the realm's user table is read: the
    // ceremony is single-use, and a caller without a live ceremony must not
    // reach the user table at all.
    let challenge =
        match webauthn.take_discoverable_challenge(&webauthn_state, &realm, &req.ceremony_id) {
            Ok(challenge) => challenge,
            Err(e) => return qid_http::error_response(e),
        };

    let (user_uuid, _cred_id) = match webauthn.identify_discoverable_authentication(&req.response) {
        Ok(r) => r,
        Err(e) => return qid_http::error_response(e),
    };

    let user_handle = user_uuid.as_bytes();
    let users = match state.repo.list_users(&RealmId(realm.clone())).await {
        Ok(u) => u,
        Err(e) => return qid_http::error_response(e),
    };

    let matched_user = users.into_iter().find(|u| {
        let expected = sha2::Sha256::digest(u.id.as_bytes());
        expected[..16] == user_handle[..]
    });

    let user = match matched_user {
        Some(u) => u,
        None => {
            return qid_http::error_response(QidError::NotFound {
                resource: "user matching discoverable credential".to_string(),
            });
        }
    };

    let creds = match state.repo.get_webauthn_credentials(&user.id).await {
        Ok(c) => c,
        Err(e) => return qid_http::error_response(e),
    };

    let auth_result =
        match webauthn.verify_discoverable_authentication(&challenge, req.response, &creds) {
            Ok(r) => {
                metrics::counter!("qid_webauthn_ceremonies_total", "ceremony" => "authenticate")
                    .increment(1);
                r
            }
            Err(e) => return qid_http::error_response(e),
        };

    let (resp_headers, session) = match complete_webauthn_authentication(
        &state,
        &realm,
        &user.id,
        &realm_config.browser_session,
        &headers,
        &creds,
        &auth_result,
    )
    .await
    {
        Ok(result) => result,
        Err(error) => return qid_http::error_response(error),
    };

    let body = Json(WebAuthnDiscoverableFinishResponse {
        session: session.id,
        user: DiscoverableUserResponse {
            id: user.id.clone(),
            email: user.email.clone(),
        },
    });

    (resp_headers, body).into_response()
}

#[cfg(test)]
mod tests {
    use super::{accept_webauthn_assertion, webauthn_session_amr};
    use qid_storage::{CredentialRepository, FileRepository};

    #[test]
    fn webauthn_session_amr_marks_method_without_hardware_claim() {
        // The provider copies session AMR into ID token claims, so this is a
        // public assurance assertion: attestation-none credentials must not
        // acquire `hwk` (or `swk`) on their way to tokens, while keeping the
        // `webauthn` marker that risk and step-up checks recognise.
        let amr = webauthn_session_amr();
        assert!(
            amr.iter().any(|method| method == "webauthn"),
            "webauthn sessions must keep their recognised method marker: {amr:?}"
        );
        assert!(
            !amr.iter().any(|method| method == "hwk" || method == "swk"),
            "unclassified credential claims hardware assurance: {amr:?}"
        );
    }

    #[tokio::test]
    async fn deleted_credential_cannot_pass_pre_session_counter_gate() {
        let directory = tempfile::tempdir().expect("create temporary repository directory");
        let path = directory.path().join("credentials.json");
        let repo = FileRepository::new(path.to_str().expect("UTF-8 test path"))
            .await
            .expect("create file repository");
        let credential = qid_core::models::WebAuthnCredential {
            id: "credential-record".to_string(),
            user_id: "alice".to_string(),
            credential_id: vec![1, 2, 3],
            public_key: vec![4, 5, 6],
            counter: 0,
            aaguid: vec![0; 16],
            device_name: None,
            created_at: 1,
        };
        repo.store_webauthn_credential(&credential)
            .await
            .expect("store WebAuthn credential");
        let stale_credentials = repo
            .get_webauthn_credentials("alice")
            .await
            .expect("read WebAuthn credential snapshot");
        repo.delete_webauthn_credential("alice", &credential.id)
            .await
            .expect("delete WebAuthn credential");

        let result = accept_webauthn_assertion(
            &repo,
            "alice",
            &stale_credentials,
            &crate::webauthn::WebAuthnAuthOutcome {
                credential_id: credential.credential_id,
                counter: 1,
            },
        )
        .await;
        assert!(result.is_err(), "deleted credential must not be accepted");
    }
}
