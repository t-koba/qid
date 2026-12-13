//! Password authentication handler.

use axum::{
    Extension, Json,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use qid_core::error::QidResult;
use qid_core::web::JsonObject;
use qid_core::{error::QidError, state::SharedState, tenant::RealmId};
use qid_storage::prelude::*;
use std::sync::Arc;

use super::{Authenticator, PasswordAuthRequest, PasswordAuthResponse, UserResponse};
use crate::auth::PasswordPolicy;
use crate::browser::SessionManager;
use crate::password_limit::PasswordAttemptLimiter;

/// Shared password-login core behind the JSON password API and the
/// Person Server no-JS sign-in form.
///
/// Admits the login before any credential work, verifies the password with
/// the realm's credential context, and refunds the admission on success.
/// Callers keep their own response shape (JSON vs 303 redirect) but share
/// this authentication and the [`establish_session`] cookie issuance below,
/// so cookie attributes stay identical by construction.
pub async fn authenticate_password_login<R: Repository>(
    state: &Arc<SharedState<R>>,
    realm: &str,
    email: &str,
    password: &str,
    limiter: &Arc<PasswordAttemptLimiter>,
) -> Result<crate::auth::AuthResult, QidError> {
    let realm_config = state.require_realm(realm)?;

    if !realm_config.accepts_password_authentication() {
        return Err(QidError::Unauthorized {
            message: "password authentication is disabled for this realm".to_string(),
        });
    }

    // The realm policy sets the account's lockout numbers, which the
    // OIDC authorization endpoint enforces as well. The shared admission
    // limiter below separately bounds requests that reach credential work.
    let policy = PasswordPolicy::from_config(&realm_config.password);
    // A login is admitted before the credential lookup and before any
    // Argon2id work. The account's admission count and the realm's own
    // count are the counts of the limiter the session routes and the
    // OIDC authorization endpoint share, so both paths refuse the same
    // logins and a refused login costs no Argon2id work.
    let Some(admission) = limiter.admit(realm, email, &policy) else {
        metrics::counter!("qid_authn_rate_limited_total", "method" => "password").increment(1);
        return Err(QidError::TooManyRequests {
            message: "too many login attempts, please wait and try again".to_string(),
        });
    };
    let credentials = qid_crypto::realm_password_context(state, realm)?;
    let authenticator =
        Authenticator::new(state.repo.clone(), policy, state.failure_budget.clone())
            .with_credentials(credentials);
    metrics::counter!("qid_authn_attempts_total", "method" => "password").increment(1);
    match authenticator
        .authenticate_password(&RealmId(realm.to_owned()), email, password)
        .await
    {
        Ok(r) => {
            metrics::counter!("qid_authn_success_total", "method" => "password").increment(1);
            // A successful login refunds exactly the admission it spent
            // on its account and on its realm.
            limiter.succeeded(admission);
            Ok(r)
        }
        Err(e) => {
            metrics::counter!("qid_authn_failures_total", "method" => "password").increment(1);
            metrics::counter!(
                "qid_login_failures_total",
                "realm" => realm.to_owned(),
                "reason" => e.error_code().as_str()
            )
            .increment(1);
            Err(e)
        }
    }
}

pub async fn password_auth<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Extension(limiter): Extension<Arc<PasswordAttemptLimiter>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<PasswordAuthRequest>,
) -> Response {
    let auth_result = match authenticate_password_login(
        &state,
        &realm,
        &req.email,
        &req.password,
        &limiter,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return qid_http::error_response(e),
    };

    let result = match crate::auth::push_factor_satisfied(
        state.repo.as_ref(),
        &realm.clone().into(),
        &auth_result.user.id,
        &auth_result.amr,
    )
    .await
    {
        Ok(false) => super::push::start(&state, &auth_result).await,
        Ok(true) => establish_session(&state, &realm, &headers, auth_result).await,
        Err(e) => Err(e),
    };
    super::push::protected(match result {
        Ok(response) => response,
        Err(e) => qid_http::error_response(e),
    })
}

/// Create a browser session for an authenticated password login and render
/// the `Set-Cookie` issuance the JSON and form logins share.
///
/// The cookie stays host-only (`__Host-` prefix, no `Domain`, `Secure`,
/// `HttpOnly`, `Path=/`); both login surfaces call this one function so the
/// attributes cannot drift.
pub async fn establish_session<R: Repository>(
    state: &Arc<SharedState<R>>,
    realm: &str,
    headers: &HeaderMap,
    auth_result: crate::auth::AuthResult,
) -> QidResult<Response> {
    let session_config = &state.require_realm(realm)?.browser_session;
    let old_session_id = super::extract_cookie(headers, &session_config.cookie_name);

    let manager = SessionManager::from_browser_session_config(
        state.repo.clone(),
        session_config,
        state.clone(),
    );

    let session = manager
        .create_with_regeneration(
            realm,
            &auth_result.user.id,
            &auth_result.acr,
            &auth_result.amr,
            old_session_id.as_deref(),
        )
        .await?;

    let mut headers = HeaderMap::new();
    super::set_session_cookie(
        &mut headers,
        session_config,
        &session.id,
        "failed to build session cookie header",
    )?;

    let body = Json(PasswordAuthResponse {
        session: session.id,
        user: UserResponse {
            id: auth_result.user.id,
            email: auth_result.user.email.unwrap_or_default(),
        },
    });

    Ok((headers, body).into_response())
}
