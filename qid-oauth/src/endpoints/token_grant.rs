//! OAuth 2.0 token grant handlers.

use qid_core::{
    config::RealmConfig,
    error::{QidError, QidResult},
    models::{
        AccessToken, AuthorizationCode, Client, ClientType, ServiceAccount, TokenFamily, User,
        VerifiedClaimsSelector,
    },
    pkce::verify_code_verifier,
    state::SharedState,
    tenant::RealmId,
};
use qid_crypto::TokenPair;
use qid_observability::audit::AuditEvent;
use qid_storage::prelude::*;
use std::collections::HashMap;

use super::{
    TokenIssueClaims, TokenRequest, TokenResponse, access_token_type_for_cnf,
    checked_capped_token_expiry, format_access_token, generate_jti, issue_access_token,
    issue_access_token_bound_to_code, issue_id_token, issue_token_pair_bound_to_code,
    sign_refresh_token,
};

#[cfg(test)]
use super::issue_token_pair;

async fn check_grant_session<R: Repository>(
    state: &SharedState<R>,
    session_id: Option<&str>,
    realm_id: &str,
    user_id: &str,
) -> QidResult<()> {
    if let Some(id) = session_id
        && !state.repo.get_session(id).await?.is_some_and(|session| {
            session.id == id
                && session.realm_id == realm_id
                && session.user_id == user_id
                && session.is_active(qid_core::util::now_seconds())
        })
    {
        return Err(QidError::Unauthorized {
            message: "grant session ended".into(),
        });
    }
    Ok(())
}

fn log_token_issued(realm_id: &str, subject_id: &str) {
    let event = AuditEvent {
        r#type: "token.issued".to_string(),
        time: qid_core::util::now_seconds().to_string(),
        tenant: None,
        realm: Some(realm_id.to_string()),
        subject: Some(subject_id.to_string()),
        decision: Some("issued".to_string()),
        decision_id: None,
        extra: HashMap::new(),
    };
    tracing::info!(target: "audit", "{:?}", event);
}

mod authorization_code;
mod client_credentials;
mod refresh;

pub use authorization_code::authorization_code_grant;
pub(super) use authorization_code::redeem_code;
pub use client_credentials::client_credentials_grant;
pub use refresh::refresh_token_grant;

#[cfg(test)]
mod tests;
