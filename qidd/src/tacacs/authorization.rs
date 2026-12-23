use std::collections::BTreeMap;
use std::sync::Arc;

use qid_core::state::PasswordCredentials;
use qid_core::tenant::RealmId;
use qid_core::throttle::FailureBudget;
use qid_network::TacacsAuthorizationRequest;
use qid_session::auth::{Authenticator, PasswordPolicy};
use qid_storage::AnyRepository;
use qid_storage::prelude::*;

pub(super) fn authorization_pass(
    request: TacacsAuthorizationRequest,
    max_priv_lvl: u8,
) -> (u8, Vec<String>) {
    // RFC 8907 §8.2: a priv-lvl argument states the
    // privilege level to be ASSIGNED, while the header
    // level is only the level authorization was
    // requested at. The assigned candidate is therefore
    // the mandatory `priv-lvl=` value when present,
    // else the optional `priv-lvl*` value (a client
    // may use it, so it bounds the grant), else the
    // header level. The ceiling may only lower the
    // candidate, never raise it above an explicit ask.
    let is_priv_lvl_arg =
        |arg: &String| arg.starts_with("priv-lvl=") || arg.starts_with("priv-lvl*");
    let explicit_level = request
        .arguments
        .iter()
        .filter_map(|arg| {
            arg.strip_prefix("priv-lvl=")
                .and_then(|value| value.parse::<u8>().ok())
        })
        .max();
    let optional_level = request
        .arguments
        .iter()
        .filter_map(|arg| {
            arg.strip_prefix("priv-lvl*")
                .and_then(|value| value.parse::<u8>().ok())
        })
        .max();
    let had_priv_arg = request.arguments.iter().any(is_priv_lvl_arg);
    let candidate = explicit_level
        .or(optional_level)
        .unwrap_or(request.privilege_level);
    let granted = candidate.min(max_priv_lvl);
    let mut arguments: Vec<String> = request
        .arguments
        .into_iter()
        .filter(|arg| !is_priv_lvl_arg(arg))
        .collect();
    arguments.push(format!("priv-lvl={granted}"));
    // We normalized the privilege arguments, so the
    // reply must replace the request's (PASS_REPL);
    // PASS_ADD would leave the client's original
    // level authorized alongside ours. PASS_ADD is
    // only accurate when nothing was modified: no
    // priv-lvl argument arrived and the granted level
    // equals the header level.
    let status = if had_priv_arg || granted != request.privilege_level {
        qid_network::tacacs::AUTHOR_STATUS_PASS_REPL
    } else {
        qid_network::tacacs::AUTHOR_STATUS_PASS_ADD
    };
    (status, arguments)
}

async fn find_tacacs_user(
    repo: &Arc<AnyRepository>,
    realm_id: &str,
    user_name: &str,
) -> Option<qid_core::models::User> {
    let realm = RealmId::from(realm_id);
    match repo.get_user_by_email(&realm, user_name).await {
        Ok(Some(user)) => Some(user),
        _ => match repo.list_users(&realm).await {
            // Login identifiers are the user id and email; display names
            // are not identifiers and are not accepted here.
            Ok(users) => users
                .into_iter()
                .find(|u| u.id == user_name || u.email.as_deref() == Some(user_name)),
            Err(_) => None,
        },
    }
}

pub(super) async fn tacacs_user_exists(
    repo: &Arc<AnyRepository>,
    realm_id: &str,
    user_name: &str,
) -> bool {
    find_tacacs_user(repo, realm_id, user_name).await.is_some()
}

pub(super) async fn verify_tacacs_password(
    repo: &Arc<AnyRepository>,
    contexts: &BTreeMap<String, Arc<dyn PasswordCredentials>>,
    realm_id: &str,
    user_name: &str,
    password: &str,
    password_policy: PasswordPolicy,
    failure_budget: &Arc<FailureBudget>,
) -> bool {
    let realm = RealmId::from(realm_id);
    let Some(user) = find_tacacs_user(repo, realm_id, user_name).await else {
        return false;
    };
    // Password login identifiers are emails: an id-only record cannot
    // authenticate, and the login below runs under the resolved email.
    let Some(email) = user.email.clone() else {
        return false;
    };
    let Some(context) = contexts.get(realm_id) else {
        return false;
    };
    let authenticator = Authenticator::new(
        Arc::clone(repo),
        password_policy,
        Arc::clone(failure_budget),
    )
    .with_credentials(Arc::clone(context));
    // Fail closed: any authentication error (unknown user, locked account,
    // spent realm budget, bad password, storage failure) is a TACACS+ FAIL.
    authenticator
        .authenticate_password(&realm, &email, password)
        .await
        .is_ok()
}
