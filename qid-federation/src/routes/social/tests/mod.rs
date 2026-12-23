use super::*;

use crate::test_support::callback_headers;

use http_body_util::BodyExt;

use qid_core::tenant::RealmId;

use serde_json::Value;

use tower::ServiceExt;

use super::super::transaction::test_support as tx_test;

/// A completed login through `corp-social` links only that provider's
/// identity and records the login audit events.
async fn assert_single_corp_login(fixture: &tx_test::Fixture, realm: &RealmId) {
    assert_eq!(fixture.repo.list_users(realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(realm, "corp-social", "user-123")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(realm, "other-social", "user-123")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fixture
            .repo
            .list_audit_events(Some(realm), 100)
            .await
            .unwrap()
            .len(),
        2
    );
}

async fn callback(
    state: &Arc<SharedState<qid_storage::FileRepository>>,
    provider_name: &str,
    proof: Option<&str>,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    callback_inner(state, provider_name, proof, cookie, None, false).await
}

async fn callback_with_iss(
    state: &Arc<SharedState<qid_storage::FileRepository>>,
    provider_name: &str,
    proof: Option<&str>,
    cookie: Option<&str>,
    issuer: Option<&str>,
) -> (StatusCode, Value) {
    callback_inner(state, provider_name, proof, cookie, issuer, false).await
}

async fn callback_for_provider(
    state: &Arc<SharedState<qid_storage::FileRepository>>,
    provider_name: &str,
    proof: Option<&str>,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    callback_inner(state, provider_name, proof, cookie, None, true).await
}

async fn callback_inner(
    state: &Arc<SharedState<qid_storage::FileRepository>>,
    provider_name: &str,
    proof: Option<&str>,
    cookie: Option<&str>,
    issuer: Option<&str>,
    canonical_path: bool,
) -> (StatusCode, Value) {
    let path = Path(("test".to_string(), provider_name.to_string()));
    let query = Query(OidcCallbackQuery {
        code: "provider-code".to_string(),
        state: proof.map(str::to_string),
        iss: issuer.map(str::to_string),
    });
    let headers = callback_headers(cookie);
    let response = if canonical_path {
        social_login_callback_for_provider(State(state.clone()), path, query, headers).await
    } else {
        social_login_callback(State(state.clone()), path, query, headers).await
    };
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

mod alias_path;
mod issuer;
mod remote_jwks;
mod transaction;
