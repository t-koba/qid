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

/// Drive a callback URL path through the production federation router so
/// URL parsing and route matching are exercised, not bypassed.
async fn callback_via_router(
    state: &Arc<SharedState<qid_storage::FileRepository>>,
    path: &str,
    proof: &str,
    cookie: &str,
) -> (StatusCode, Value) {
    let app = crate::federation_routes::<qid_storage::FileRepository>().with_state(state.clone());
    let uri = format!(
        "{path}?code=provider-code&state={}",
        urlencoding::encode(proof)
    );
    let response = app
        .oneshot(
            axum::http::Request::builder()
                .uri(uri)
                .header(axum::http::header::COOKIE, cookie)
                .body(axum::body::Body::empty())
                .expect("request"),
        )
        .await
        .expect("router response");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (status, serde_json::from_slice(&body).expect("json body"))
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

#[tokio::test]
async fn social_callback_verifies_remote_jwks_without_inline_jwks() {
    let (base_url, server) =
        tx_test::remote_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-social", "social", &base_url).await;
    assert!(
        fixture.state.config.realms[0]
            .protocols
            .federation
            .inbound_providers[0]
            .jwks
            .is_none(),
        "remote path must run without inline JWKS"
    );
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "linked");
    assert_eq!(body["provider"], "corp-social");
    let realm = RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(
                &realm,
                "corp-social",
                tx_test::LOOPBACK_ID_TOKEN_SUB
            )
            .await
            .unwrap()
            .is_some(),
        "valid remote JWKS links the expected subject"
    );

    let key = crate::jwks::jwks_cache_key("test", "corp-social");
    let cached = fixture
        .state
        .shared_cache
        .get(&key)
        .expect("remote JWKS is cached");
    let envelope: serde_json::Value =
        serde_json::from_slice(&cached).expect("cached envelope is JSON");
    assert_eq!(
        envelope["uri_digest"].as_str(),
        Some(crate::jwks::jwks_uri_digest(&format!("{base_url}/jwks")).as_str())
    );
    assert!(envelope["jwks"]["keys"].as_array().is_some());
    assert_eq!(envelope["cache_ttl_seconds"], 300);

    server.abort();
}

#[tokio::test]
async fn social_callback_rejects_remote_unknown_kid_before_identity_effects() {
    let (base_url, server) = tx_test::remote_jwks_provider_stub("unknown-kid").await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-social", "social", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;

    server.abort();
}

#[tokio::test]
async fn social_callback_rejects_malformed_remote_jwks_before_identity_effects() {
    let (base_url, server) =
        tx_test::malformed_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-social", "social", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;

    server.abort();
}

#[tokio::test]
async fn social_callback_rejects_failing_remote_jwks_before_identity_effects() {
    let (base_url, server) =
        tx_test::failing_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-social", "social", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;

    server.abort();
}

#[tokio::test]
async fn social_callback_completes_with_a_valid_transaction_and_spends_it() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture("corp-social", "social", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "linked");
    assert_eq!(body["provider"], "corp-social");

    let realm = RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-social", "user-123")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        fixture
            .repo
            .list_audit_events(Some(&realm), 100)
            .await
            .unwrap()
            .len(),
        2
    );

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_transaction");
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);

    server.abort();
}

#[tokio::test]
async fn social_callback_rejects_proof_failures_before_identity_effects() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture =
        tx_test::fixture_with_providers(&["corp-social", "other-social"], "social", &base_url)
            .await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (other_proof, other_cookie) =
        tx_test::issue_transaction(&fixture.state, "test", "other-social").await;

    let cases: Vec<(Option<&str>, Option<&str>, &str)> = vec![
        (None, Some(&cookie), "invalid_transaction"),
        (Some(""), Some(&cookie), "invalid_transaction"),
        (Some(&proof), None, "invalid_transaction"),
        (
            Some(&proof),
            Some("__Host-qid-federation-tx=foreign-secret"),
            "invalid_transaction",
        ),
        (
            Some(&other_proof),
            Some(&other_cookie),
            "invalid_transaction",
        ),
    ];
    for (proof, cookie, expected_error) in cases {
        let (status, body) = callback(&fixture.state, "google", proof, cookie).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], expected_error);
    }
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;
    tx_test::assert_no_identity_effects(&fixture, "other-social").await;

    server.abort();
}

#[tokio::test]
async fn social_callback_uses_transaction_provider_when_providers_share_an_alias() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_social_alias_and_issuers(
        &["corp-social", "other-social"],
        "google",
        &[
            "https://corp-social.example",
            "https://other-social.example",
        ],
        &base_url,
    )
    .await;
    let realm = RealmId("test".to_string());

    // The transaction names the unconfigured provider: fail before exchange.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "other-social").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        "google",
        Some(&proof),
        Some(&cookie),
        Some("https://other-social.example"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "client_id_not_configured");
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;
    tx_test::assert_no_identity_effects(&fixture, "other-social").await;

    // The transaction names the configured provider: complete against it.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        "google",
        Some(&proof),
        Some(&cookie),
        Some("https://corp-social.example"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-social");
    assert_single_corp_login(&fixture, &realm).await;

    server.abort();
}

#[tokio::test]
async fn social_callback_requires_iss_for_provider_advertising_rfc9207() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture =
        tx_test::fixture_with_issuer_support("corp-social", "social", &base_url, true).await;

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (status, body) =
        callback_with_iss(&fixture.state, "google", Some(&proof), Some(&cookie), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required by provider configuration"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        "google",
        Some(&proof),
        Some(&cookie),
        Some("https://provider.example.com"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-social");
    let realm = RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-social", "user-123")
            .await
            .unwrap()
            .is_some()
    );

    server.abort();
}

#[tokio::test]
async fn social_callback_requires_matching_issuer_for_a_shared_alias() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture =
        tx_test::fixture_with_social_alias(&["corp-social", "other-social"], "google", &base_url)
            .await;

    for (issuer, message) in [
        (None, "authorization response issuer required"),
        (
            Some("https://other.example"),
            "authorization response issuer mismatch",
        ),
    ] {
        let (proof, cookie) =
            tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
        let (status, body) = callback_with_iss(
            &fixture.state,
            "google",
            Some(&proof),
            Some(&cookie),
            issuer,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains(message), "{body}");
    }
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;
    tx_test::assert_no_identity_effects(&fixture, "other-social").await;

    server.abort();
}

#[tokio::test]
async fn social_callback_accepts_canonical_provider_id_path() {
    // An accepted id that needs percent-encoding in a URL path segment must
    // still be reachable at the callback route the handler generates.
    const PROVIDER_ID: &str = "corp+social";
    assert!(qid_core::config::is_stable_provider_id(PROVIDER_ID));

    let (base_url, redirect_uri, server) = tx_test::recording_provider_stub().await;
    let fixture = tx_test::fixture_with_social_alias(&[PROVIDER_ID], "google", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", PROVIDER_ID).await;

    let (status, body) =
        callback_for_provider(&fixture.state, PROVIDER_ID, Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], PROVIDER_ID);

    // The URL actually posted to the upstream token endpoint must survive
    // URL parsing and match the production route with the exact provider id.
    let redirect_uri = redirect_uri
        .lock()
        .expect("redirect mutex")
        .clone()
        .expect("callback posts redirect_uri to the token endpoint");
    let url = url::Url::parse(&redirect_uri).expect("absolute redirect_uri");
    let segments: Vec<&str> = url.path().trim_start_matches('/').split('/').collect();
    assert_eq!(
        segments,
        [
            "federation",
            "test",
            "social",
            "id",
            "corp%2Bsocial",
            "callback"
        ],
        "callback path segments: {redirect_uri}"
    );
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", PROVIDER_ID).await;
    let (status, body) = callback_via_router(&fixture.state, url.path(), &proof, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], PROVIDER_ID);

    let realm_id = RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm_id).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm_id, PROVIDER_ID, "user-123")
            .await
            .unwrap()
            .is_some()
    );

    server.abort();
}

#[tokio::test]
async fn social_callback_alias_path_redirect_uri_survives_url_parsing() {
    // Aliases use a separate callback path from canonical provider ids and
    // must survive the same URL serialization and route matching.
    const ALIAS: &str = "corp+social";
    let (base_url, redirect_uri, server) = tx_test::recording_provider_stub().await;
    let fixture = tx_test::fixture_with_social_alias(&["corp-social"], ALIAS, &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, ALIAS, Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-social");

    let redirect_uri = redirect_uri
        .lock()
        .expect("redirect mutex")
        .clone()
        .expect("callback posts redirect_uri to the token endpoint");
    let url = url::Url::parse(&redirect_uri).expect("absolute redirect_uri");
    let segments: Vec<&str> = url.path().trim_start_matches('/').split('/').collect();
    assert_eq!(
        segments,
        ["federation", "test", "social", "corp%2Bsocial", "callback"],
        "callback path segments: {redirect_uri}"
    );
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (status, body) = callback_via_router(&fixture.state, url.path(), &proof, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-social");

    server.abort();
}

#[tokio::test]
async fn social_callback_shared_alias_without_issuer_rejects_alias_path() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture =
        tx_test::fixture_with_social_alias(&["corp-social", "other-social"], "google", &base_url)
            .await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, "google", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;
    tx_test::assert_no_identity_effects(&fixture, "other-social").await;

    server.abort();
}

#[tokio::test]
async fn social_callback_shared_alias_without_issuer_completes_via_canonical_id_path() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_social_alias(
        &["corp-social", "other-social"],
        "other-social",
        &base_url,
    )
    .await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "other-social").await;

    let (status, body) =
        callback(&fixture.state, "other-social", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required"),
        "{body}"
    );

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "other-social").await;
    let (status, body) =
        callback_for_provider(&fixture.state, "other-social", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "other-social");
    let realm = RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "other-social", "user-123")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-social", "user-123")
            .await
            .unwrap()
            .is_none()
    );

    server.abort();
}

#[tokio::test]
async fn social_callback_shared_alias_equal_to_a_canonical_id_requires_issuer() {
    let (base_url, server) = tx_test::provider_stub().await;
    // Both providers use the selected provider's canonical id as their
    // alias, so the alias callback target is shared.
    let fixture = tx_test::fixture_with_social_alias_and_issuers(
        &["corp-social", "other-social"],
        "corp-social",
        &[
            "https://corp-social.example",
            "https://other-social.example",
        ],
        &base_url,
    )
    .await;
    let realm = RealmId("test".to_string());

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (status, body) = callback(&fixture.state, "corp-social", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required for this callback target"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;
    tx_test::assert_no_identity_effects(&fixture, "other-social").await;

    // A canonical path must not accept a proof selected by that shared
    // alias alone.
    let (alias_proof, alias_cookie) =
        tx_test::issue_transaction(&fixture.state, "test", "other-social").await;
    let (status, body) = callback_for_provider(
        &fixture.state,
        "corp-social",
        Some(&alias_proof),
        Some(&alias_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "social_provider_mismatch");
    tx_test::assert_no_identity_effects(&fixture, "other-social").await;

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        "corp-social",
        Some(&proof),
        Some(&cookie),
        Some("https://corp-social.example"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-social");
    assert_single_corp_login(&fixture, &realm).await;

    server.abort();
}

#[tokio::test]
async fn social_callback_accepts_alias_with_different_case() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_social_alias(&["corp-social"], "Google", &base_url).await;
    let realm = RealmId("test".to_string());

    for path in ["google", "GOOGLE"] {
        let (proof, cookie) =
            tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;
        let (status, body) = callback(&fixture.state, path, Some(&proof), Some(&cookie)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["provider"], "corp-social");
    }
    // Both paths link the same external subject to one local user.
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);

    server.abort();
}

#[tokio::test]
async fn social_callback_rejects_a_different_alias() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_social_alias(&["corp-social"], "Google", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = callback(&fixture.state, "github", Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_transaction");
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;

    server.abort();
}
