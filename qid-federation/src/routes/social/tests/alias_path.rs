use super::*;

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
