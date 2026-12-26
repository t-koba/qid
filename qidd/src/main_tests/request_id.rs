use super::*;

#[tokio::test]
async fn request_id_is_echoed_on_early_rejection() {
    use qid_crypto::LocalSigner;
    use tower::ServiceExt;

    let config = minimal_config();
    let (_state_dir, repo) = test_repo("request-id-early-rejection").await;
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state: AppState = Arc::new(
        SharedState::new(config.clone(), repo, signer, json!({})).expect("state should initialize"),
    );
    let app = with_http_middleware(
        Router::<AppState>::new().route("/health", axum::routing::get(|| async { "ok" })),
        &config,
        state,
    );

    let request = axum::http::Request::builder()
        .method("GET")
        .uri("/health")
        .header("early-data", "1")
        .header("x-request-id", "req+daemon/reject")
        .body(axum::body::Body::empty())
        .expect("request");
    let response = app.oneshot(request).await.expect("response");

    assert_eq!(response.status(), axum::http::StatusCode::TOO_EARLY);
    assert_eq!(
        response
            .headers()
            .get("early-data")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        response
            .headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok()),
        Some("req+daemon/reject")
    );
}
