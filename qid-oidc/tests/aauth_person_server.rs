#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{state::SharedState, test_helpers};
use qid_storage::SqlRepository;
use std::sync::Arc;
use tower::ServiceExt;

async fn json_body(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

/// Owned temporary directory, removed on drop (declare it before the
/// router so the router and its pools drop first).
struct TestDirectory(std::path::PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("qid_aauth_{}", ulid::Ulid::new()));
        std::fs::create_dir(&path).expect("create isolated AAuth test directory");
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn setup(
    config: qid_core::config::QidConfig,
    jwks: serde_json::Value,
) -> (TestDirectory, Router) {
    // One file-backed sqlite database per test: `:memory:` pools do not share
    // tables across connections, so migrations plus backfills would fail.
    let directory = TestDirectory::new();
    let path = directory.0.join("aauth.db");
    let url = format!("sqlite:{}", path.display());
    let repo = Arc::new(
        SqlRepository::connect(&url)
            .await
            .expect("connect sqlite fixture"),
    );
    repo.migrate().await.expect("migrate sqlite fixture");
    let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-tests",
    ));
    let state = Arc::new(SharedState::new(config, repo, signer, jwks).expect("shared state"));
    (directory, qid_oidc::routes(&state.paths).with_state(state))
}

fn get(path: &str, host: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method(Method::GET).uri(path);
    if let Some(host) = host {
        builder = builder.header("host", host);
    }
    builder.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn disabled_everywhere_returns_404() {
    let config = test_helpers::test_config();
    let (_directory, app) = setup(config, serde_json::json!({"keys": []})).await;
    for path in [
        qid_oidc::aauth::PERSON_SERVER_METADATA_PATH,
        qid_oidc::aauth::PERSON_SERVER_JWKS_PATH,
    ] {
        let response = app
            .clone()
            .oneshot(get(path, Some("ps.example.com")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "path {path}");
    }
}

#[tokio::test]
async fn wrong_host_and_main_host_return_404() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.aauth.person_server_issuer =
        Some("https://ps.example.com".to_string());
    let (_directory, app) = setup(config, serde_json::json!({"keys": []})).await;
    // Wrong host.
    let response = app
        .clone()
        .oneshot(get(
            qid_oidc::aauth::PERSON_SERVER_METADATA_PATH,
            Some("other.example.com"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    // Main public host must not serve Person Server metadata.
    let response = app
        .clone()
        .oneshot(get(
            qid_oidc::aauth::PERSON_SERVER_METADATA_PATH,
            Some("id.example.com"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    // JWKS on the wrong host is also closed.
    let response = app
        .oneshot(get(
            qid_oidc::aauth::PERSON_SERVER_JWKS_PATH,
            Some("other.example.com"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn correct_host_serves_exact_metadata_and_jwks() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.aauth.person_server_issuer =
        Some("https://ps.example.com".to_string());
    let jwks = serde_json::json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "ps-key-1"}]});
    let (_directory, app) = setup(config, jwks.clone()).await;

    let response = app
        .clone()
        .oneshot(get(
            qid_oidc::aauth::PERSON_SERVER_METADATA_PATH,
            Some("ps.example.com"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let metadata = json_body(response).await;
    assert_eq!(metadata["issuer"], "https://ps.example.com");
    assert_eq!(
        metadata["jwks_uri"],
        "https://ps.example.com/.well-known/jwks.json"
    );
    // Minimal direct profile: no authorization/token endpoints advertised.
    assert!(metadata.get("authorization_endpoint").is_none());
    assert!(metadata.get("token_endpoint").is_none());

    // Host matching is case-insensitive.
    let response = app
        .clone()
        .oneshot(get(
            qid_oidc::aauth::PERSON_SERVER_METADATA_PATH,
            Some("PS.EXAMPLE.COM"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = app
        .clone()
        .oneshot(get(
            qid_oidc::aauth::PERSON_SERVER_JWKS_PATH,
            Some("ps.example.com"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let served = json_body(response).await;
    assert_eq!(served, jwks);
    assert_eq!(served["keys"][0]["kid"], "ps-key-1");
}
