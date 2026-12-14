#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Signed-ingress DCR body budget: `server.max_dcr_request_bytes` bounds the
//! first content-digest read+hash, not just route extraction.

use axum::{
    body::Body,
    http::{HeaderValue, Method, Request, StatusCode},
};
use base64::Engine;
use qid_core::{state::SharedState, tenant::RealmId, test_helpers};
use qid_crypto::LocalSigner;
use qid_http::middleware::{
    HttpMessageSignatureConfig, HttpMessageSignatureRouteBodyLimit, http_message_signatures_layer,
};
use qid_storage::{FileRepository, prelude::*};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tower::ServiceExt;

const SIGNING_SECRET: &[u8] = b"test-secret-32-bytes-long-for-hmac";
const MAX_DCR_REQUEST_BYTES: usize = 1024;

/// Sign a test request the way production edge clients do:
/// `content-digest` over the raw bytes plus an HMAC-SHA256 signature
/// covering `@method`, `@path` and `content-digest`.
fn sign_request(req: &mut Request<Body>, body: &[u8]) {
    use hmac::{Hmac, Mac};

    let digest = Sha256::digest(body);
    let content_digest = format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(digest)
    );
    req.headers_mut().insert(
        "content-digest",
        HeaderValue::from_str(&content_digest).unwrap(),
    );
    let created = qid_core::util::now_seconds();
    let components = "\"@method\" \"@path\" \"content-digest\"";
    let input = format!("sig1=({components});alg=\"hmac-sha256\";created={created}");
    let base = format!(
        "\"@method\": {}\n\"@path\": {}\n\"content-digest\": {content_digest}\n\"@signature-params\": ({components});alg=\"hmac-sha256\";created={created}",
        req.method(),
        req.uri().path(),
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(SIGNING_SECRET).unwrap();
    mac.update(base.as_bytes());
    // The colon-wrapped byte-sequence form decodes as standard base64.
    let signature = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    req.headers_mut()
        .insert("signature-input", HeaderValue::from_str(&input).unwrap());
    req.headers_mut().insert(
        "signature",
        HeaderValue::from_str(&format!("sig1=:{signature}:")).unwrap(),
    );
}

async fn setup() -> (
    axum::Router,
    Arc<SharedState<FileRepository>>,
    Arc<FileRepository>,
    tempfile_guard::Guard,
) {
    let mut config = test_helpers::test_config();
    config.server.max_dcr_request_bytes = MAX_DCR_REQUEST_BYTES;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let dir = std::env::temp_dir().join(format!("qid_signed_dcr_{}.json", ulid::Ulid::new()));
    let repo = Arc::new(FileRepository::new(dir.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    RealmRepository::create_realm(
        repo.as_ref(),
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(
        SharedState::new(
            config,
            repo.clone(),
            signer,
            serde_json::json!({ "keys": [] }),
        )
        .unwrap(),
    );
    // Mirror `qidd` wiring: DCR route budgets feed the signed-ingress layer.
    let paths = state.paths.clone();
    let sig_config = HttpMessageSignatureConfig {
        shared_secret: SIGNING_SECRET.to_vec(),
        require_content_digest: true,
        max_body_bytes: qid_core::config::CONTENT_DIGEST_MAX_BODY_BYTES,
        route_max_body_bytes: vec![
            HttpMessageSignatureRouteBodyLimit {
                path_template: paths.dynamic_client_registration.clone(),
                max_body_bytes: MAX_DCR_REQUEST_BYTES,
            },
            HttpMessageSignatureRouteBodyLimit {
                path_template: paths.dynamic_client_registration_management.clone(),
                max_body_bytes: MAX_DCR_REQUEST_BYTES,
            },
        ],
        ..HttpMessageSignatureConfig::default()
    };
    let app = qid_oauth::signed_routes::<FileRepository>(&paths, MAX_DCR_REQUEST_BYTES)
        .route_layer(axum::middleware::from_fn_with_state(
            sig_config,
            http_message_signatures_layer,
        ))
        .with_state(state.clone());
    let guard = tempfile_guard::Guard(dir);
    (app, state, repo, guard)
}

/// Remove the file repository when the test finishes.
mod tempfile_guard {
    pub struct Guard(pub std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

fn post(path: &str, body: Vec<u8>) -> Request<Body> {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("content-type", "application/json")
        .header("content-length", body.len().to_string())
        .body(Body::from(body.clone()))
        .unwrap();
    sign_request(&mut req, &body);
    req
}

#[tokio::test]
async fn signed_dcr_registration_over_limit_returns_413_without_persisting() {
    let (app, _, repo, _guard) = setup().await;
    let path = test_helpers::test_config()
        .server
        .paths
        .dynamic_client_registration
        .clone();
    // Pad an ignored-but-declared field so the signed body exceeds the
    // 1024-byte operator limit while staying well under the 16 MiB cap.
    let pad = "a".repeat(MAX_DCR_REQUEST_BYTES + 512);
    let body = format!(
        r#"{{"redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none","jwks":{{"keys":[],"pad":"{pad}"}}}}"#
    );
    assert!(body.len() > MAX_DCR_REQUEST_BYTES);
    let response = app.oneshot(post(&path, body.into_bytes())).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        repo.list_clients(&RealmId::from("test"))
            .await
            .unwrap()
            .is_empty(),
        "an over-budget signed registration must not persist a client"
    );
}

#[tokio::test]
async fn signed_dcr_registration_within_limit_succeeds() {
    let (app, _, repo, _guard) = setup().await;
    let path = test_helpers::test_config()
        .server
        .paths
        .dynamic_client_registration
        .clone();
    let body = br#"{"client_id":"dcr-signed-ok","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#
        .to_vec();
    assert!(body.len() < MAX_DCR_REQUEST_BYTES);
    let response = app.oneshot(post(&path, body)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        repo.get_client_by_client_id(&RealmId::from("test"), "dcr-signed-ok")
            .await
            .unwrap()
            .is_some(),
        "a within-limit signed registration must persist the client"
    );
}
