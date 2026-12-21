use super::*;
use crate::test_support::callback_headers;
use axum::{
    Router,
    extract::State as AxumState,
    http::{HeaderMap, HeaderValue, header},
    routing::{any, get, post},
};
use http_body_util::BodyExt;
use qid_core::tenant::RealmId;
use serde_json::Value;

use super::super::transaction::test_support as tx_test;

fn redirect_response(status: StatusCode, location: String) -> (StatusCode, HeaderMap) {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::LOCATION,
        HeaderValue::from_str(&location).expect("redirect location"),
    );
    (status, headers)
}

async fn record_redirect_target(
    AxumState(hits): AxumState<Arc<std::sync::atomic::AtomicUsize>>,
) -> axum::Json<Value> {
    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    axum::Json(serde_json::json!({
        "access_token": "redirected-token",
        "sub": "redirected-subject"
    }))
}

#[tokio::test]
async fn inbound_provider_requests_do_not_follow_credential_bearing_redirects() {
    let target_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("redirect target listener");
    let target_address = target_listener
        .local_addr()
        .expect("redirect target address");
    let target_app = Router::new()
        .route("/capture", any(record_redirect_target))
        .with_state(Arc::clone(&target_hits));
    let target_task = tokio::spawn(async move {
        let _ = axum::serve(target_listener, target_app).await;
    });
    let target_url = format!("http://{target_address}/capture");

    let token_location = target_url.clone();
    let userinfo_location = target_url;
    let app = Router::new()
        .route(
            "/token",
            post(move || {
                let location = token_location.clone();
                async move { redirect_response(StatusCode::TEMPORARY_REDIRECT, location) }
            }),
        )
        .route(
            "/userinfo",
            get(move || async move {
                redirect_response(StatusCode::PERMANENT_REDIRECT, userinfo_location)
            }),
        );
    let provider_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("provider listener");
    let provider_address = provider_listener.local_addr().expect("provider address");
    let provider_task = tokio::spawn(async move {
        let _ = axum::serve(provider_listener, app).await;
    });
    let provider_url = format!("http://{provider_address}");

    assert!(
        exchange_code_for_tokens(
            &format!("{provider_url}/token"),
            "client-id",
            "client-secret",
            "authorization-code",
            "http://qid.test/callback",
            1_048_576,
        )
        .await
        .is_err(),
        "a token endpoint 307 must fail instead of forwarding its request body"
    );
    assert!(
        fetch_userinfo(
            &format!("{provider_url}/userinfo"),
            "access-token",
            1_048_576
        )
        .await
        .is_err(),
        "a UserInfo 308 must fail instead of forwarding its bearer token"
    );

    provider_task.abort();
    target_task.abort();
    assert_eq!(
        target_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "redirect target must never receive a code-exchange body or bearer token"
    );
}

async fn oversized_json_stub(
    path: &str,
    padding_len: usize,
) -> (String, tokio::task::JoinHandle<()>) {
    let body = serde_json::json!({
        "access_token": "stub-access-token",
        "sub": "user-123",
        "padding": "p".repeat(padding_len),
    });
    let route = path.to_string();
    let app = if route == "/token" {
        Router::new().route(
            "/token",
            post(move || {
                let body = body.clone();
                async move { axum::Json(body) }
            }),
        )
    } else {
        Router::new().route(
            "/userinfo",
            get(move || {
                let body = body.clone();
                async move { axum::Json(body) }
            }),
        )
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("oversized stub listener");
    let address = listener.local_addr().expect("oversized stub address");
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), task)
}

/// Small raw loopback server that answers with a `Transfer-Encoding:
/// chunked` body and no `Content-Length`, so the bound can only be
/// enforced while streaming `chunk`s.
async fn chunked_stub(chunks: Vec<Vec<u8>>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("chunked stub listener");
    let address = listener.local_addr().expect("chunked stub address");
    let task = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut request = vec![0u8; 8192];
        let _ = socket.read(&mut request).await;
        let _ = socket
            .write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
            )
            .await;
        for chunk in chunks {
            let header = format!("{:X}\r\n", chunk.len());
            let _ = socket.write_all(header.as_bytes()).await;
            let _ = socket.write_all(&chunk).await;
            let _ = socket.write_all(b"\r\n").await;
        }
        let _ = socket.write_all(b"0\r\n\r\n").await;
    });
    (format!("http://{address}"), task)
}

#[tokio::test]
async fn provider_token_response_over_bound_fails_before_parsing() {
    let (base_url, server) = oversized_json_stub("/token", 512).await;
    let error = exchange_code_for_tokens(
        &format!("{base_url}/token"),
        "client-id",
        "client-secret",
        "authorization-code",
        "http://qid.test/callback",
        64,
    )
    .await
    .expect_err("an oversized token body must fail");
    assert!(
        error.to_string().contains("exceeds 64 bytes"),
        "oversize must report its bound: {error}"
    );
    server.abort();
}

#[tokio::test]
async fn provider_userinfo_response_over_bound_fails_before_parsing() {
    let (base_url, server) = oversized_json_stub("/userinfo", 512).await;
    let error = fetch_userinfo(&format!("{base_url}/userinfo"), "access-token", 64)
        .await
        .expect_err("an oversized UserInfo body must fail");
    assert!(
        error.to_string().contains("exceeds 64 bytes"),
        "oversize must report its bound: {error}"
    );
    server.abort();
}

#[tokio::test]
async fn provider_chunked_token_response_over_bound_fails_while_streaming() {
    let prefix = br#"{"access_token":"#.to_vec();
    let filler = vec![b'p'; 48];
    let suffix = br#"","sub":"user-123"}"#.to_vec();
    let (base_url, server) = chunked_stub(vec![prefix, filler, suffix]).await;
    let error = exchange_code_for_tokens(
        &format!("{base_url}/token"),
        "client-id",
        "client-secret",
        "authorization-code",
        "http://qid.test/callback",
        64,
    )
    .await
    .expect_err("a chunked token body over the bound must fail while streaming");
    assert!(
        error.to_string().contains("exceeds 64 bytes"),
        "streamed oversize must report its bound: {error}"
    );
    server.abort();
}

#[tokio::test]
async fn provider_chunked_userinfo_response_over_bound_fails_while_streaming() {
    let prefix = br#"{"sub":"#.to_vec();
    let filler = vec![b'u'; 48];
    let suffix = br#""}"#.to_vec();
    let (base_url, server) = chunked_stub(vec![prefix, filler, suffix]).await;
    let error = fetch_userinfo(&format!("{base_url}/userinfo"), "access-token", 16)
        .await
        .expect_err("a chunked UserInfo body over the bound must fail while streaming");
    assert!(
        error.to_string().contains("exceeds 16 bytes"),
        "streamed oversize must report its bound: {error}"
    );
    server.abort();
}

#[tokio::test]
async fn oidc_callback_rejects_oversized_token_response_before_identity_effects() {
    let (base_url, server) = tx_test::provider_stub().await;
    let mut fixture = tx_test::fixture("corp-oidc", "oidc", &base_url).await;
    Arc::get_mut(&mut fixture.state)
        .expect("fixture state is unique")
        .config
        .realms[0]
        .protocols
        .federation
        .provider_response_max_bytes = 1;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "token_exchange_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    server.abort();
}

/// Retarget shared fixtures at specific inbound provider kinds without
/// changing the fixture factory used by other route tests.
fn set_provider_kinds(fixture: &mut tx_test::Fixture, kinds: &[&str]) {
    let state = Arc::get_mut(&mut fixture.state).expect("fixture state is unique");
    let providers = &mut state.config.realms[0]
        .protocols
        .federation
        .inbound_providers;
    assert_eq!(providers.len(), kinds.len());
    for (provider, kind) in providers.iter_mut().zip(kinds) {
        provider.kind = (*kind).to_string();
    }
}

async fn callback(
    state: &Arc<SharedState<qid_storage::FileRepository>>,
    proof: Option<&str>,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    callback_with_iss(state, proof, cookie, None).await
}

async fn callback_with_iss(
    state: &Arc<SharedState<qid_storage::FileRepository>>,
    proof: Option<&str>,
    cookie: Option<&str>,
    issuer: Option<&str>,
) -> (StatusCode, Value) {
    let response = oidc_inbound_callback(
        State(state.clone()),
        Path("test".to_string()),
        Query(OidcCallbackQuery {
            code: "provider-code".to_string(),
            state: proof.map(str::to_string),
            iss: issuer.map(str::to_string),
        }),
        callback_headers(cookie),
    )
    .await;
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

/// Drive the registered route so the new callback path is covered too.
async fn routed_callback(
    state: &Arc<SharedState<qid_storage::FileRepository>>,
    path: &str,
    proof: Option<&str>,
    cookie: Option<&str>,
    issuer: Option<&str>,
) -> (StatusCode, Value) {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    let mut uri = format!("/federation/test{path}?code=provider-code");
    if let Some(proof) = proof {
        uri.push_str(&format!("&state={}", urlencoding::encode(proof)));
    }
    if let Some(issuer) = issuer {
        uri.push_str(&format!("&iss={}", urlencoding::encode(issuer)));
    }
    let mut request = Request::builder().uri(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let app =
        super::super::federation_routes::<qid_storage::FileRepository>().with_state(state.clone());
    let response = app
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("route response");
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn oidc_callback_completes_with_a_valid_transaction_and_spends_it() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture("corp-oidc", "oidc", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = callback(&fixture.state, Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "linked");
    assert_eq!(body["provider"], "corp-oidc");

    let realm = RealmId("test".to_string());
    let users = fixture.repo.list_users(&realm).await.unwrap();
    assert_eq!(users.len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", "user-123")
            .await
            .unwrap()
            .is_some()
    );
    let audit = fixture
        .repo
        .list_audit_events(Some(&realm), 100)
        .await
        .unwrap();
    assert_eq!(audit.len(), 2);

    let (status, body) = callback(&fixture.state, Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_transaction");
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert_eq!(
        fixture
            .repo
            .list_audit_events(Some(&realm), 100)
            .await
            .unwrap()
            .len(),
        2
    );

    server.abort();
}

#[tokio::test]
async fn oidc_callback_rejects_proof_failures_before_identity_effects() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture =
        tx_test::fixture_with_providers(&["corp-oidc", "other-oidc"], "oidc", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (other_proof, other_cookie) =
        tx_test::issue_transaction(&fixture.state, "test", "other-oidc").await;

    struct ProofCase<'a> {
        proof: Option<&'a str>,
        cookie: Option<&'a str>,
        issuer: Option<&'a str>,
        expected_error: &'a str,
    }
    let cases = [
        ProofCase {
            proof: None,
            cookie: Some(&cookie),
            issuer: None,
            expected_error: "invalid_transaction",
        },
        ProofCase {
            proof: Some(""),
            cookie: Some(&cookie),
            issuer: None,
            expected_error: "invalid_transaction",
        },
        ProofCase {
            proof: Some(&proof),
            cookie: None,
            issuer: None,
            expected_error: "invalid_transaction",
        },
        ProofCase {
            proof: Some(&proof),
            cookie: Some("__Host-qid-federation-tx=foreign-secret"),
            issuer: None,
            expected_error: "invalid_transaction",
        },
        // A valid proof for another configured provider selects that provider,
        // whose missing client configuration stops the exchange before writes.
        ProofCase {
            proof: Some(&other_proof),
            cookie: Some(&other_cookie),
            issuer: Some("https://provider.example.com"),
            expected_error: "client_id_not_configured",
        },
    ];
    for case in cases {
        let (status, body) =
            callback_with_iss(&fixture.state, case.proof, case.cookie, case.issuer).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], case.expected_error);
    }
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
    tx_test::assert_no_identity_effects(&fixture, "other-oidc").await;

    server.abort();
}

#[tokio::test]
async fn oidc_callback_rejects_issuer_mismatch_before_identity_effects() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture("corp-oidc", "oidc", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = callback_with_iss(
        &fixture.state,
        Some(&proof),
        Some(&cookie),
        Some("https://other.example"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer mismatch"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    // A fresh proof with the exact configured issuer still completes.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        Some(&proof),
        Some(&cookie),
        Some("https://provider.example.com"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-oidc");

    server.abort();
}

#[tokio::test]
async fn oidc_callback_requires_iss_for_provider_advertising_rfc9207() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_issuer_support("corp-oidc", "oidc", &base_url, true).await;

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = callback_with_iss(&fixture.state, Some(&proof), Some(&cookie), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required by provider configuration"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        Some(&proof),
        Some(&cookie),
        Some("https://provider.example.com"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-oidc");
    let realm = RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", "user-123")
            .await
            .unwrap()
            .is_some()
    );

    server.abort();
}

#[tokio::test]
async fn oidc_callback_requires_matching_issuer_for_a_shared_target() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_issuers(
        &["corp-oidc", "other-oidc"],
        &["https://corp.example", "https://other.example"],
        "oidc",
        &base_url,
    )
    .await;

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = callback(&fixture.state, Some(&proof), Some(&cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
    tx_test::assert_no_identity_effects(&fixture, "other-oidc").await;

    // Another provider's issuer is not accepted for the selected provider.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        Some(&proof),
        Some(&cookie),
        Some("https://other.example"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer mismatch"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    // The selected provider's issuer binds correctly and completes.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = callback_with_iss(
        &fixture.state,
        Some(&proof),
        Some(&cookie),
        Some("https://corp.example"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-oidc");

    server.abort();
}

#[tokio::test]
async fn oidc_callback_shared_target_without_issuer_is_rejected_before_exchange() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_issuers(
        &["corp-oidc", "other-oidc"],
        &["https://corp.example", "https://other.example"],
        "oidc",
        &base_url,
    )
    .await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
    tx_test::assert_no_identity_effects(&fixture, "other-oidc").await;

    server.abort();
}

#[tokio::test]
async fn oidc_callback_provider_path_without_issuer_completes_for_selected_provider() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_issuers(
        &["corp-oidc", "other-oidc"],
        &["https://corp.example", "https://other.example"],
        "oidc",
        &base_url,
    )
    .await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/corp-oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "linked");
    assert_eq!(body["provider"], "corp-oidc");

    let realm = qid_core::tenant::RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", "user-123")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "other-oidc", "user-123")
            .await
            .unwrap()
            .is_none()
    );

    server.abort();
}

#[tokio::test]
async fn oidc_callback_provider_path_for_another_provider_rejects_before_exchange() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture_with_issuers(
        &["corp-oidc", "other-oidc"],
        &["https://corp.example", "https://other.example"],
        "oidc",
        &base_url,
    )
    .await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/other-oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "provider_mismatch");
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
    tx_test::assert_no_identity_effects(&fixture, "other-oidc").await;

    // A matching path still requires an exact issuer when one is supplied.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/corp-oidc/callback",
        Some(&proof),
        Some(&cookie),
        Some("https://other.example"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer mismatch"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    server.abort();
}

#[tokio::test]
async fn oidc_callback_mixed_oidc_kinds_requires_issuer_on_shared_target() {
    let (base_url, server) = tx_test::provider_stub().await;
    let mut fixture = tx_test::fixture_with_issuers(
        &["corp-entra", "corp-oidc"],
        &["https://entra.example", "https://corp.example"],
        "oidc",
        &base_url,
    )
    .await;
    set_provider_kinds(&mut fixture, &["entra_id", "oidc"]);

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-entra").await;
    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorization response issuer required"),
        "{body}"
    );
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
    tx_test::assert_no_identity_effects(&fixture, "corp-entra").await;

    // A matching issuer still binds the entra_id provider on the shared path.
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-entra").await;
    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        Some("https://entra.example"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], "corp-entra");

    server.abort();
}

#[tokio::test]
async fn oidc_callback_provider_path_without_issuer_completes_for_entra_id_provider() {
    let (base_url, server) = tx_test::provider_stub().await;
    let mut fixture = tx_test::fixture_with_issuers(
        &["corp-entra", "corp-oidc"],
        &["https://entra.example", "https://corp.example"],
        "oidc",
        &base_url,
    )
    .await;
    set_provider_kinds(&mut fixture, &["entra_id", "oidc"]);

    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-entra").await;
    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/corp-entra/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "linked");
    assert_eq!(body["provider"], "corp-entra");
    assert_eq!(body["provider_kind"], "entra_id");

    let realm = RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-entra", "user-123")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", "user-123")
            .await
            .unwrap()
            .is_none()
    );

    server.abort();
}

#[tokio::test]
async fn oidc_callback_provider_path_redirect_uri_survives_url_parsing() {
    // An accepted id that needs percent-encoding must still produce a
    // callback URL that parses back to the exact provider path.
    const PROVIDER_ID: &str = "corp+oidc";
    assert!(qid_core::config::is_stable_provider_id(PROVIDER_ID));

    let (base_url, redirect_uri, server) = tx_test::recording_provider_stub().await;
    let fixture = tx_test::fixture(PROVIDER_ID, "oidc", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", PROVIDER_ID).await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/corp%2Boidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["provider"], PROVIDER_ID);

    let redirect_uri = redirect_uri
        .lock()
        .expect("redirect mutex")
        .clone()
        .expect("callback posts redirect_uri to the token endpoint");
    let url = url::Url::parse(&redirect_uri).expect("absolute redirect_uri");
    assert_eq!(
        url.path(),
        "/federation/test/oidc/corp%2Boidc/callback",
        "callback path: {redirect_uri}"
    );

    server.abort();
}

#[tokio::test]
async fn oidc_callback_rejects_social_provider_selection_before_exchange() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture("corp-social", "social", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "provider_kind_mismatch");
    tx_test::assert_no_identity_effects(&fixture, "corp-social").await;

    server.abort();
}

#[tokio::test]
async fn non_string_id_token_fails_instead_of_falling_back_to_userinfo() {
    let (base_url, server) = tx_test::provider_stub().await;
    let fixture = tx_test::fixture("corp-oidc", "oidc", &base_url).await;
    let provider = providers_from_config(
        &fixture.state.config.realms[0]
            .protocols
            .federation
            .inbound_providers,
    )
    .into_iter()
    .next()
    .expect("configured test provider");
    let result = resolve_claims_from_token_response(
        &fixture.state,
        "test",
        &provider,
        &serde_json::json!({"id_token": null, "access_token": "stub-access-token"}),
        &fixture.state.config.realms[0]
            .protocols
            .federation
            .jwks_fetch,
        fixture.state.config.realms[0]
            .protocols
            .federation
            .provider_response_max_bytes,
    )
    .await;
    assert!(
        matches!(result, Err(ResolveClaimsError::Verification(_))),
        "a malformed ID token must not fall back to the available userinfo endpoint"
    );
    server.abort();
}

#[tokio::test]
async fn oidc_callback_verifies_loopback_id_token_and_links_subject() {
    let (base_url, jwks, server) =
        tx_test::id_token_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let fixture = tx_test::fixture_with_jwks("corp-oidc", "oidc", &base_url, jwks).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "linked");
    assert_eq!(body["provider"], "corp-oidc");
    let local_user_id = body["local_user_id"]
        .as_str()
        .expect("linked response carries a local user id");
    assert!(!local_user_id.is_empty());

    let realm = RealmId("test".to_string());
    let users = fixture.repo.list_users(&realm).await.unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].id, local_user_id);
    let link = fixture
        .repo
        .get_ciam_identity_link_by_external_subject(
            &realm,
            "corp-oidc",
            tx_test::LOOPBACK_ID_TOKEN_SUB,
        )
        .await
        .unwrap()
        .expect("valid ID token links the expected subject");
    assert_eq!(link.user_id, local_user_id);
    let audit = fixture
        .repo
        .list_audit_events(Some(&realm), 100)
        .await
        .unwrap();
    assert_eq!(audit.len(), 2);

    server.abort();
}

#[tokio::test]
async fn oidc_callback_verifies_remote_jwks_without_inline_jwks() {
    let (base_url, server) =
        tx_test::remote_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
    assert!(
        fixture.state.config.realms[0]
            .protocols
            .federation
            .inbound_providers[0]
            .jwks
            .is_none(),
        "remote path must run without inline JWKS"
    );
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "linked");
    assert_eq!(body["provider"], "corp-oidc");
    let realm = RealmId("test".to_string());
    assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
    assert!(
        fixture
            .repo
            .get_ciam_identity_link_by_external_subject(
                &realm,
                "corp-oidc",
                tx_test::LOOPBACK_ID_TOKEN_SUB
            )
            .await
            .unwrap()
            .is_some(),
        "valid remote JWKS links the expected subject"
    );

    // The fetched set is cached under the realm/provider key with a
    // digest binding to the configured jwks_uri.
    let key = crate::jwks::jwks_cache_key("test", "corp-oidc");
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
async fn oidc_callback_rejects_remote_unknown_kid_before_identity_effects() {
    let (base_url, server) = tx_test::remote_jwks_provider_stub("unknown-kid").await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    server.abort();
}

#[tokio::test]
async fn oidc_callback_rejects_malformed_remote_jwks_before_identity_effects() {
    let (base_url, server) =
        tx_test::malformed_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    server.abort();
}

#[tokio::test]
async fn oidc_callback_rejects_oversized_remote_jwks_before_identity_effects() {
    let (base_url, server) =
        tx_test::remote_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let mut fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
    Arc::get_mut(&mut fixture.state)
        .expect("fixture state is unique")
        .config
        .realms[0]
        .protocols
        .federation
        .jwks_fetch
        .max_response_bytes = 1;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    server.abort();
}

#[tokio::test]
async fn oidc_callback_does_not_follow_remote_jwks_redirects() {
    let (base_url, server) =
        tx_test::remote_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let mut fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
    Arc::get_mut(&mut fixture.state)
        .expect("fixture state is unique")
        .config
        .realms[0]
        .protocols
        .federation
        .inbound_providers[0]
        .jwks_uri = Some(format!("{base_url}/redirect-jwks"));
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    server.abort();
}

#[tokio::test]
async fn oidc_callback_rejects_failing_remote_jwks_before_identity_effects() {
    let (base_url, server) =
        tx_test::failing_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    server.abort();
}

#[tokio::test]
async fn oidc_callback_does_not_cache_remote_jwks_when_ttl_is_zero() {
    let (base_url, server) =
        tx_test::remote_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
    let mut fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
    let state = Arc::get_mut(&mut fixture.state).expect("fixture state is unique");
    state.config.realms[0]
        .protocols
        .federation
        .jwks_fetch
        .cache_ttl_seconds = 0;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let key = crate::jwks::jwks_cache_key("test", "corp-oidc");
    assert!(
        fixture.state.shared_cache.get(&key).is_none(),
        "zero TTL must not populate the shared cache"
    );

    server.abort();
}

#[tokio::test]
async fn oidc_callback_rejects_bad_kid_id_token_before_identity_effects() {
    let (base_url, jwks, server) = tx_test::id_token_provider_stub("unknown-kid").await;
    let fixture = tx_test::fixture_with_jwks("corp-oidc", "oidc", &base_url, jwks).await;
    let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

    let (status, body) = routed_callback(
        &fixture.state,
        "/oidc/callback",
        Some(&proof),
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(body["error"], "id_token_verification_failed");
    tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

    server.abort();
}

#[test]
fn oidc_subject_extraction_rejects_missing_non_string_and_empty_subjects() {
    for (name, source) in [
        (
            "missing",
            serde_json::json!({"iss": "https://provider.example.com"}),
        ),
        ("non-string", serde_json::json!({"sub": 123})),
        ("empty", serde_json::json!({"sub": ""})),
    ] {
        let err = extract_oidc_subject(&source, "ID token").unwrap_err();
        assert!(
            err.message().contains("subject (sub)"),
            "{name} subject must fail closed"
        );
    }
}

#[test]
fn oidc_subject_extraction_accepts_valid_subject() {
    let claims = serde_json::json!({"sub": "user-123"});
    assert_eq!(
        extract_oidc_subject(&claims, "ID token").unwrap(),
        "user-123"
    );
}

#[test]
fn remote_oidc_response_rejects_duplicate_members() {
    for body in [
        br#"{"access_token":"first","access_token":"second"}"#.as_slice(),
        br#"{"sub":"user","nested":{"role":"user","role":"admin"}}"#.as_slice(),
    ] {
        let err = parse_response_body(body).expect_err("duplicate members must fail closed");
        assert!(
            err.contains("duplicate JSON member name"),
            "unexpected error: {err}"
        );
    }
    let value =
        parse_response_body(br#"{"access_token":"valid"}"#).expect("valid response must parse");
    assert_eq!(value["access_token"], "valid");
}
