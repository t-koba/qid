use super::*;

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
