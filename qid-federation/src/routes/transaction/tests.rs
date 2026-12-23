use super::test_support::*;
use super::*;
use http_body_util::BodyExt;
use qid_storage::FileRepository;

#[tokio::test]
async fn transaction_start_route_issues_a_proof() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    let fixture = fixture("configured-provider", "oidc", "http://127.0.0.1:1").await;
    let app = super::super::federation_routes::<FileRepository>().with_state(fixture.state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .uri("/federation/test/transaction/start?provider=configured-provider")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("route response");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));
}

#[tokio::test]
async fn transaction_start_sets_browser_cookie_and_single_use_proof() {
    let fixture = fixture("configured-provider", "oidc", "http://127.0.0.1:1").await;
    let response = start_handler(&fixture.state, "test", "configured-provider").await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie_header = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .expect("cookie header");
    assert!(cookie_header.starts_with(&format!("{COOKIE_NAME}=")));
    assert!(cookie_header.contains("; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=300"));
    assert!(!cookie_header.to_ascii_lowercase().contains("domain="));
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&body).expect("json body");
    assert_eq!(body["expires_in"], 300);

    let (token, cookie) = issue_transaction(&fixture.state, "test", "configured-provider").await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().expect("cookie"));
    let mut duplicate = HeaderMap::new();
    duplicate.insert(
        header::COOKIE,
        format!("{cookie}; {cookie}")
            .parse()
            .expect("duplicate cookie"),
    );
    assert!(verify(&fixture.state, &duplicate, "test", Some(&token), None).is_err());
    let verified =
        verify(&fixture.state, &headers, "test", Some(&token), None).expect("first use succeeds");
    assert_eq!(verified.provider, "configured-provider");
    assert!(verify(&fixture.state, &headers, "test", Some(&token), None).is_err());
}

#[tokio::test]
async fn transaction_verify_matches_social_alias_ignoring_ascii_case() {
    let fixture = fixture_with_social_alias(&["corp-social"], "Google", "http://127.0.0.1:1").await;

    for expected in ["google", "GOOGLE"] {
        let (token, cookie) = issue_transaction(&fixture.state, "test", "corp-social").await;
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, cookie.parse().expect("cookie"));
        let verified = verify(
            &fixture.state,
            &headers,
            "test",
            Some(&token),
            Some(expected),
        )
        .expect("configured alias matches regardless of case");
        assert_eq!(verified.provider, "corp-social");
        assert!(
            verify(
                &fixture.state,
                &headers,
                "test",
                Some(&token),
                Some(expected)
            )
            .is_err(),
            "proof must remain single use"
        );
    }
}

#[tokio::test]
async fn transaction_verify_rejects_a_different_social_alias() {
    let fixture = fixture_with_social_alias(&["corp-social"], "Google", "http://127.0.0.1:1").await;
    let (token, cookie) = issue_transaction(&fixture.state, "test", "corp-social").await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().expect("cookie"));

    let error = verify(
        &fixture.state,
        &headers,
        "test",
        Some(&token),
        Some("github"),
    )
    .expect_err("a different alias must fail");
    assert_eq!(error.0, "transaction provider mismatch");
    let error = verify(
        &fixture.state,
        &headers,
        "test",
        Some(&token),
        Some("CORP-SOCIAL"),
    )
    .expect_err("canonical provider ids stay exact");
    assert_eq!(error.0, "transaction provider mismatch");

    let verified = verify(
        &fixture.state,
        &headers,
        "test",
        Some(&token),
        Some("google"),
    )
    .expect("a mismatch does not spend the proof");
    assert_eq!(verified.provider, "corp-social");
    assert!(
        verify(
            &fixture.state,
            &headers,
            "test",
            Some(&token),
            Some("google")
        )
        .is_err()
    );
}
