use super::*;

#[tokio::test]
async fn duplicate_json_members_never_send_or_redeem_a_magic_link() {
    let f = Fixture::new(|_| {}, true).await;
    let response = post_raw(
        &f.app,
        "/api/v1/test/auth/email-magic-link/send",
        None,
        r#"{"email":"Stored.Address@example.com","email":"attacker@example.com"}"#,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(body(response).await.contains("duplicate JSON member name"));
    assert!(f.delivery.requests.lock().unwrap().is_empty());

    let (cookie, credential, _) = f.issue(None).await;
    let token = credential["token"].as_str().unwrap();
    let wrong = if token == "invalid-token" {
        "another-invalid-token"
    } else {
        "invalid-token"
    };
    let duplicate = format!(
        r#"{{"challenge_id":{},"token":"{}","token":"{}"}}"#,
        serde_json::to_string(credential["challenge_id"].as_str().unwrap()).unwrap(),
        wrong,
        token
    );
    let response = post_raw(
        &f.app,
        "/api/v1/test/auth/email-magic-link/verify",
        Some(&cookie),
        &duplicate,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body(response).await,
        r#"{"status":"authentication_failed"}"#
    );
    let stored = row(&*f.state.repo, &credential).await;
    assert!(stored.consumed_at_epoch_seconds.is_none());
    assert_eq!(stored.attempt_count, 0);
    assert!(
        f.state
            .repo
            .list_sessions("test", None)
            .await
            .unwrap()
            .is_empty()
    );
}
