use super::*;

#[tokio::test]
async fn duplicate_json_members_never_issue_or_redeem_sms_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let repo = Arc::new(
        FileRepository::new(dir.path().join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    let f = Fixture::new(repo, config()).await;

    let response = post_raw(
        &f.app,
        &path("test", "send"),
        None,
        r#"{"user_id":"alice","user_id":"bob"}"#,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    assert_eq!(body(response).await, "{\"status\":\"recovery_failed\"}");
    assert!(f.delivery.requests.lock().unwrap().is_empty());

    let (browser, credential) = f.issue().await;
    let original = f.record(&credential).await;
    let code = credential["code"].as_str().unwrap();
    let wrong_code = if code == "00000000" {
        "11111111"
    } else {
        "00000000"
    };
    let duplicate = format!(
        r#"{{"user_id":"alice","user_id":"bob","challenge_id":{},"code":"{}","code":"{}"}}"#,
        serde_json::to_string(&original.id).unwrap(),
        wrong_code,
        code
    );
    let response = post_raw(&f.app, &path("test", "redeem"), Some(&browser), &duplicate).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body(response).await, "{\"status\":\"recovery_failed\"}");
    assert_eq!(f.record(&credential).await, original);
    assert!(
        f.state
            .repo
            .list_sessions("test", None)
            .await
            .unwrap()
            .is_empty()
    );
}
