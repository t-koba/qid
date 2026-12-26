use super::*;

#[tokio::test]
async fn wrong_browser_cannot_exhaust_a_valid_link() {
    let f = Fixture::new(|_| {}, true).await;
    let (cookie, credential, _) = f.issue(None).await;
    let original = row(&*f.state.repo, &credential).await;
    let wrong_cookie = format!("{BINDING_COOKIE}={}", random_secret());
    let malformed_cookie = format!("{BINDING_COOKIE}=malformed");
    for _ in 0..=f.state.plan.realms[0].email_magic_link.max_attempts {
        for binding in [
            None,
            Some(wrong_cookie.as_str()),
            Some(malformed_cookie.as_str()),
        ] {
            reject(&f.app, "test", binding, credential.clone()).await;
            assert_eq!(row(&*f.state.repo, &credential).await, original);
        }
    }
    let response = post(
        &f.app,
        &f.state
            .paths
            .auth_email_magic_link_verify
            .replace(":realm", "test"),
        Some(&cookie),
        credential.clone(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().contains_key(header::SET_COOKIE));
    let consumed = row(&*f.state.repo, &credential).await;
    assert_eq!(consumed.attempt_count, 1);
    assert!(consumed.consumed_at_epoch_seconds.is_some());
    reject(&f.app, "test", Some(&cookie), credential.clone()).await;
    assert_eq!(row(&*f.state.repo, &credential).await, consumed);
}

#[tokio::test]
async fn bindings_invalid_tokens_and_attempt_cap_fail_uniformly_without_sessions() {
    let f = Fixture::new(
        |c| {
            let mut other = c.realms[0].clone();
            other.id = "other".into();
            other.issuer = "https://id.example.com/other".into();
            c.realms.push(other);
        },
        true,
    )
    .await;
    let (cookie, credential, _) = f.issue(None).await;
    for malformed in [
        json!({}),
        json!({"challenge_id":credential["challenge_id"]}),
        json!({"challenge_id":credential["challenge_id"],"token":credential["token"],"extra":"ignored"}),
        json!({"challenge_id":"bad","token":"bad"}),
    ] {
        reject(&f.app, "test", Some(&cookie), malformed).await;
    }
    let wrong_cookie = format!("{BINDING_COOKIE}={}", random_secret());
    reject(&f.app, "test", None, credential.clone()).await;
    reject(&f.app, "test", Some(&wrong_cookie), credential.clone()).await;
    let mut wrong_token = credential.clone();
    wrong_token["token"] = json!(random_secret());
    reject(&f.app, "test", Some(&cookie), wrong_token.clone()).await;
    reject(
        &f.app,
        "test",
        Some(&cookie),
        json!({"challenge_id":random_secret(),"token":random_secret()}),
    )
    .await;
    reject(&f.app, "other", Some(&cookie), credential.clone()).await;
    assert_eq!(row(&*f.state.repo, &credential).await.attempt_count, 1);
    // Malformed tokens with the correct binding also spend a persisted attempt.
    let mut malformed_token = credential.clone();
    malformed_token["token"] = json!("malformed");
    reject(&f.app, "test", Some(&cookie), malformed_token).await;
    assert_eq!(row(&*f.state.repo, &credential).await.attempt_count, 2);
    for _ in 0..3 {
        reject(&f.app, "test", Some(&cookie), wrong_token.clone()).await;
    }
    reject(&f.app, "test", Some(&cookie), credential.clone()).await;
    assert_eq!(row(&*f.state.repo, &credential).await.attempt_count, 5);
    assert!(
        f.state
            .repo
            .list_sessions("test", None)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn stale_unverified_expired_and_foreign_purpose_credentials_fail() {
    for case in ["stale", "unverified", "expired", "purpose"] {
        let f = Fixture::new(|_| {}, true).await;
        let (cookie, mut credential, _) = f.issue(None).await;
        if matches!(case, "stale" | "unverified") {
            let patch = if case == "stale" {
                qid_storage::UserPatch::mailbox(Some("changed@example.com".into()), Some(true))
            } else {
                qid_storage::UserPatch {
                    email_verified: Some(false),
                    ..Default::default()
                }
            };
            f.state
                .repo
                .update_user("test", "alice", patch)
                .await
                .unwrap();
        } else {
            let mut record = row(&*f.state.repo, &credential).await;
            record.id = random_secret();
            credential["challenge_id"] = json!(&record.id);
            if case == "expired" {
                record.created_at_epoch_seconds = now_seconds() - 20;
                record.expires_at_epoch_seconds = now_seconds() - 10;
            } else {
                record.purpose = "email_verification".into();
            }
            // Even an otherwise valid digest for the changed immutable identity is refused.
            record.code_hash = challenge_hash(
                &record,
                credential["token"].as_str().unwrap(),
                cookie.split_once('=').unwrap().1,
            );
            f.state
                .repo
                .store_ciam_verification_challenge(&record)
                .await
                .unwrap();
        }
        reject(&f.app, "test", Some(&cookie), credential).await;
        assert!(
            f.state
                .repo
                .list_sessions("test", None)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
