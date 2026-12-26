use super::*;

#[tokio::test]
async fn postgres_delivery_challenge_contract() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!(
                "skipping PostgreSQL delivery challenge test: QID_TEST_POSTGRES_URL is unset"
            );
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    let suffix = ulid::Ulid::new();
    let realm = format!("delivery-{suffix}").into();
    let tenant = format!("tenant-{suffix}").into();
    repo.create_realm(
        &tenant,
        &realm,
        &format!("https://id.example.com/delivery/{suffix}"),
        None,
    )
    .await
    .unwrap();
    let user = User {
        id: format!("user-{suffix}"),
        realm_id: realm.as_str().to_owned(),
        email: Some(format!("delivery-{suffix}@example.com")),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await.unwrap();

    let challenge = |id: String| CiamVerificationChallengeRecord {
        id,
        realm_id: user.realm_id.clone(),
        user_id: user.id.clone(),
        channel: "email".into(),
        address: user.email.clone().unwrap(),
        purpose: "email_magic_link".into(),
        code_hash: format!("ml2:{}:{}", "a".repeat(64), "b".repeat(64)),
        attempt_count: 0,
        expires_at_epoch_seconds: now_seconds() + 600,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: now_seconds(),
    };
    let accepted = challenge(format!("accepted-{suffix}"));
    assert!(
        repo.try_issue_email_challenge(&accepted, 1, 60)
            .await
            .unwrap()
    );

    repo.update_user(
        &user.realm_id,
        &user.id,
        qid_storage::UserPatch {
            email_verified: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let refused = challenge(format!("unverified-{suffix}"));
    assert!(
        !repo
            .try_issue_email_challenge(&refused, 1, 60)
            .await
            .unwrap()
    );
    assert!(
        repo.get_ciam_verification_challenge(&realm, &refused.id)
            .await
            .unwrap()
            .is_none()
    );

    delivery_challenge_expiry::contract(&repo, &suffix.to_string()).await;
    repo.delete_realm(&realm, &tenant).await.unwrap();
}
