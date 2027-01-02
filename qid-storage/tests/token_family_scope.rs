#![cfg(test)]

mod support;
#[path = "support/token.rs"]
mod token;

use qid_core::{
    error::QidError,
    models::{Session, TokenFamily, User},
};
use qid_storage::prelude::*;

async fn assert_scope(repo: &impl Repository) {
    for realm in ["a", "b"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    repo.create_user(&User {
        id: "user-b".into(),
        realm_id: "b".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.create_client(&qid_core::test_helpers::sample_cross_realm_client(
        "client-b", "b", "client-b",
    ))
    .await
    .unwrap();
    repo.create_session(&Session {
        id: "session-b".into(),
        realm_id: "b".into(),
        user_id: "user-b".into(),
        auth_time: 100,
        acr: None,
        amr: vec!["pwd".into()],
        idle_expires_at: 1_000,
        absolute_expires_at: 1_000,
        revoked: false,
        created_at: 100,
        cnf: None,
    })
    .await
    .unwrap();
    let mut expected = TokenFamily {
        client_registration_id: Some("client-b".into()),
        userinfo_verified_claims: Some(
            serde_json::from_str(r#"{"claims":{"private_info":null}}"#).unwrap(),
        ),
        id: "family-b".into(),
        user_id: "user-b".into(),
        client_id: "client-b".into(),
        realm_id: "b".into(),
        current_refresh_hash: "hash".into(),
        scopes: vec!["read".into()],
        auth_time: Some(100),
        acr: Some("password".into()),
        amr: vec!["pwd".into()],
        audience: vec!["api".into()],
        resource: vec!["https://api.example.com".into()],
        authorization_details: Some(serde_json::json!([{"type": "example"}])),
        sender_constraint: Some(serde_json::json!({"jkt": "thumbprint"})),
        issued_at: 100,
        refresh_expires_at: 200,
        session_id: Some("session-b".into()),
        pairwise_subject: Some("pairwise-user-a".into()),
        revoked: false,
    };
    assert!(!format!("{expected:?}").contains("private_info"));
    let mut unbounded = expected.clone();
    unbounded.refresh_expires_at = u64::MAX;
    assert!(repo.create_token_family(&unbounded, None).await.is_err());
    repo.create_token_family(&expected, None).await.unwrap();
    assert_eq!(
        repo.list_token_families_for_session("b", "session-b")
            .await
            .unwrap()
            .iter()
            .map(|family| family.id.as_str())
            .collect::<Vec<_>>(),
        vec!["family-b"]
    );
    assert!(
        repo.list_token_families_for_session("a", "session-b")
            .await
            .unwrap()
            .is_empty()
    );
    let mut duplicate = expected.clone();
    duplicate.current_refresh_hash = "other".into();
    duplicate.refresh_expires_at = 400;
    assert!(matches!(
        repo.create_token_family(&duplicate, None).await,
        Err(QidError::Storage { .. })
    ));
    assert_row(repo, &expected).await;
    assert_rotation_misses(repo, &expected).await;
    let mut access = token::access_token();
    access.family_id = Some(expected.id.clone());
    access.client_registration_id = expected.client_registration_id.clone();
    let mut foreign = access.clone();
    foreign.user_id = "other".into();
    assert!(matches!(
        repo.rotate_refresh_token(&foreign, "hash", "next").await,
        Err(QidError::NotFound { .. })
    ));
    // Same-owner reuse and CAS misses remain conflicts, not missing families.
    for (old, new) in [("hash", "hash"), ("stale", "new")] {
        assert!(matches!(
            repo.rotate_refresh_token(&access, old, new).await,
            Err(QidError::Conflict { .. })
        ));
        assert_row(repo, &expected).await;
    }
    repo.rotate_refresh_token(&access, "hash", "rotated")
        .await
        .unwrap();
    expected.current_refresh_hash = "rotated".into();
    assert!(repo.get_access_token(&access.jti).await.unwrap().is_some());
    let mut second = expected.clone();
    second.id = "second".into();
    let mut initial = access.clone();
    initial.family_id = Some(second.id.clone());
    assert!(matches!(
        repo.create_token_family(&second, Some(&initial)).await,
        Err(QidError::Storage { .. })
    ));
    assert!(repo.get_token_family(&second.id).await.unwrap().is_none());
    // Duplicate access JTI must not consume the new refresh token.
    assert!(matches!(
        repo.rotate_refresh_token(&access, "rotated", "lost").await,
        Err(QidError::Storage { .. })
    ));
    assert_row(repo, &expected).await;
    assert_eq!(
        repo.cleanup_expired_verified_claims_selectors(199, 1)
            .await
            .unwrap(),
        0
    );
    assert_row(repo, &expected).await;
    // A valid but wrong realm cannot change any field of the incumbent.
    repo.revoke_token_family(&expected.id, "a").await.unwrap();
    assert_row(repo, &expected).await;
    for realm in ["a", "b"] {
        repo.revoke_token_family("missing", realm).await.unwrap();
        assert_row(repo, &expected).await;
    }
    repo.revoke_token_family(&expected.id, "b").await.unwrap();
    assert!(
        repo.get_access_token(&access.jti)
            .await
            .unwrap()
            .is_some_and(|token| token.revoked),
        "family revocation must revoke every issued access token"
    );
    let mut post_revoke_access = access.clone();
    post_revoke_access.jti = "after-family-revocation".into();
    assert!(repo.create_access_token(&post_revoke_access).await.is_err());
    let mut expired = expected.clone();
    expected.revoked = true;
    expected.userinfo_verified_claims = None;
    for id in ["expired-a", "expired-b"] {
        expired.id = id.into();
        repo.create_token_family(&expired, None).await.unwrap();
    }
    for count in [1, 1, 0] {
        assert_eq!(
            repo.cleanup_expired_verified_claims_selectors(200, 1)
                .await
                .unwrap(),
            count
        );
    }
    expired.userinfo_verified_claims = None;
    assert_row(repo, &expired).await;
    assert_rotation_misses(repo, &expected).await;
    assert!(matches!(
        repo.rotate_refresh_token(&access, "rotated", "next").await,
        Err(QidError::Conflict { .. })
    ));
    assert_row(repo, &expected).await;
    // Repeated owner revocation is successful and never changes other fields.
    repo.revoke_token_family(&expected.id, "b").await.unwrap();
    assert_row(repo, &expected).await;
    repo.revoke_token_family(&expected.id, "a").await.unwrap();
    assert_row(repo, &expected).await;
    assert_concurrent_rotation(repo, &expected).await;

    let mut retained = expected.clone();
    retained.id = "family-retain-access".into();
    retained.revoked = false;
    retained.userinfo_verified_claims = None;
    repo.create_token_family(&retained, None).await.unwrap();
    access.family_id = Some(retained.id.clone());
    access.jti = "long-lived".into();
    access.expires_at = 2000;
    repo.create_access_token(&access).await.unwrap();
    assert_eq!(repo.cleanup_expired_sessions(1000, 1).await.unwrap(), 0);
    assert_eq!(
        repo.cleanup_expired_token_families(1000, 1).await.unwrap(),
        0
    );
    assert_eq!(repo.cleanup_expired_sessions(1001, 1).await.unwrap(), 1);
    // Only the two expired-* rows go first; keep family-b for its access token.
    for count in [1, 1, 0] {
        assert_eq!(
            repo.cleanup_expired_token_families(1001, 1).await.unwrap(),
            count
        );
    }
    assert_row(repo, &expected).await;
    assert!(repo.get_access_token(&access.jti).await.unwrap().is_some());
}

async fn assert_concurrent_rotation(repo: &impl Repository, template: &TokenFamily) {
    let mut racing = template.clone();
    racing.id = "family-race".into();
    racing.current_refresh_hash = "initial-race-hash".into();
    racing.refresh_expires_at = 1500;
    racing.revoked = false;
    repo.create_token_family(&racing, None).await.unwrap();

    let mut first_token = token::access_token();
    first_token.client_registration_id = racing.client_registration_id.clone();
    first_token.family_id = Some(racing.id.clone());
    first_token.jti = "successor-a".into();
    let mut second_token = first_token.clone();
    second_token.jti = "successor-b".into();
    let (first, second) = tokio::join!(
        repo.rotate_refresh_token(&first_token, &racing.current_refresh_hash, &first_token.jti),
        repo.rotate_refresh_token(
            &second_token,
            &racing.current_refresh_hash,
            &second_token.jti
        )
    );
    let winner = match (first, second) {
        (Ok(()), Err(QidError::Conflict { .. })) => "successor-a",
        (Err(QidError::Conflict { .. }), Ok(())) => "successor-b",
        (first, second) => {
            panic!("expected exactly one refresh rotation to win: {first:?}, {second:?}")
        }
    };
    for jti in ["successor-a", "successor-b"] {
        assert_eq!(
            repo.get_access_token(jti).await.unwrap().is_some(),
            winner == jti
        );
    }
    racing.current_refresh_hash = winner.into();
    assert_row(repo, &racing).await;
}

async fn assert_row(repo: &impl Repository, expected: &TokenFamily) {
    assert_eq!(
        serde_json::to_value(repo.get_token_family(&expected.id).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
}

#[tokio::test]
async fn token_family_revocation_and_rotation_are_realm_bound_file_and_sql() {
    let (sql, url) = support::sql_repo_with_url().await;
    assert_scope(&sql).await;
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    sqlx::query("UPDATE token_families SET refresh_expires_at = -1 WHERE id = 'family-race'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(sql.get_token_family("family-race").await.is_err());
    pool.close().await;
    sql.close().await;
    let (file, path) = support::file_repo_with_path("token-family-scope").await;
    assert_scope(&file).await;
    drop(file);
    let reopened = qid_storage::FileRepository::new(path.to_str().unwrap())
        .await
        .unwrap();
    reopened.migrate().await.unwrap();
    let stored = reopened
        .get_token_family("family-b")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.pairwise_subject.as_deref(), Some("pairwise-user-a"));
    drop(reopened);
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(path.with_extension("lock")).unwrap();
}

// Classify ownership before reuse, even for equal hashes, stale hashes or revoked rows.
async fn assert_rotation_misses(repo: &impl Repository, expected: &TokenFamily) {
    for (id, realm) in [(&*expected.id, "a"), ("missing", "a"), ("missing", "b")] {
        let mut access = token::access_token();
        access.family_id = Some(id.into());
        access.realm_id = realm.into();
        access.client_registration_id = expected.client_registration_id.clone();
        for (old, new) in [
            (&*expected.current_refresh_hash, "next"),
            (
                &*expected.current_refresh_hash,
                &*expected.current_refresh_hash,
            ),
            ("stale", "next"),
            ("stale", "stale"),
        ] {
            let result = repo.rotate_refresh_token(&access, old, new).await;
            assert!(
                matches!(result, Err(QidError::NotFound { .. })),
                "{result:?}"
            );
            // Includes revoked, deadline, session, authorization and identity fields.
            assert_row(repo, expected).await;
        }
    }
}
