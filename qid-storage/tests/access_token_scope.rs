#![cfg(test)]

mod support;

use qid_core::{
    error::QidError,
    models::{AccessToken, TokenFormat, User},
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
    let mut expected = AccessToken {
        jti: "token-b".into(),
        family_id: None,
        user_id: "user-b".into(),
        client_id: "client-b".into(),
        client_registration_id: None,
        realm_id: "b".into(),
        scopes: vec!["read".into()],
        audience: vec!["api".into()],
        resource: vec!["https://api.example.com".into()],
        authorization_details: Some(serde_json::json!([{"type": "example"}])),
        cnf: Some(serde_json::json!({"jkt": "thumbprint"})),
        auth_time: Some(100),
        acr: Some("password".into()),
        amr: vec!["pwd".into()],
        nonce: Some("nonce".into()),
        sender_constraint: Some(serde_json::json!({"jkt": "thumbprint"})),
        pairwise_subject: Some("pairwise-user-a".into()),
        token_format: TokenFormat::Jwt,
        expires_at: 200,
        revoked: false,
        issued_at: 100,
    };
    for expires_at in [expected.issued_at, u64::MAX] {
        let invalid = AccessToken {
            expires_at,
            ..expected.clone()
        };
        assert!(matches!(
            repo.create_access_token(&invalid).await,
            Err(QidError::BadRequest { .. })
        ));
    }
    repo.create_access_token(&expected).await.unwrap();
    // Compare the complete stored token, not just the revocation flag.
    assert_row(repo, &expected).await;
    let mut duplicate = expected.clone();
    duplicate.revoked = true;
    duplicate.expires_at += 1;
    assert!(matches!(
        repo.create_access_token(&duplicate).await,
        Err(QidError::Storage { .. })
    ));
    assert_row(repo, &expected).await;
    repo.revoke_access_token(&expected.jti, "a").await.unwrap();
    assert_row(repo, &expected).await;
    for realm in ["a", "b"] {
        repo.revoke_access_token("missing", realm).await.unwrap();
        assert!(repo.get_access_token("missing").await.unwrap().is_none());
        assert_row(repo, &expected).await;
    }
    for _ in 0..2 {
        repo.revoke_access_token(&expected.jti, "b").await.unwrap();
        expected.revoked = true;
        assert_row(repo, &expected).await;
        repo.revoke_access_token(&expected.jti, "a").await.unwrap();
        assert_row(repo, &expected).await;
    }
    // Revocation evidence lasts until expiry; cleanup is independently bounded.
    for (id, expiry) in [("older", 198), ("boundary", 199)] {
        repo.create_access_token(&AccessToken {
            jti: id.into(),
            expires_at: expiry,
            revoked: false,
            ..expected.clone()
        })
        .await
        .unwrap();
    }
    assert_eq!(repo.cleanup_expired_access_tokens(199, 1).await.unwrap(), 1);
    assert!(repo.get_access_token("older").await.unwrap().is_none());
    assert!(repo.get_access_token("boundary").await.unwrap().is_some());
    assert_eq!(repo.cleanup_expired_access_tokens(199, 1).await.unwrap(), 1);
    assert_eq!(repo.cleanup_expired_access_tokens(199, 1).await.unwrap(), 0);
    assert_row(repo, &expected).await;
}

async fn assert_row(repo: &impl Repository, expected: &AccessToken) {
    assert_eq!(
        serde_json::to_value(repo.get_access_token(&expected.jti).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
}

#[tokio::test]
async fn access_token_revocation_is_realm_bound_file_and_sql() {
    let (sql, url) = support::sql_repo_with_url().await;
    assert_scope(&sql).await;
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    sqlx::query("UPDATE access_tokens SET expires_at = -1, revoked = 0 WHERE jti = 'token-b'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        sql.get_access_token("token-b").await,
        Err(QidError::Internal { .. })
    ));
    pool.close().await;
    sql.close().await;
    let (file, path) = support::file_repo_with_path("access-token-scope").await;
    assert_scope(&file).await;
    drop(file);
    let reopened = qid_storage::FileRepository::new(path.to_str().unwrap())
        .await
        .unwrap();
    reopened.migrate().await.unwrap();
    let stored = reopened.get_access_token("token-b").await.unwrap().unwrap();
    assert_eq!(stored.pairwise_subject.as_deref(), Some("pairwise-user-a"));
    assert!(
        reopened
            .get_access_token("boundary")
            .await
            .unwrap()
            .is_none()
    );
    drop(reopened);
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(path.with_extension("lock")).unwrap();
}
