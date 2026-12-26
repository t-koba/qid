#![cfg(test)]

mod support;

use qid_core::{
    error::QidError,
    models::{AuthorizationCode, User},
};
use qid_storage::prelude::*;

fn auth_code(hash: &str, realm: &str, client: &str, user: &str, now: u64) -> AuthorizationCode {
    AuthorizationCode {
        client_registration_id: Some(client.into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: hash.into(),
        client_id: client.into(),
        user_id: user.into(),
        realm_id: realm.into(),
        redirect_uri: "https://app.example.com/callback".into(),
        state: Some("state".into()),
        nonce: Some("nonce".into()),
        auth_time: Some(100),
        acr: Some("urn:qid:acr:password".into()),
        amr: vec!["pwd".into()],
        code_challenge: Some("challenge".into()),
        code_challenge_method: Some("S256".into()),
        scopes: vec!["openid".into(), "profile".into()],
        resource: vec!["https://api.example.com".into()],
        authorization_details: Some(serde_json::json!([{"type": "example"}])),
        expires_at: now + 3600,
        used: false,
        created_at: now,
        session_id: Some("session-b".into()),
        dpop_jkt: None,
    }
}

async fn assert_row(repo: &impl Repository, expected: &AuthorizationCode) {
    assert_eq!(
        serde_json::to_value(
            repo.get_authorization_code(&expected.code_hash)
                .await
                .unwrap()
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(expected).unwrap()
    );
}

async fn assert_scope(repo: &impl Repository) {
    repo.create_realm(&"tenant".into(), &"b".into(), "https://b.example.com", None)
        .await
        .unwrap();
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
    let now = qid_core::util::now_seconds();
    // A missing identity is NotFound and never creates a row.
    assert!(matches!(
        repo.mark_authorization_code_used(
            &auth_code("missing", "b", "client-b", "user-b", now),
            now
        )
        .await,
        Err(QidError::NotFound { .. })
    ));
    assert!(
        repo.get_authorization_code("missing")
            .await
            .unwrap()
            .is_none()
    );
    repo.create_client(&qid_core::test_helpers::sample_cross_realm_client(
        "client-b", "b", "client-b",
    ))
    .await
    .unwrap();
    let mut expected = auth_code("code-b", "b", "client-b", "user-b", now);
    let invalid = AuthorizationCode {
        expires_at: u64::MAX,
        ..expected.clone()
    };
    assert!(matches!(
        repo.create_authorization_code(&invalid).await,
        Err(QidError::Storage { .. })
    ));
    expected.id_token_verified_claims =
        Some(serde_json::from_str(r#"{"claims":{"private_id":null}}"#).unwrap());
    expected.userinfo_verified_claims =
        Some(serde_json::from_str(r#"{"claims":{"private_info":null}}"#).unwrap());
    assert!(!format!("{expected:?}").contains("private_"));
    repo.create_authorization_code(&expected).await.unwrap();
    // Compare the complete stored code, not just the consumed flag.
    assert_row(repo, &expected).await;
    let mut duplicate = expected.clone();
    duplicate.nonce = None;
    duplicate.expires_at += 1;
    assert!(matches!(
        repo.create_authorization_code(&duplicate).await,
        Err(QidError::Storage { .. })
    ));
    assert_row(repo, &expected).await;
    // A stale owner after the grant's pre-read cannot consume: realm, client
    // and user replacements are all NotFound and leave the row unchanged.
    for foreign in [
        AuthorizationCode {
            realm_id: "a".into(),
            ..expected.clone()
        },
        AuthorizationCode {
            client_id: "other-client".into(),
            ..expected.clone()
        },
        AuthorizationCode {
            user_id: "other-user".into(),
            ..expected.clone()
        },
        AuthorizationCode {
            client_registration_id: Some("replacement".into()),
            ..expected.clone()
        },
        AuthorizationCode {
            client_registration_id: None,
            ..expected.clone()
        },
    ] {
        assert!(
            matches!(
                repo.mark_authorization_code_used(&foreign, now).await,
                Err(QidError::NotFound { .. })
            ),
            "wrong owner must be NotFound"
        );
        assert_row(repo, &expected).await;
    }
    for at in [expected.created_at - 1, expected.expires_at] {
        assert!(matches!(
            repo.mark_authorization_code_used(&expected, at).await,
            Err(QidError::Unauthorized { .. })
        ));
        assert_row(repo, &expected).await;
    }
    // The validated owner consumes exactly once.
    repo.mark_authorization_code_used(&expected, now)
        .await
        .unwrap();
    expected.used = true;
    expected.id_token_verified_claims = None;
    expected.userinfo_verified_claims = None;
    assert_row(repo, &expected).await;
    let mut expiring = auth_code("expired", "b", "client-b", "user-b", now);
    expiring.expires_at -= 1;
    expiring.id_token_verified_claims = Some(serde_json::from_str("{}").unwrap());
    repo.create_authorization_code(&expiring).await.unwrap();
    assert_eq!(
        repo.cleanup_expired_authorization_codes(expiring.expires_at - 1, 1)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        repo.cleanup_expired_authorization_codes(expiring.expires_at, 1)
            .await
            .unwrap(),
        1
    );
    assert!(
        repo.get_authorization_code(&expiring.code_hash)
            .await
            .unwrap()
            .is_none()
    );
    // Sequential reuse is refused by the one shared decision.
    let reuse = repo.mark_authorization_code_used(&expected, now).await;
    assert!(
        matches!(reuse, Err(QidError::BadRequest { .. })),
        "sequential reuse must be BadRequest, got {reuse:?}"
    );
    assert_row(repo, &expected).await;
    // Concurrent single-use: one winner consumes and no interleaving can
    // consume twice; the loser is told the code is already used.
    let race = auth_code("code-race", "b", "client-b", "user-b", now);
    repo.create_authorization_code(&race).await.unwrap();
    let (first, second) = tokio::join!(
        repo.mark_authorization_code_used(&race, now),
        repo.mark_authorization_code_used(&race, now)
    );
    assert!(matches!(
        (first, second),
        (Ok(()), Err(QidError::BadRequest { .. })) | (Err(QidError::BadRequest { .. }), Ok(()))
    ));
    let mut raced = race.clone();
    raced.used = true;
    assert_row(repo, &raced).await;
    assert_eq!(
        repo.cleanup_expired_authorization_codes(expected.expires_at, 1)
            .await
            .unwrap(),
        1
    );
    assert!(
        repo.get_authorization_code(&expected.code_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert_row(repo, &raced).await;
}

#[tokio::test]
async fn authorization_code_consumption_is_owner_bound_file_and_sql() {
    let (sql, url) = support::sql_repo_with_url().await;
    assert_scope(&sql).await;
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    sqlx::query("UPDATE authorization_codes SET expires_at = -1 WHERE code_hash = 'code-race'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        sql.get_authorization_code("code-race").await,
        Err(QidError::Internal { .. })
    ));
    pool.close().await;
    sql.close().await;
    let file = support::file_repo("authorization-code-scope").await;
    assert_scope(&file).await;
}
