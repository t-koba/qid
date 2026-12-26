#![cfg(test)]

mod support;

use qid_core::models::{Session, User};
use qid_storage::prelude::*;

fn session() -> Session {
    Session {
        id: "session-b".into(),
        realm_id: "b".into(),
        user_id: "user-b".into(),
        auth_time: 100,
        acr: Some("password".into()),
        amr: vec!["pwd".into()],
        idle_expires_at: 200,
        absolute_expires_at: 500,
        revoked: false,
        created_at: 100,
        cnf: None,
    }
}

async fn assert_session_scope(repo: &impl Repository) {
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
    let mut expected = session();
    let invalid = Session {
        absolute_expires_at: u64::MAX,
        ..expected.clone()
    };
    assert!(matches!(
        repo.create_session(&invalid).await,
        Err(qid_core::QidError::BadRequest { .. })
    ));
    repo.create_session(&expected).await.unwrap();
    assert!(matches!(
        repo.update_session_idle_expiry(&expected.id, "b", 100, u64::MAX)
            .await,
        Err(qid_core::QidError::BadRequest { .. })
    ));
    assert_row(repo, &expected).await;
    for scope in [Some("a"), Some("b"), None] {
        assert!(!repo.revoke_session("missing", scope).await.unwrap());
    }
    for (id, realm, now) in [
        ("missing", "b", 100),
        ("session-b", "a", 100),
        ("session-b", "b", 201),
    ] {
        assert!(
            !repo
                .update_session_idle_expiry(id, realm, now, 300)
                .await
                .unwrap()
        );
        assert_row(repo, &expected).await;
    }
    assert!(!repo.revoke_session(&expected.id, Some("a")).await.unwrap());
    assert_row(repo, &expected).await;

    assert!(
        repo.update_session_idle_expiry(&expected.id, "b", 200, 600)
            .await
            .unwrap()
    );
    expected.idle_expires_at = 600;
    assert_row(repo, &expected).await;
    assert!(
        !repo
            .update_session_idle_expiry(&expected.id, "b", 501, 700)
            .await
            .unwrap()
    );
    assert_row(repo, &expected).await;
    assert!(repo.revoke_session(&expected.id, Some("b")).await.unwrap());
    expected.revoked = true;
    assert!(
        !repo
            .update_session_idle_expiry(&expected.id, "b", 250, 700)
            .await
            .unwrap()
    );
    assert_row(repo, &expected).await;
    assert!(!repo.revoke_session(&expected.id, Some("b")).await.unwrap());
    assert_row(repo, &expected).await;
    assert!(!repo.revoke_session(&expected.id, None).await.unwrap());
    assert_row(repo, &expected).await;

    // None is not an implicit realm: it can revoke a live realm-B row too.
    expected.id = "session-b-unscoped".into();
    expected.revoked = false;
    repo.create_session(&expected).await.unwrap();
    assert!(repo.revoke_session(&expected.id, None).await.unwrap());
    expected.revoked = true;
    assert_row(repo, &expected).await;
    assert!(!repo.revoke_session(&expected.id, None).await.unwrap());
    assert_row(repo, &expected).await;
}

async fn assert_row(repo: &impl Repository, expected: &Session) {
    assert_eq!(
        serde_json::to_value(repo.get_session(&expected.id).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
}

#[tokio::test]
async fn scoped_session_writes_sql() {
    let (sql, url) = support::sql_repo_with_url().await;
    assert_session_scope(&sql).await;
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    sqlx::query("UPDATE sessions SET idle_expires_at = -1 WHERE id = 'session-b'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        sql.get_session("session-b").await,
        Err(qid_core::QidError::Internal { .. })
    ));
    pool.close().await;
    sql.close().await;
}

#[tokio::test]
async fn scoped_session_writes_file() {
    let (file, path) = support::file_repo_with_path("session-scope").await;
    let mut expected = session();
    support::assert_staging_failure(&path, file.create_session(&expected)).await;
    assert!(file.get_session(&expected.id).await.unwrap().is_none());
    assert_session_scope(&file).await;
    expected.id = "session-extension".into();
    file.create_session(&expected).await.unwrap();
    support::assert_staging_failure(
        &path,
        file.update_session_idle_expiry(&expected.id, "b", 150, 400),
    )
    .await;
    assert_row(&file, &expected).await;
}
