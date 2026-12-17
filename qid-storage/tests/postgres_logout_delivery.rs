#![allow(clippy::unwrap_used)]

use qid_core::{
    error::QidError,
    models::{Session, User},
    tenant::{RealmId, TenantId},
    util::now_seconds,
};
use qid_storage::{
    OidcLogoutDeliveryRecord, OidcLogoutDeliveryRepository, RealmRepository, SessionRepository,
    SqlRepository, UserRepository,
};
use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};
use std::{future::Future, sync::Arc, time::Duration};

fn session(id: &str) -> Session {
    Session {
        id: id.into(),
        realm_id: "realm".into(),
        user_id: "user".into(),
        auth_time: 10,
        acr: None,
        amr: Vec::new(),
        idle_expires_at: 10_000,
        absolute_expires_at: 10_000,
        revoked: false,
        created_at: 10,
        cnf: None,
    }
}

fn delivery(id: &str, session_id: &str) -> OidcLogoutDeliveryRecord {
    let issued_at = now_seconds();
    OidcLogoutDeliveryRecord {
        id: id.into(),
        realm_id: "realm".into(),
        session_id: session_id.into(),
        client_registration_id: format!("registration-{id}"),
        client_id: format!("client-{id}"),
        callback_uri: format!("https://{id}.example/logout"),
        issuer: "https://issuer.example".into(),
        subject: Some("user".into()),
        sid: session_id.into(),
        jti: format!("jti-{id}"),
        issued_at,
        expires_at: issued_at + 300,
        available_at: issued_at,
        attempts: 0,
        lease_until: None,
        lease_token: None,
    }
}

async fn with_postgres_schema<F>(test: impl FnOnce(String) -> F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL logout-delivery test: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
    let options: PgConnectOptions = url.parse().unwrap();
    let mut admin = PgConnection::connect_with(&options).await.unwrap();
    let schema = format!(
        "logout_delivery_{}",
        ulid::Ulid::new().to_string().to_lowercase()
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let mut repo_url = options.to_url_lossy();
    repo_url
        .query_pairs_mut()
        .append_pair("options", &format!("-c search_path={schema}"));
    let repo_url = repo_url.to_string();
    let result = tokio::spawn(test(repo_url.clone())).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&mut admin)
        .await
        .unwrap();
    admin.close().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn concurrent_admission_waits_for_realm_capacity_lock() {
    with_postgres_schema(|url| async move {
        let repo = Arc::new(SqlRepository::connect(&url).await.unwrap());
        repo.create_realm(
            &TenantId("tenant".into()),
            &RealmId::from("realm"),
            "https://issuer.example",
            None,
        )
        .await
        .unwrap();
        repo.create_user(&User {
            id: "user".into(),
            realm_id: "realm".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
        repo.create_session(&session("session-1")).await.unwrap();
        repo.create_session(&session("session-2")).await.unwrap();
        repo.get_session("session-2").await.unwrap(); // warm the pool before timing the lock

        let options: PgConnectOptions = url.parse().unwrap();
        let mut lock_connection = PgConnection::connect_with(&options).await.unwrap();
        let mut lock = lock_connection.begin().await.unwrap();
        sqlx::query("SELECT id FROM realms WHERE id = $1 FOR UPDATE")
            .bind("realm")
            .fetch_one(&mut *lock)
            .await
            .unwrap();
        let existing = delivery("delivery-1", "session-1");
        sqlx::query("UPDATE sessions SET revoked = 1 WHERE id = $1 AND realm_id = $2")
            .bind("session-1")
            .bind("realm")
            .execute(&mut *lock)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO oidc_backchannel_logout_deliveries (id, realm_id, session_id, client_registration_id, client_id, callback_uri, issuer, subject, sid, jti, issued_at, expires_at, available_at, attempts, lease_until, lease_token) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
        )
        .bind(&existing.id)
        .bind(&existing.realm_id)
        .bind(&existing.session_id)
        .bind(&existing.client_registration_id)
        .bind(&existing.client_id)
        .bind(&existing.callback_uri)
        .bind(&existing.issuer)
        .bind(&existing.subject)
        .bind(&existing.sid)
        .bind(&existing.jti)
        .bind(existing.issued_at as i64)
        .bind(existing.expires_at as i64)
        .bind(existing.available_at as i64)
        .bind(existing.attempts as i64)
        .bind(existing.lease_until.map(|value| value as i64))
        .bind(&existing.lease_token)
        .execute(&mut *lock)
        .await
        .unwrap();

        let second_repo = repo.clone();
        let second = delivery("delivery-2", "session-2");
        let mut operation = tokio::spawn(async move {
            second_repo
                .revoke_session_and_enqueue_oidc_logout_deliveries(
                    "session-2",
                    "realm",
                    &[second],
                    1,
                )
                .await
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(300), &mut operation)
                .await
                .is_err(),
            "admission must wait for another transaction holding the realm lock"
        );
        lock.commit().await.unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(5), operation)
                .await
                .unwrap()
                .unwrap(),
            Err(QidError::PublicStorage { .. })
        ));
        assert!(
            !repo
                .get_session("session-2")
                .await
                .unwrap()
                .unwrap()
                .revoked,
            "capacity rejection must roll back local revocation"
        );
        let remaining = repo
            .claim_oidc_logout_deliveries(now_seconds(), now_seconds() + 15, 10)
            .await
            .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, "delivery-1");
        Arc::try_unwrap(repo).unwrap().close().await;
    })
    .await;
}
