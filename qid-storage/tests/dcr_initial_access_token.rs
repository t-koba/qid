#![allow(clippy::unwrap_used)]

use qid_core::{error::QidError, models::Client, tenant::RealmId, util::now_seconds};
use qid_storage::{
    ClientRepository, DcrInitialAccessTokenUse, FileRepository, RealmRepository, SqlRepository,
};
use std::num::NonZeroU32;

fn client(id: &str) -> Client {
    serde_json::from_value(serde_json::json!({
        "id": id, "realm_id": "realm", "client_id": id, "client_type": "public",
        "redirect_uris": [], "grant_types": [],
    }))
    .unwrap()
}

fn token_use(byte: u8, expires_at: u64) -> Option<DcrInitialAccessTokenUse> {
    Some(DcrInitialAccessTokenUse {
        fingerprint: [byte; 32],
        expires_at,
        limit: NonZeroU32::MIN,
    })
}

async fn single_success(a: &impl ClientRepository, b: &impl ClientRepository, expiry: u64) {
    let first = client("first");
    let second = client("second");
    let usage = token_use(1, expiry);
    let (left, right) = tokio::join!(
        a.create_client_with_dcr_iat_use(&first, usage),
        b.create_client_with_dcr_iat_use(&second, usage),
    );
    assert!(matches!(
        (left, right),
        (Ok(()), Err(QidError::Unauthorized { .. })) | (Err(QidError::Unauthorized { .. }), Ok(()))
    ));
    let realm = RealmId::from("realm");
    assert_eq!(a.list_clients(&realm).await.unwrap().len(), 1);
}

async fn cleanup_contract(repo: &impl ClientRepository, expiry: u64) {
    let realm = RealmId::from("realm");
    let incumbent = repo.list_clients(&realm).await.unwrap().pop().unwrap();
    let use2 = token_use(2, expiry);
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&incumbent, use2).await,
        Err(QidError::Conflict { .. })
    ));
    repo.create_client_with_dcr_iat_use(&client("third"), use2)
        .await
        .unwrap();
    repo.create_client_with_dcr_iat_use(&client("later"), token_use(3, u64::MAX))
        .await
        .unwrap();
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(expiry - 1, 1)
            .await
            .unwrap(),
        0
    );
    for expected in [1, 1, 0] {
        assert_eq!(
            repo.cleanup_expired_dcr_iat_uses(expiry, 1).await.unwrap(),
            expected
        );
    }
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(u64::MAX, 1)
            .await
            .unwrap(),
        1
    );
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&client("expired"), token_use(4, now_seconds()))
            .await,
        Err(QidError::Unauthorized { .. })
    ));
    assert_eq!(repo.list_clients(&realm).await.unwrap().len(), 3);
}

#[tokio::test]
async fn dcr_iat_usage_is_atomic_across_sqlite_pools_and_cleanup_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("shared.db").display());
    let a = SqlRepository::connect(&url).await.unwrap();
    a.migrate().await.unwrap();
    a.create_realm(
        &"tenant".into(),
        &RealmId::from("realm"),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let b = SqlRepository::connect(&url).await.unwrap();
    let expiry = now_seconds() + 600;
    single_success(&a, &b, expiry).await;
    cleanup_contract(&a, expiry).await;
    a.close().await;
    b.close().await;
}

#[tokio::test]
async fn dcr_iat_file_usage_is_atomic_durable_and_cleanup_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("store.json");
    let path = file.to_str().unwrap();
    let expiry = now_seconds() + 600;
    let repo = FileRepository::new(path).await.unwrap();
    single_success(&repo, &repo, expiry).await;
    drop(repo);

    let repo = FileRepository::new(path).await.unwrap();
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&client("after-reopen"), token_use(1, expiry))
            .await,
        Err(QidError::Unauthorized { .. })
    ));
    cleanup_contract(&repo, expiry).await;
    drop(repo);
    let repo = FileRepository::new(path).await.unwrap();
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(u64::MAX, 1)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dcr_iat_usage_is_atomic_on_postgres_shared_pools() {
    use sqlx::{ConnectOptions, Connection, PgConnection, postgres::PgConnectOptions};

    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL DCR usage: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
    let options: PgConnectOptions = url.parse().expect("valid PostgreSQL test URL");
    let mut issuer = PgConnection::connect_with(&options).await.unwrap();
    let schema = format!("dcr_iat_{}", ulid::Ulid::new().to_string().to_lowercase());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&mut issuer)
        .await
        .unwrap();
    let mut repo_url = options.to_url_lossy();
    repo_url
        .query_pairs_mut()
        .append_pair("options", &format!("-c search_path={schema}"));
    let a = SqlRepository::connect(repo_url.as_str()).await.unwrap();
    a.migrate().await.unwrap();
    a.create_realm(
        &"tenant".into(),
        &RealmId::from("realm"),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let b = SqlRepository::connect(repo_url.as_str()).await.unwrap();
    let expiry = now_seconds() + 600;
    single_success(&a, &b, expiry).await;
    cleanup_contract(&a, expiry).await;
    a.close().await;
    b.close().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&mut issuer)
        .await
        .unwrap();
    issuer.close().await.unwrap();
}
