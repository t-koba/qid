use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_oauth_target_migration_retires_legacy_null_bindings() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL OAuth target migration: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    let options: PgConnectOptions = url.parse().expect("valid PostgreSQL test URL");
    let admin = PgPool::connect_with(options.clone()).await.unwrap();
    let schema = format!(
        "qid_oauth_targets_{}",
        ulid::Ulid::new().to_string().to_lowercase()
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .unwrap();

    let mut scoped_url = options.to_url_lossy();
    scoped_url
        .query_pairs_mut()
        .append_pair("application_name", "qid-oauth-target-migration")
        .append_pair("options", &format!("-c search_path={schema}"));
    let scoped_url = scoped_url.to_string();
    let repo = SqlRepository::connect(&scoped_url).await.unwrap();
    repo.migrate().await.unwrap();
    let pool = PgPool::connect(&scoped_url).await.unwrap();

    sqlx::query("INSERT INTO realms (id, tenant_id, issuer) VALUES ('realm', 'tenant', 'https://targets.example')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO users (id, realm_id) VALUES ('user', 'realm')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO authorization_codes (code_hash, client_id, user_id, realm_id, redirect_uri, scopes, expires_at, used, created_at, resource, id_token_verified_claims, userinfo_verified_claims) VALUES ('code', 'client', 'user', 'realm', 'https://client.example/cb', '[]', 999, 0, 1, NULL, '{}', '{}')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO token_families (id, user_id, client_id, client_registration_id, realm_id, current_refresh_hash, scopes, audience, resource, issued_at, refresh_expires_at, revoked, userinfo_verified_claims) VALUES ('family', 'user', 'client', NULL, 'realm', 'hash', '[]', '[]', NULL, 1, 999, 0, '{}')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO access_tokens (jti, family_id, user_id, client_id, client_registration_id, realm_id, scopes, audience, resource, expires_at, revoked, issued_at) VALUES ('token', 'family', 'user', 'client', NULL, 'realm', '[]', NULL, '[]', 999, 0, 1)")
        .execute(&pool)
        .await
        .unwrap();

    let removed = sqlx::query("DELETE FROM _sqlx_migrations WHERE version = $1")
        .bind(20261226000005_i64)
        .execute(&pool)
        .await
        .unwrap()
        .rows_affected();
    assert_eq!(removed, 1, "OAuth target migration must be pending");
    repo.migrate().await.unwrap();

    let code: (i64, String, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT used, resource, id_token_verified_claims, userinfo_verified_claims FROM authorization_codes WHERE code_hash = 'code'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(code, (1, "[]".into(), None, None));
    let family: (i64, String, String, Option<String>) = sqlx::query_as(
        "SELECT revoked, audience, resource, userinfo_verified_claims FROM token_families WHERE id = 'family'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(family, (1, "[]".into(), "[]".into(), None));
    let token: (i64, String, String) =
        sqlx::query_as("SELECT revoked, audience, resource FROM access_tokens WHERE jti = 'token'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(token, (1, "[]".into(), "[]".into()));

    repo.close().await;
    pool.close().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .unwrap();
    admin.close().await;
}
