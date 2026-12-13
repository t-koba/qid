#![cfg(test)]

//! Server-backed attestation lifecycle evidence. CI supplies a reachable
//! PostgreSQL server; this test creates its own owned database and drops it
//! afterwards. Local runs skip unless QID_TEST_POSTGRES_URL is set. Never use
//! a production database.
mod support;

use qid_storage::SqlRepository;
use sqlx::{ConnectOptions, PgPool, postgres::PgConnectOptions};

#[tokio::test]
async fn postgres_attestation_put_read_revoke_expiry() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL attestation lifecycle: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "QID_TEST_POSTGRES_URL must be a PostgreSQL URL"
    );
    let options: PgConnectOptions = url.parse().expect("valid PostgreSQL test URL");
    // Admin pool on the `postgres` maintenance database: this replaces only
    // the database-name path segment and preserves every other option
    // (host, port, credentials, query params) from the configured URL.
    let admin_options = options.clone().database("postgres");
    let admin = PgPool::connect_with(admin_options).await.unwrap();

    // Owned database name is the SQL identifier itself: lowercase alnum plus
    // the fixed `qid_att_` prefix, built from pid/time/randomness (ULID) and
    // validated by construction before interpolating. Never interpolate user
    // input into these statements.
    let ulid = ulid::Ulid::new().to_string().to_lowercase();
    let mut suffix = format!("{}{}", std::process::id(), ulid);
    suffix.retain(|c| c.is_ascii_alphanumeric());
    suffix.make_ascii_lowercase();
    suffix.truncate(20);
    assert!(
        !suffix.is_empty()
            && suffix
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
        "owned database suffix must be lowercase alphanumeric"
    );
    let db_name = format!("qid_att_{suffix}");
    assert!(
        db_name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
        "owned database name must be a safe SQL identifier"
    );
    // Safe by construction: `db_name` is validated above to `qid_att_` +
    // lowercase alphanumeric, never user input.
    // A configured database (env set, admin connected) must not silently
    // pass without executing assertions: failure to create the owned
    // database is a setup failure, so `CI` cannot go green on no evidence.
    if let Err(e) = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {db_name}")))
        .execute(&admin)
        .await
    {
        admin.close().await;
        panic!("configured PostgreSQL attestation test must create owned database {db_name}: {e}");
    }
    let owned_options = options.clone().database(&db_name);
    let repo_url = owned_options.to_url_lossy().to_string();

    // Run the lifecycle in a spawned task so a panic still reaches cleanup:
    // the join handle captures the panic, we drop the owned database, then
    // re-raise via unwrap. Inner errors surface via the second unwrap.
    let result = tokio::spawn(attestation_lifecycle(repo_url)).await;
    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {db_name} WITH (FORCE)"
    )))
    .execute(&admin)
    .await;
    admin.close().await;
    result.unwrap().unwrap();
}

async fn attestation_lifecycle(repo_url: String) -> anyhow::Result<()> {
    let repo = SqlRepository::connect(&repo_url).await?;
    repo.migrate().await?;

    // Unique realm/user/audit IDs isolate this run; harmless in the owned database.
    let suffix = ulid::Ulid::new().to_string().to_lowercase();
    let user = format!("attest-u-{suffix}");
    let ctx = support::attestation::AttestationCtx {
        tenant: format!("tenant-attest-{suffix}"),
        realm: format!("attest-r-{suffix}"),
        peer: format!("attest-peer-{suffix}"),
        user_v: format!("{user}-v"),
        user_w: format!("{user}-w"),
        user,
        audit_prefix: format!("attest-{suffix}-"),
    };
    support::attestation::assert_attestation_lifecycle(&repo, &ctx).await;

    repo.close().await;
    Ok(())
}
