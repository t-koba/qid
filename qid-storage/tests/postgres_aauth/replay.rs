use super::*;

#[tokio::test]
async fn postgres_aauth_replay_signatures_across_handles() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!(
                "skipping PostgreSQL AAuth replay signatures: QID_TEST_POSTGRES_URL is unset"
            );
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
    // the fixed `qid_aauth_` prefix, built from pid/time/randomness (ULID) and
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
    let db_name = format!("qid_aauth_{suffix}");
    assert!(
        db_name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
        "owned database name must be a safe SQL identifier"
    );
    // Safe by construction: `db_name` is validated above to `qid_aauth_` +
    // lowercase alphanumeric, never user input.
    // A configured database (env set, admin connected) must not silently
    // pass without executing assertions: failure to create the owned
    // database is a setup failure, so `CI` cannot go green on no evidence.
    if let Err(e) = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {db_name}")))
        .execute(&admin)
        .await
    {
        admin.close().await;
        panic!("configured PostgreSQL AAuth replay test must create owned database {db_name}: {e}");
    }
    let owned_options = options.clone().database(&db_name);
    let repo_url = owned_options.to_url_lossy().to_string();

    // Run the replay contract in a spawned task so a panic still reaches
    // cleanup: the join handle captures the panic, we drop the owned
    // database, then re-raise via unwrap. Inner errors surface via the
    // second unwrap.
    let result = tokio::spawn(replay_lifecycle(repo_url)).await;
    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {db_name} WITH (FORCE)"
    )))
    .execute(&admin)
    .await;
    admin.close().await;
    result.unwrap().unwrap();
}

async fn replay_lifecycle(repo_url: String) -> anyhow::Result<()> {
    let handle_a = SqlRepository::connect(&repo_url).await?;
    handle_a.migrate().await?;
    // Second independent handle against the same owned database: duplicate
    // detection must hold across handles, not just per-handle memory.
    let handle_b = SqlRepository::connect(&repo_url).await?;

    // Unique realm IDs isolate this run; the replay table references
    // `realms(id)`, so both scopes must exist before recording.
    let suffix = ulid::Ulid::new().to_string().to_lowercase();
    let tenant = format!("tenant-aauth-replay-{suffix}");
    let realm = format!("aauth-replay-r-{suffix}");
    let peer = format!("aauth-replay-peer-{suffix}");
    for name in [&realm, &peer] {
        handle_a
            .create_realm(
                &tenant.clone().into(),
                &name.clone().into(),
                &format!("https://{name}.example.org"),
                None,
            )
            .await?;
    }

    let thumb = thumbprint();
    let digest = [7u8; 32];
    // Fresh record via handle A accepts, mirroring
    // `file_and_sqlite_aauth_replay_signatures`.
    assert!(
        handle_a
            .record_aauth_replay_signature(&realm, ISSUER, &thumb, &digest, 1060, 1000)
            .await?
    );
    // Same tuple via independent handle B is a replay.
    assert!(
        !handle_b
            .record_aauth_replay_signature(&realm, ISSUER, &thumb, &digest, 1060, 1000)
            .await?
    );
    // After expiry the same tuple records again: `now` past the old
    // `expires_at` prunes the expired row in the same call.
    assert!(
        handle_b
            .record_aauth_replay_signature(&realm, ISSUER, &thumb, &digest, 1121, 1061)
            .await?
    );
    // Each scope is independent.
    assert!(
        handle_a
            .record_aauth_replay_signature(&peer, ISSUER, &thumb, &digest, 1060, 1000)
            .await?
    );
    assert!(
        handle_a
            .record_aauth_replay_signature(
                &realm,
                "https://other.example.com",
                &thumb,
                &digest,
                1060,
                1000
            )
            .await?
    );
    assert!(
        handle_a
            .record_aauth_replay_signature(
                &realm,
                ISSUER,
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                &digest,
                1060,
                1000
            )
            .await?
    );
    assert!(
        handle_a
            .record_aauth_replay_signature(&realm, ISSUER, &thumb, &[8u8; 32], 1060, 1000)
            .await?
    );
    // Unrepresentable timestamps fail instead of recording.
    assert!(
        handle_a
            .record_aauth_replay_signature(&realm, ISSUER, &thumb, &digest, u64::MAX, 1000)
            .await
            .is_err()
    );

    handle_a.close().await;
    handle_b.close().await;
    Ok(())
}
