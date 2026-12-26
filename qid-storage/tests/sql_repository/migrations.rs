use super::*;

#[tokio::test]
async fn oauth_target_migration_retires_records_with_missing_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("targets.db");
    std::fs::File::create(&database).unwrap();
    let url = format!("sqlite:{}", database.display());
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    let mut before = sqlx::migrate!("./migrations");
    before.migrations = Cow::Owned(
        before
            .iter()
            .filter(|m| m.version < 20261226000005)
            .cloned()
            .collect(),
    );
    before.run(&pool).await.unwrap();
    sqlx::query("INSERT INTO realms (id, tenant_id, issuer) VALUES ('realm', 'tenant', 'https://targets.example')")
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO users (id, realm_id) VALUES ('user', 'realm')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO authorization_codes (code_hash, client_id, user_id, realm_id, redirect_uri, scopes, expires_at, used, created_at, resource, id_token_verified_claims) VALUES ('code', 'client', 'user', 'realm', 'https://client.example/cb', '[]', 999, 0, 1, NULL, '{}')")
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO token_families (id, user_id, client_id, client_registration_id, realm_id, current_refresh_hash, scopes, audience, resource, issued_at, refresh_expires_at, revoked, userinfo_verified_claims) VALUES ('family', 'user', 'client', NULL, 'realm', 'hash', '[]', '[]', NULL, 1, 999, 0, '{}')")
        .execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO access_tokens (jti, family_id, user_id, client_id, client_registration_id, realm_id, scopes, audience, resource, expires_at, revoked, issued_at) VALUES ('token', 'family', 'user', 'client', NULL, 'realm', '[]', NULL, '[]', 999, 0, 1)")
        .execute(&pool).await.unwrap();

    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let code: (i64, String, Option<String>) = sqlx::query_as(
        "SELECT used, resource, id_token_verified_claims FROM authorization_codes WHERE code_hash='code'",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(code, (1, "[]".into(), None));
    let family: (i64, String, String, Option<String>) = sqlx::query_as(
        "SELECT revoked, audience, resource, userinfo_verified_claims FROM token_families WHERE id='family'",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(family, (1, "[]".into(), "[]".into(), None));
    let token: (i64, String, String) =
        sqlx::query_as("SELECT revoked, audience, resource FROM access_tokens WHERE jti='token'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(token, (1, "[]".into(), "[]".into()));
    sqlx::query("UPDATE access_tokens SET audience = NULL WHERE jti = 'token'")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let repo = SqlRepository::connect(&url).await.unwrap();
    assert!(repo.get_access_token("token").await.is_err());
}

#[tokio::test]
async fn totp_user_unique_migration_preserves_duplicates_and_retries_after_repair() {
    let dir = tempfile::tempdir().expect("create TOTP migration fixture directory");
    let database = dir.path().join("legacy.db");
    std::fs::File::create(&database).expect("create TOTP migration fixture database");
    let url = format!("sqlite:{}", database.display());
    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("connect TOTP migration fixture");
    let mut legacy = sqlx::migrate!("./migrations");
    legacy.migrations = Cow::Owned(
        legacy
            .iter()
            .filter(|migration| migration.version < 20261115000001)
            .cloned()
            .collect(),
    );
    legacy.run(&pool).await.expect("apply previous migrations");
    sqlx::query("INSERT INTO realms (id, tenant_id, issuer) VALUES ('realm', 'tenant', 'https://totp.example.com')")
        .execute(&pool)
        .await
        .expect("create migration fixture realm");
    sqlx::query("INSERT INTO users (id, realm_id) VALUES ('user', 'realm')")
        .execute(&pool)
        .await
        .expect("create migration fixture user");
    sqlx::query(
        "INSERT INTO credentials_totp (id, user_id, secret) VALUES ('first', 'user', 'secret-1'), ('second', 'user', 'secret-2')",
    )
    .execute(&pool)
    .await
    .expect("insert legacy duplicate TOTP credentials");

    let error = sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect_err("unique index migration must reject ambiguous legacy credentials");
    assert!(
        error.to_string().contains("UNIQUE constraint failed"),
        "unexpected migration failure: {error}"
    );
    let records: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, secret FROM credentials_totp WHERE user_id = 'user' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("read legacy TOTP credentials after failed migration");
    assert_eq!(
        records,
        vec![
            ("first".into(), "secret-1".into()),
            ("second".into(), "secret-2".into())
        ]
    );
    let index: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_credentials_totp_user_id'",
    )
    .fetch_optional(&pool)
    .await
    .expect("inspect TOTP unique index after failed migration");
    assert!(
        index.is_none(),
        "failed migration must not leave a partial index"
    );

    sqlx::query("DELETE FROM credentials_totp WHERE id = 'second'")
        .execute(&pool)
        .await
        .expect("repair ambiguous legacy credential externally");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("retry migration after explicit repair");
    let index: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_credentials_totp_user_id'",
    )
    .fetch_optional(&pool)
    .await
    .expect("inspect TOTP unique index after migration retry");
    assert!(
        index.is_some(),
        "repaired database must receive the unique index"
    );
    assert!(
        sqlx::query("INSERT INTO credentials_totp (id, user_id, secret) VALUES ('third', 'user', 'secret-3')")
            .execute(&pool)
            .await
            .is_err(),
        "unique index must reject a second credential for the repaired user"
    );

    pool.close().await;
}

#[tokio::test]
async fn workload_certificate_digest_migration_preserves_legacy_spki_value() {
    for version in [20261107000001, 20261107000002] {
        let dir = std::env::temp_dir().join(format!(
            "qid-workload-digest-migration-{}",
            ulid::Ulid::new()
        ));
        std::fs::create_dir_all(&dir).expect("create workload migration fixture directory");
        let database = dir.join("legacy.db");
        std::fs::File::create(&database).expect("create workload migration fixture database");
        let url = format!("sqlite:{}", database.display());
        let pool = sqlx::SqlitePool::connect(&url)
            .await
            .expect("connect workload migration fixture");
        let mut legacy = sqlx::migrate!("./migrations");
        legacy.migrations = Cow::Owned(
            legacy
                .iter()
                .filter(|migration| migration.version < version)
                .cloned()
                .collect(),
        );
        legacy.run(&pool).await.expect("apply previous migrations");
        let digest = "b".repeat(64);
        let insert = "INSERT INTO workload_certificates (id, realm_id, workload_id, spiffe_id, serial_number, x5t_s256, csr_sha256, certificate_pem, issuer_key_ref, issued_at, not_before, not_after, revoked_at) VALUES ('cert', 'realm', 'workload', 'spiffe://example.com/workload', 'serial', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', ?, 'certificate', 'ca', 1, 1, 900, NULL)";
        let insert = if version == 20261107000002 {
            insert.replace("csr_sha256", "public_key_sha256")
        } else {
            insert.to_string()
        };
        sqlx::query(sqlx::AssertSqlSafe(insert))
            .bind(&digest)
            .execute(&pool)
            .await
            .expect("insert legacy workload certificate");

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("migrate legacy digest columns");
        let migrated = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT public_key_sha256, csr_sha256 FROM workload_certificates WHERE id = 'cert'",
        )
        .fetch_one(&pool)
        .await
        .expect("read migrated workload digest");
        assert_eq!(migrated, (digest, None));
        pool.close().await;
        std::fs::remove_dir_all(dir).expect("remove workload migration fixture");
    }
}

#[tokio::test]
async fn test_connect_and_migrate() {
    let url = db_url();
    let repo = SqlRepository::connect(&url).await.expect("connect failed");
    repo.migrate().await.expect("migration failed");
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    let column: (String, i64) = sqlx::query_as(
        "SELECT type, [notnull] FROM pragma_table_info('workload_certificates') WHERE name = 'csr_sha256'",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(column, ("TEXT".to_string(), 0));
    pool.close().await;
    repo.close().await;
}

#[tokio::test]
async fn test_migration_plan_reports_pending_applied_and_divergent_migrations() {
    let dir = tempfile::tempdir().expect("create test directory");
    let url = format!("sqlite:{}", dir.path().join("migration-plan.db").display());
    let repo = SqlRepository::connect(&url).await.expect("connect failed");

    let pending = repo.migration_plan().await.expect("migration plan failed");
    assert!(pending.ready);
    assert_eq!(pending.current_version, None);
    assert!(pending.target_version.is_some());
    assert!(pending.applied.is_empty());
    assert!(!pending.pending.is_empty());
    assert!(pending.divergent.is_empty());
    assert!(pending.unknown_applied.is_empty());

    repo.migrate().await.expect("migration failed");
    let applied = repo.migration_plan().await.expect("migration plan failed");
    assert!(applied.ready);
    assert_eq!(applied.current_version, applied.target_version);
    assert!(applied.pending.is_empty());
    assert!(applied.divergent.is_empty());
    assert!(applied.unknown_applied.is_empty());
    let version = applied.current_version.expect("applied version");
    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("connect SQLite");
    let checksum: Vec<u8> =
        sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = ?")
            .bind(version)
            .fetch_one(&pool)
            .await
            .expect("read canonical checksum");
    let mut altered = checksum.clone();
    altered[0] ^= 1;
    let update_checksum = "UPDATE _sqlx_migrations SET checksum = ? WHERE version = ?";
    sqlx::query(update_checksum)
        .bind(&altered)
        .bind(version)
        .execute(&pool)
        .await
        .expect("alter checksum");

    let plan = repo.migration_plan().await.expect("read divergent plan");
    assert!(!plan.ready);
    assert_eq!(plan.divergent.len(), 1);
    assert_eq!(plan.divergent[0].version, version);
    assert_eq!(
        plan.divergent[0].checksum_hex,
        Some(qid_core::util::hex_encode_lower(&altered))
    );
    assert!(matches!(
        repo.migrate().await,
        Err(sqlx::migrate::MigrateError::VersionMismatch(v)) if v == version
    ));
    assert_eq!(
        repo.migration_plan().await.expect("recheck divergence"),
        plan
    );

    sqlx::query(update_checksum)
        .bind(&checksum)
        .bind(version)
        .execute(&pool)
        .await
        .expect("restore checksum");
    repo.migrate()
        .await
        .expect("retry after restoring checksum");
    repo.close().await;
    pool.close().await;
}

#[tokio::test]
async fn test_app_catalog_realm_migration_backfills_single_realm_tenant() {
    let url = db_url();
    let _repo = SqlRepository::connect(&url)
        .await
        .expect("create sqlite database failed");
    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("connect failed");
    sqlx::raw_sql(include_str!("../fixtures/legacy_app_catalog.sql"))
        .execute(&pool)
        .await
        .expect("load legacy app catalog fixture failed");

    for (id, tenant) in [
        ("app-single", "tenant-single"),
        ("app-multi", "tenant-multi"),
        ("app-none", "tenant-none"),
    ] {
        sqlx::query(
            "INSERT INTO app_catalog_entries (id, tenant_id, display_name, category, oidc_client_id, saml_entity_id, scim_enabled, marketplace_connector_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(tenant)
        .bind("App")
        .bind("sales")
        .bind("client")
        .bind(Option::<String>::None)
        .bind(0_i64)
        .bind(Option::<String>::None)
        .execute(&pool)
        .await
        .expect("insert old app catalog entry failed");
    }

    sqlx::raw_sql(include_str!(
        "../../migrations/20250618000028_app_catalog_realm_id.sql"
    ))
    .execute(&pool)
    .await
    .expect("apply app catalog realm migration failed");

    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT id, realm_id FROM app_catalog_entries ORDER BY id ASC")
            .fetch_all(&pool)
            .await
            .expect("select migrated app catalog entries failed");
    assert_eq!(
        rows,
        vec![
            ("app-multi".to_string(), String::new()),
            ("app-none".to_string(), String::new()),
            ("app-single".to_string(), "realm-single".to_string()),
        ]
    );
}

#[tokio::test]
async fn test_sql_ciam_identity_link_user_lifecycle_migration() {
    let url = db_url();
    let repo = SqlRepository::connect(&url).await.unwrap();
    let pool = sqlx::AnyPool::connect(&url).await.unwrap();
    // Reproduce the legacy schema, including the verified-only unique index.
    for sql in [
        include_str!("../../migrations/20250101000001_initial_schema.sql"),
        include_str!("../../migrations/20250618000031_ciam_identity_links.sql"),
        include_str!("../../migrations/20250630000010_ciam_verified_identity_subjects.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    }
    sqlx::raw_sql(
        "INSERT INTO realms (id, tenant_id, issuer) VALUES ('realm', 'tenant', 'https://id.example.com');
         INSERT INTO users (id, realm_id) VALUES ('live', 'realm');
         INSERT INTO ciam_identity_links VALUES
             ('verified', 'realm', 'live', 'google', 'subject', 'social@example.com', '{\"name\":\"Live\"}', 200, 1),
             ('unverified', 'realm', 'live', 'google', 'subject', NULL, '{}', 100, 0),
             ('orphan', 'realm', 'deleted', 'google', 'orphan-subject', NULL, '{}', 100, 1);",
    )
    .execute(&pool)
    .await
    .unwrap();
    let realm = RealmId::from("realm");
    let before = repo.list_ciam_identity_links(&realm, "live").await.unwrap();
    assert_eq!(before.len(), 2);
    assert!(
        repo.get_ciam_identity_link(&realm, "orphan")
            .await
            .unwrap()
            .is_some()
    );

    let mut tx = pool.begin().await.unwrap();
    sqlx::raw_sql(include_str!(
        "../../migrations/20250630000011_ciam_identity_link_user_lifecycle.sql"
    ))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(
        repo.list_ciam_identity_links(&realm, "live").await.unwrap(),
        before
    );
    assert!(
        repo.get_ciam_identity_link(&realm, "orphan")
            .await
            .unwrap()
            .is_none()
    );
    let indexes: Vec<(String, String)> = sqlx::query_as(
        "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'ciam_identity_links' AND sql IS NOT NULL ORDER BY name",
    ).fetch_all(&pool).await.unwrap();
    assert_eq!(indexes.len(), 2);
    assert_eq!(indexes[0].0, "idx_ciam_identity_links_external_subject");
    assert!(indexes[0].1.contains("UNIQUE"));
    assert!(indexes[0].1.contains("WHERE verified = 1"));
    assert_eq!(indexes[1].0, "idx_ciam_identity_links_user");
    assert!(
        indexes[1]
            .1
            .contains("realm_id, user_id, linked_at_epoch_seconds DESC")
    );
    // Enforce the new FK and verified uniqueness at the database boundary.
    for (id, user, verified) in [("bad-owner", "missing", 0), ("duplicate", "live", 1)] {
        assert!(sqlx::query(
            "INSERT INTO ciam_identity_links VALUES (?, 'realm', ?, 'google', 'subject', NULL, '{}', 300, ?)",
        ).bind(id).bind(user).bind(verified).execute(&pool).await.is_err());
    }
    sqlx::query("INSERT INTO ciam_identity_links VALUES ('another-unverified', 'realm', 'live', 'google', 'subject', NULL, '{}', 300, 0)")
        .execute(&pool).await.unwrap();
    // Exercise the FK directly on this deliberately partial legacy schema.
    sqlx::query("DELETE FROM users WHERE id = 'live'")
        .execute(&pool)
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ciam_identity_links")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        count, 0,
        "deletion must cascade verified and unverified links"
    );
    pool.close().await;
}

#[tokio::test]
async fn test_polling_grant_target_migration_defaults_existing_rows() {
    let url = db_url();
    let repo = SqlRepository::connect(&url).await.unwrap();
    let pool = sqlx::AnyPool::connect(&url).await.unwrap();
    for sql in [
        include_str!("../../migrations/20250101000001_initial_schema.sql"),
        include_str!("../../migrations/20250618000002_device_authorization_grants.sql"),
        include_str!("../../migrations/20250618000011_ciba_grants.sql"),
        include_str!("../../migrations/20250618000025_device_authorization_polling.sql"),
        include_str!("../../migrations/20250618000026_ciba_polling.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    }
    sqlx::query("INSERT INTO realms (id, tenant_id, issuer, created_at) VALUES ('test', 'tenant', 'https://id.example.com', 1)").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO clients (id, realm_id, client_id, client_type, redirect_uris, grant_types) VALUES ('registration', 'test', 'client', 'public', '[]', '[]')").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO device_authorization_grants (device_code_hash, user_code, client_id, realm_id, scopes, expires_at, created_at) VALUES ('device', 'user-code', 'client', 'test', '[\"read\"]', 3000, 1)").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO backchannel_authentication_grants (auth_req_id_hash, client_id, realm_id, login_hint, scopes, expires_at, created_at) VALUES ('ciba', 'client', 'test', 'user@example.com', '[\"read\"]', 3000, 1)").execute(&pool).await.unwrap();
    sqlx::raw_sql(include_str!(
        "../../migrations/20261026000001_grant_targets.sql"
    ))
    .execute(&pool)
    .await
    .unwrap();
    for sql in [
        include_str!("../../migrations/20250630000004_token_family_refresh_deadline.sql"),
        include_str!("../../migrations/20261212000003_verified_claims_selectors.sql"),
        include_str!("../../migrations/20250618000029_ciam_records.sql"),
        include_str!("../../migrations/20261215000001_client_registration_fence.sql"),
        include_str!("../../migrations/20261215000002_client_registration_access_tokens.sql"),
        "INSERT INTO users (id, realm_id) VALUES ('user', 'test');
         INSERT INTO token_families (id, user_id, client_id, realm_id, current_refresh_hash, issued_at, client_registration_id) VALUES
             ('old', 'user', 'client', 'test', 'a', 1, ''), ('bound', 'user', 'client', 'test', 'b', 1, 'original');
         INSERT INTO access_tokens (jti, user_id, client_id, realm_id, expires_at, issued_at, client_registration_id) VALUES
             ('old', 'user', 'absent', 'test', 3000, 1, ''), ('bound', 'user', 'client', 'test', 3000, 1, 'original');
         INSERT INTO par_requests (request_uri, client_id, realm_id, params_json, expires_at, created_at) VALUES ('uri', 'client', 'test', '{}', 3000, 1);
         INSERT INTO ciam_consent_grants (id, realm_id, user_id, client_id, granted_claims_json, granted_at_epoch_seconds) VALUES ('consent', 'test', 'user', 'client', '[]', 1);",
        include_str!("../../migrations/20261215000003_registration_explicit_form.sql"),
        include_str!("../../migrations/20261225000001_ciba_notification_token.sql"),
        include_str!("../../migrations/20261225000002_grant_denial.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    }
    for query in [
        "SELECT client_registration_id, revoked FROM access_tokens ORDER BY jti",
        "SELECT client_registration_id, revoked FROM token_families ORDER BY id",
    ] {
        let rows: Vec<(Option<String>, i64)> =
            sqlx::query_as(query).fetch_all(&pool).await.unwrap();
        assert_eq!(rows, [(Some("original".into()), 0), (None, 1)]);
    }
    let terminal: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM par_requests WHERE used = 1 AND client_registration_id IS NULL)
              + (SELECT COUNT(*) FROM ciam_consent_grants WHERE revoked = 1 AND client_registration_id IS NULL)",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(terminal, 2);
    let device = repo
        .get_device_authorization_grant("device")
        .await
        .unwrap()
        .unwrap();
    assert!(device.consumed && device.client_registration_id.is_none());
    assert!(device.resource.is_empty() && device.audience.is_empty());
    assert_eq!(device.scopes, ["read"]);
    let ciba = repo
        .get_backchannel_authentication_grant("ciba")
        .await
        .unwrap()
        .unwrap();
    assert!(ciba.consumed && ciba.client_registration_id.is_none());
    assert!(ciba.client_notification_token.is_none());
    assert!(ciba.resource.is_empty() && ciba.audience.is_empty());
    assert_eq!(ciba.scopes, ["read"]);
    sqlx::raw_sql(r#"UPDATE device_authorization_grants SET audience = '"QZX"' WHERE device_code_hash = 'device'; UPDATE backchannel_authentication_grants SET resource = '"QZX"' WHERE auth_req_id_hash = 'ciba';"#)
        .execute(&pool)
        .await
        .unwrap();
    let clean = |error: qid_core::QidError| !error.message().contains("QZX");
    assert!(clean(
        repo.get_device_authorization_grant("device")
            .await
            .unwrap_err()
    ));
    assert!(clean(
        repo.get_backchannel_authentication_grant("ciba")
            .await
            .unwrap_err()
    ));
    pool.close().await;
    repo.close().await;
}

#[tokio::test]
async fn test_audit_retention_legacy_stream_identity_migration() {
    for sentinel_realm in [None, Some("__global__")] {
        let url = db_url();
        let repo = SqlRepository::connect(&url).await.unwrap();
        let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
        sqlx::raw_sql(include_str!(
            "../../migrations/20250618000007_audit_retention_config.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let configs = [
            ("__global__", sentinel_realm, 90),
            ("global", Some("global"), 30),
            ("realm-a", Some("realm-a"), 60),
            ("realm:realm-a", Some("realm:realm-a"), 45),
        ]
        .map(|(key, realm, days)| {
            (
                key,
                AuditRetentionConfig {
                    realm_id: realm.map(str::to_owned),
                    retention_days: days,
                    legal_hold: days == 90,
                    updated_by: "legacy-admin".into(),
                    reason: "preserve legacy values".into(),
                    updated_at: 123,
                },
            )
        });
        for (key, config) in &configs {
            sqlx::query("INSERT INTO audit_retention_configs (stream_id, realm_id, retention_days, legal_hold, updated_by, reason, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
                .bind(key).bind(&config.realm_id).bind(config.retention_days as i64)
                .bind(i64::from(config.legal_hold)).bind(&config.updated_by)
                .bind(&config.reason).bind(config.updated_at as i64)
                .execute(&pool).await.unwrap();
        }
        let mut tx = pool.begin().await.unwrap();
        sqlx::raw_sql(include_str!(
            "../../migrations/20261030000001_audit_retention_stream_identity.sql"
        ))
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM audit_retention_configs")
                .fetch_one(&pool)
                .await
                .unwrap(),
            configs.len() as i64
        );
        for (_, expected) in &configs {
            let realm = expected.realm_id.as_deref().map(RealmId::from);
            assert_eq!(
                repo.get_audit_retention_config(realm.as_ref())
                    .await
                    .unwrap(),
                Some(expected.clone())
            );
        }
        // The previously unrepresentable other stream can now be stored without
        // overwriting the migrated sentinel incumbent.
        let other = AuditRetentionConfig {
            realm_id: if sentinel_realm.is_none() {
                Some("__global__".into())
            } else {
                None
            },
            ..configs[0].1.clone()
        };
        repo.set_audit_retention_config(&other).await.unwrap();
        let incumbent_realm = sentinel_realm.map(RealmId::from);
        assert_eq!(
            repo.get_audit_retention_config(incumbent_realm.as_ref())
                .await
                .unwrap(),
            Some(configs[0].1.clone())
        );
        pool.close().await;
        repo.close().await;
    }
}

#[tokio::test]
async fn existing_ssf_streams_migrate_as_inbound_only() {
    let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
    for sql in [
        include_str!("../../migrations/20250628000001_ssf_streams.sql"),
        "INSERT INTO ssf_streams VALUES ('realm', 'peer', '{}', '[]', 'https://peer.example.com', '{}', 'ES256', 'receiver', 'active', 1, 1)",
        include_str!("../../migrations/20261215000004_ssf_outbound_transmission.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    }
    let outbound: i32 = sqlx::query_scalar("SELECT outbound_transmission FROM ssf_streams")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(outbound, 0);
}

#[tokio::test]
async fn sql_ssf_stream_with_malformed_delivery_is_an_error_not_null() {
    let url = db_url();
    let repo = SqlRepository::connect(&url)
        .await
        .expect("connect fixture database");
    repo.migrate().await.expect("migrate fixture database");
    repo.upsert_ssf_stream(&qid_storage::SsfStreamRecord {
        realm_id: "realm-ssf".to_string(),
        stream_id: "stream-1".to_string(),
        delivery_json: serde_json::json!({"url": "https://example.com/ssf"}),
        events_requested: vec!["session-revoked".to_string()],
        outbound_transmission: true,
        transmitter_issuer: "https://transmitter.example.com".to_string(),
        transmitter_jwks_json: serde_json::json!({"keys": []}),
        transmitter_alg: "ES256".to_string(),
        audience: "receiver".to_string(),
        status: "active".to_string(),
        created_at: 1,
        updated_at: 1,
    })
    .await
    .expect("store SSF stream failed");

    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("connect fixture pool");
    sqlx::query("UPDATE ssf_streams SET delivery_json = 'not json' WHERE stream_id = $1")
        .bind("stream-1")
        .execute(&pool)
        .await
        .expect("corrupt stored delivery_json");
    pool.close().await;

    let error = repo
        .list_ssf_streams("realm-ssf")
        .await
        .expect_err("malformed stored JSON must fail closed");
    assert!(
        matches!(error, qid_core::QidError::Storage { .. }),
        "expected a storage error, got {error:?}"
    );
    repo.close().await;
}
