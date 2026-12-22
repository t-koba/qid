use super::*;

#[test]
fn legacy_admin_elevation_json_defaults_source_session_to_none() {
    let legacy = serde_json::json!({"id":"legacy-elevation","tenant_id":"legacy-tenant","admin_id":"legacy-admin","acr":null,"amr":[],"elevation_expires_at":1_700_000_100u64,"created_at":1_700_000_001u64});
    let elevation: qid_core::models::AdminElevation =
        serde_json::from_value(legacy).expect("legacy elevation without provenance must load");
    assert_eq!(elevation.source_session_id, None);
}
#[tokio::test]
async fn file_admin_elevation_source_session_survives_reopen_and_legacy_omission() {
    use qid_core::models::{Admin, AdminElevation};
    use qid_storage::{AdminRepository, FileRepository};
    let dir = std::env::temp_dir().join(format!("qid-admin-elevation-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).expect("create isolated file repo directory");
    let path = dir
        .join("repository.json")
        .to_str()
        .expect("UTF-8 path")
        .to_string();
    let admin = Admin {
        id: "file-elevation-admin".into(),
        tenant_id: "file-elevation-tenant".into(),
        subject: "file-elevation-owner".into(),
        roles: vec!["admin".into()],
        created_at: 1_700_000_000,
    };
    let elevation = AdminElevation {
        id: "file-elevation".into(),
        tenant_id: admin.tenant_id.clone(),
        admin_id: admin.id.clone(),
        source_session_id: Some("browser-session-file".into()),
        acr: Some("phr".into()),
        amr: vec!["webauthn".into()],
        elevation_expires_at: 1_700_000_100,
        created_at: 1_700_000_001,
    };
    let first = FileRepository::new(&path).await.expect("open file repo");
    first.migrate().await.expect("migrate file repo");
    first.upsert_admin(&admin).await.expect("store admin");
    first
        .store_admin_elevation(&elevation)
        .await
        .expect("store elevation");
    drop(first);
    let reopened = FileRepository::new(&path).await.expect("reopen file repo");
    reopened.migrate().await.expect("migrate reopened repo");
    let stored = reopened
        .get_admin_elevation(&elevation.id)
        .await
        .expect("load reopened elevation")
        .expect("elevation persists");
    assert_eq!(
        stored.source_session_id.as_deref(),
        Some("browser-session-file")
    );
    drop(reopened);
    let state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read store")).expect("parse store");
    let mut legacy_store = state["store"].clone();
    legacy_store["admin_elevations"][&elevation.id]
        .as_object_mut()
        .expect("elevation object")
        .remove("source_session_id");
    let legacy_path = dir.join("legacy.json");
    std::fs::write(
        &legacy_path,
        serde_json::to_vec(&legacy_store).expect("encode legacy state"),
    )
    .expect("write legacy state");
    std::fs::remove_file(&path).expect("remove current store before conversion");
    qid_storage::migrate_legacy_file_store(&legacy_path, std::path::Path::new(&path))
        .expect("convert legacy store");
    let legacy = FileRepository::new(&path).await.expect("open legacy repo");
    legacy.migrate().await.expect("migrate legacy repo");
    let stored = legacy
        .get_admin_elevation(&elevation.id)
        .await
        .expect("load legacy elevation")
        .expect("legacy elevation persists");
    assert_eq!(stored.source_session_id, None);
    drop(legacy);
    std::fs::remove_dir_all(dir).expect("cleanup isolated file repo");
}
#[tokio::test]
async fn legacy_sql_admin_elevation_migrates_with_source_session_unavailable() {
    use qid_core::models::{Admin, AdminElevation};
    use qid_storage::{AdminRepository, SqlRepository};
    let dir = std::env::temp_dir().join(format!("qid-admin-elevation-sql-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).expect("create isolated SQL directory");
    let path = dir
        .join("repository.db")
        .to_str()
        .expect("UTF-8 DB path")
        .to_string();
    let url = format!("sqlite:{path}");
    let repo = SqlRepository::connect(&url)
        .await
        .expect("connect SQL repository");
    repo.migrate().await.expect("run fresh migrations");
    let admin = Admin {
        id: "legacy-sql-admin".into(),
        tenant_id: "legacy-sql-tenant".into(),
        subject: "legacy-sql-owner".into(),
        roles: vec!["admin".into()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&admin)
        .await
        .expect("store legacy SQL admin");
    let elevation = AdminElevation {
        id: "legacy-sql-elevation".into(),
        tenant_id: admin.tenant_id,
        admin_id: admin.id,
        source_session_id: None,
        acr: None,
        amr: Vec::new(),
        elevation_expires_at: 1_700_000_100,
        created_at: 1_700_000_001,
    };
    repo.store_admin_elevation(&elevation)
        .await
        .expect("store SQL elevation");
    repo.close().await;
    let pool = sqlx::any::AnyPoolOptions::new()
        .connect(&url)
        .await
        .expect("open legacy SQL DB");
    sqlx::query("ALTER TABLE admin_elevations DROP COLUMN source_session_id")
        .execute(&pool)
        .await
        .expect("restore legacy table shape");
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 20261031000001")
        .execute(&pool)
        .await
        .expect("mark provenance migration unapplied");
    pool.close().await;
    let migrated = SqlRepository::connect(&url)
        .await
        .expect("reconnect legacy SQL DB");
    migrated
        .migrate()
        .await
        .expect("apply provenance migration to legacy DB");
    let stored = migrated
        .get_admin_elevation(&elevation.id)
        .await
        .expect("load migrated legacy elevation")
        .expect("legacy SQL elevation remains");
    assert_eq!(stored.source_session_id, None);
    migrated.close().await;
    std::fs::remove_dir_all(dir).expect("cleanup isolated SQL directory");
}

#[tokio::test]
async fn service_account_legacy_file_ambiguity_fails_closed_without_changes() {
    use qid_core::error::QidError;
    use qid_core::models::ServiceAccount;
    use qid_storage::{FileRepository, ServiceAccountRepository};

    let dir = std::env::temp_dir().join(format!("qid-service-legacy-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.create_service_account(&ServiceAccount {
        id: "realm-record".into(),
        realm_id: "realm".into(),
        client_id: "realm-client".into(),
        description: Some("first principal".into()),
        created_at: 1,
    })
    .await
    .unwrap();
    drop(repo);
    let mut fixture: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut second = fixture["store"]["service_accounts"]["realm-record"].clone();
    second["id"] = "second-principal".into();
    second["description"] = "preserve this principal too".into();
    fixture["store"]["service_accounts"]["second-principal"] = second;
    let before = serde_json::to_vec(&fixture).unwrap();
    std::fs::write(&path, &before).unwrap();
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    assert!(matches!(
        repo.get_service_account_by_client_id("realm", "realm-client")
            .await,
        Err(QidError::Conflict { .. })
    ));
    let accounts = repo.list_service_accounts("realm").await.unwrap();
    assert_eq!(accounts.len(), 2);
    for account in &accounts {
        assert_eq!(
            serde_json::to_value(account).unwrap(),
            fixture["store"]["service_accounts"][&account.id]
        );
    }
    let attempt = ServiceAccount {
        id: "third-principal".into(),
        ..accounts[0].clone()
    };
    assert!(matches!(
        repo.create_service_account(&attempt).await,
        Err(QidError::Conflict { .. })
    ));
    assert!(
        repo.get_service_account_by_client_id("another-realm", "realm-client")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.get_service_account_by_client_id("realm", "absent")
            .await
            .unwrap()
            .is_none()
    );
    drop(repo);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn service_account_identity_migration_preserves_duplicates_and_retries_after_external_repair()
{
    use qid_storage::{ServiceAccountRepository, SqlRepository};
    use std::borrow::Cow;

    const VERSION: i64 = 20261101000001;
    let dir = std::env::temp_dir().join(format!("qid-service-migration-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite:{}", dir.join("legacy.db").display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    // Build a real pre-uniqueness database, with its historical migration ledger.
    let mut legacy = sqlx::migrate!("./migrations");
    legacy.migrations = Cow::Owned(
        legacy
            .iter()
            .filter(|m| m.version < VERSION)
            .cloned()
            .collect(),
    );
    legacy.run(&pool).await.unwrap();
    sqlx::query("INSERT INTO service_accounts (id, realm_id, client_id, description, created_at) VALUES ('first', 'realm', 'client', 'first principal', 1), ('second', 'realm', 'client', 'second principal', 2), ('foreign', 'other-realm', 'client', 'independent principal', 3)")
        .execute(&pool).await.unwrap();
    let read_rows = || {
        sqlx::query_as::<_, (String, String, String, Option<String>, i64)>(
            "SELECT id, realm_id, client_id, description, created_at FROM service_accounts ORDER BY id",
        )
    };
    let before = read_rows().fetch_all(&pool).await.unwrap();
    let ledger_before: Vec<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap();
    for _ in 0..2 {
        let error = repo
            .migrate()
            .await
            .expect_err("legacy ambiguity must block migration")
            .to_string();
        assert!(
            error.contains("duplicate service_accounts realm_id/client_id"),
            "{error}"
        );
        assert!(
            error.contains("repair externally and retry migration"),
            "{error}"
        );
        assert_eq!(read_rows().fetch_all(&pool).await.unwrap(), before);
        assert_eq!(
            sqlx::query_as::<_, (i64, Vec<u8>)>(
                "SELECT version, checksum FROM _sqlx_migrations ORDER BY version"
            )
            .fetch_all(&pool)
            .await
            .unwrap(),
            ledger_before
        );
        assert_eq!(sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM sqlite_master WHERE name = 'idx_service_accounts_realm_client_unique'"
        ).fetch_one(&pool).await.unwrap(), 0);
    }
    // Deliberate test-side operator repair changes only an identity binding,
    // retaining both principals and every other field. The product never chooses.
    sqlx::query(
        "UPDATE service_accounts SET client_id = 'explicitly-repaired-client' WHERE id = 'second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let repaired = read_rows().fetch_all(&pool).await.unwrap();
    let mut expected = before;
    expected.iter_mut().find(|row| row.0 == "second").unwrap().2 =
        "explicitly-repaired-client".into();
    assert_eq!(repaired, expected);
    repo.migrate().await.expect("retry after explicit repair");
    repo.migrate().await.expect("migration is idempotent");
    assert_eq!(read_rows().fetch_all(&pool).await.unwrap(), repaired);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 20261101000001 AND success = 1"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    let incumbent = repo
        .get_service_account_by_client_id("realm", "client")
        .await
        .unwrap()
        .unwrap();
    let duplicate = qid_core::models::ServiceAccount {
        id: "refused".into(),
        ..incumbent
    };
    assert!(matches!(
        repo.create_service_account(&duplicate).await,
        Err(qid_core::error::QidError::Conflict { .. })
    ));
    assert_eq!(read_rows().fetch_all(&pool).await.unwrap(), repaired);
    pool.close().await;
    repo.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn custom_domain_legacy_file_uppercase_collision_preserves_incumbent() {
    use qid_core::models::CustomDomain;
    use qid_storage::{FileRepository, SaasRepository};

    let dir = std::env::temp_dir().join(format!("qid-domain-legacy-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.json");
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/realm_store.json")).unwrap();
    let mut domain = fixture["custom_domains"]["realm-record"].clone();
    domain["hostname"] = "LOGIN.Example.COM".into();
    domain["dns_challenge_name"] = "_qid.login.example.com".into();
    domain["dns_challenge_value"] = "legacy-proof".into();
    let empty = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    empty.migrate().await.unwrap();
    drop(empty);
    let current: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut store = current["store"].clone();
    store["realm_tenants"] = serde_json::json!({"realm": "tenant", "other-realm": "other-tenant"});
    store["custom_domains"]["realm-record"] = domain;
    let legacy_path = dir.join("legacy.json");
    std::fs::write(&legacy_path, serde_json::to_vec(&store).unwrap()).unwrap();
    std::fs::remove_file(&path).unwrap();
    qid_storage::migrate_legacy_file_store(&legacy_path, &path).unwrap();
    let before = std::fs::read(&path).unwrap();
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    let incumbent = repo.list_custom_domains("tenant").await.unwrap();
    assert_eq!(incumbent.len(), 1);
    assert_eq!(incumbent[0].hostname, "LOGIN.Example.COM");
    for (tenant, realm) in [("tenant", "realm"), ("other-tenant", "other-realm")] {
        let attempt = CustomDomain {
            id: "refused".into(),
            tenant_id: tenant.into(),
            realm_id: realm.into(),
            hostname: "login.example.com".into(),
            ..incumbent[0].clone()
        };
        // Canonical input and valid ownership must reach the hostname guard.
        attempt.validate().unwrap();
        let error = repo.store_custom_domain(&attempt).await.unwrap_err();
        assert!(error.to_string().contains("hostname already exists"));
        assert_eq!(repo.list_custom_domains("tenant").await.unwrap(), incumbent);
        assert!(
            repo.list_custom_domains("other-tenant")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn custom_domain_hostname_migration_preserves_duplicates_and_retries_after_external_repair() {
    use qid_core::tenant::{RealmId, TenantId};
    use qid_storage::{RealmRepository, SaasRepository, SqlRepository};
    use std::borrow::Cow;

    const VERSION: i64 = 20261101000002;
    let dir = std::env::temp_dir().join(format!("qid-domain-migration-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite:{}", dir.join("legacy.db").display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    let mut legacy = sqlx::migrate!("./migrations");
    legacy.migrations = Cow::Owned(
        legacy
            .iter()
            .filter(|m| m.version < VERSION)
            .cloned()
            .collect(),
    );
    legacy.run(&pool).await.unwrap();
    for (tenant, realm) in [("tenant", "realm"), ("other-tenant", "other-realm")] {
        repo.create_realm(
            &TenantId::from(tenant),
            &RealmId::from(realm),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    sqlx::query("INSERT INTO custom_domains (id, tenant_id, realm_id, hostname, certificate_ref, verified, verification_status, dns_challenge_name, dns_challenge_value) VALUES ('first', 'tenant', 'realm', 'LOGIN.Example.COM', 'first-cert', 0, 'pending', '_qid.login.example.com', 'first-proof'), ('second', 'other-tenant', 'other-realm', 'login.example.com', 'second-cert', 0, 'pending', '_qid.login.example.com', 'second-proof')")
        .execute(&pool).await.unwrap();
    // Compare every stored domain field, not only the colliding hostname.
    let read_rows = || {
        sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                String,
                i64,
                String,
                Option<String>,
                Option<String>,
                Option<i64>,
                Option<i64>,
                Option<i64>,
            ),
        >(
            "SELECT id, tenant_id, realm_id, hostname, certificate_ref, verified, verification_status, dns_challenge_name, dns_challenge_value, certificate_expires_at, certificate_renew_after, last_verified_at FROM custom_domains ORDER BY id",
        )
    };
    let before = read_rows().fetch_all(&pool).await.unwrap();
    let ledger_before: Vec<(i64, Vec<u8>, i64)> =
        sqlx::query_as("SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap();
    for _ in 0..2 {
        let error = repo.migrate().await.unwrap_err().to_string();
        assert!(error.contains("duplicate LOWER(hostname)"), "{error}");
        assert!(
            error.contains("repair externally; retry migration"),
            "{error}"
        );
        assert_eq!(read_rows().fetch_all(&pool).await.unwrap(), before);
        assert_eq!(
            sqlx::query_as::<_, (i64, Vec<u8>, i64)>(
                "SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version"
            )
            .fetch_all(&pool)
            .await
            .unwrap(),
            ledger_before
        );
        let index_count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM sqlite_master WHERE name = 'idx_custom_domains_hostname_lower_unique'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(index_count, 0);
    }
    // Only this explicit test-side repair changes a binding; retain both rows.
    sqlx::query("UPDATE custom_domains SET hostname = 'repaired.example.com' WHERE id = 'second'")
        .execute(&pool)
        .await
        .unwrap();
    let mut repaired = before;
    repaired.iter_mut().find(|row| row.0 == "second").unwrap().3 = "repaired.example.com".into();
    assert_eq!(read_rows().fetch_all(&pool).await.unwrap(), repaired);
    repo.migrate().await.expect("retry after explicit repair");
    repo.migrate().await.expect("migration is idempotent");
    assert_eq!(read_rows().fetch_all(&pool).await.unwrap(), repaired);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 20261101000002 AND success = 1"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    let incumbent = repo.list_custom_domains("tenant").await.unwrap().remove(0);
    for (tenant, realm) in [("tenant", "realm"), ("other-tenant", "other-realm")] {
        let attempt = qid_core::models::CustomDomain {
            id: "refused".into(),
            tenant_id: tenant.into(),
            realm_id: realm.into(),
            hostname: "login.example.com".into(),
            ..incumbent.clone()
        };
        attempt.validate().unwrap();
        assert!(matches!(
            repo.store_custom_domain(&attempt).await,
            Err(qid_core::error::QidError::Storage { .. })
        ));
        assert_eq!(read_rows().fetch_all(&pool).await.unwrap(), repaired);
    }
    // Bypass model validation to prove the index itself rejects case variants
    // on both insert and update, without overwriting either incumbent.
    for sql in [
        "INSERT INTO custom_domains (id, tenant_id, realm_id, hostname, certificate_ref, verified) VALUES ('raw', 'other-tenant', 'other-realm', 'Login.Example.Com', 'raw-cert', 0)",
        "UPDATE custom_domains SET hostname = 'Login.Example.Com' WHERE id = 'second'",
    ] {
        assert!(
            sqlx::query(sql)
                .execute(&pool)
                .await
                .unwrap_err()
                .as_database_error()
                .unwrap()
                .is_unique_violation()
        );
        assert_eq!(read_rows().fetch_all(&pool).await.unwrap(), repaired);
    }
    pool.close().await;
    repo.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn ciam_identity_link_concurrent_subject_holds_in_both_backends() {
    let file = support::file_repo("ownership-contract-ciam-link-race").await;
    support::assert_ciam_identity_link_concurrent_subject(&file).await;
    let sql = support::sql_repo().await;
    support::assert_ciam_identity_link_concurrent_subject(&sql).await;
    sql.close().await;
}

#[tokio::test]
async fn webauthn_legacy_file_raw_id_ambiguity_fails_closed_without_changes() {
    use qid_core::{error::QidError, models::WebAuthnCredential};
    use qid_storage::{CredentialRepository, FileRepository};

    let dir = std::env::temp_dir().join(format!("qid-webauthn-legacy-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    let credential = WebAuthnCredential {
        id: "first".into(),
        user_id: "alice".into(),
        credential_id: vec![1],
        public_key: vec![2],
        counter: 7,
        aaguid: vec![3; 16],
        device_name: Some("Alice key".into()),
        created_at: 1,
    };
    repo.store_webauthn_credential(&credential).await.unwrap();
    assert_eq!(
        serde_json::to_value(repo.get_webauthn_credentials("alice").await.unwrap()).unwrap(),
        serde_json::json!([credential])
    );
    assert!(
        repo.get_webauthn_credentials("bob")
            .await
            .unwrap()
            .is_empty()
    );
    drop(repo);

    // Seed an old file directly: distinct records and users share one raw ID.
    let mut fixture: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    fixture["store"]["webauthn_credentials"]["bob"] = serde_json::json!([WebAuthnCredential {
        id: "second".into(),
        user_id: "bob".into(),
        public_key: vec![4],
        counter: 9,
        aaguid: vec![5; 16],
        device_name: Some("Bob key".into()),
        created_at: 2,
        ..credential
    }]);
    let before = serde_json::to_vec_pretty(&fixture).unwrap();
    std::fs::write(&path, &before).unwrap();

    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    for user in ["alice", "bob", "absent"] {
        assert!(matches!(
            repo.get_webauthn_credentials(user).await,
            Err(QidError::Conflict { .. })
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    drop(repo);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn webauthn_duplicate_record_id_counter_update_fails_without_changes() {
    use qid_core::{error::QidError, models::WebAuthnCredential};
    use qid_storage::{CredentialRepository, FileRepository};

    let dir = std::env::temp_dir().join(format!("qid-webauthn-record-id-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    let first = WebAuthnCredential {
        id: "shared-record".into(),
        user_id: "alice".into(),
        credential_id: vec![1],
        public_key: vec![2],
        counter: 7,
        aaguid: vec![3; 16],
        device_name: Some("first key".into()),
        created_at: 1,
    };
    repo.store_webauthn_credential(&first).await.unwrap();
    drop(repo);

    let second = WebAuthnCredential {
        credential_id: vec![4],
        public_key: vec![5],
        counter: 9,
        device_name: Some("second key".into()),
        created_at: 2,
        ..first.clone()
    };
    let mut fixture: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    fixture["store"]["webauthn_credentials"]["alice"] = serde_json::json!([first, second]);
    let before = serde_json::to_vec_pretty(&fixture).unwrap();
    std::fs::write(&path, &before).unwrap();

    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    assert!(matches!(
        repo.accept_webauthn_credential_counter("alice", "shared-record", &[1], 11)
            .await,
        Err(QidError::Conflict { .. })
    ));
    let stored = repo.get_webauthn_credentials("alice").await.unwrap();
    assert_eq!(stored.iter().map(|c| c.counter).collect::<Vec<_>>(), [7, 9]);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    drop(repo);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn webauthn_raw_id_migration_preserves_duplicates_and_retries_after_external_repair() {
    use qid_core::tenant::{RealmId, TenantId};
    use qid_storage::{RealmRepository, SqlRepository};
    use std::borrow::Cow;

    const VERSION: i64 = 20261105000001;
    let dir = std::env::temp_dir().join(format!("qid-webauthn-migration-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite:{}", dir.join("legacy.db").display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    let mut legacy = sqlx::migrate!("./migrations");
    legacy.migrations = Cow::Owned(
        legacy
            .iter()
            .filter(|m| m.version < VERSION)
            .cloned()
            .collect(),
    );
    legacy.run(&pool).await.unwrap();
    repo.create_realm(
        &TenantId::from("tenant"),
        &RealmId::from("realm"),
        "https://webauthn-migration.example.com",
        None,
    )
    .await
    .unwrap();
    sqlx::query("INSERT INTO users (id, realm_id) VALUES ('alice', 'realm'), ('bob', 'realm')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO credentials_webauthn (id, user_id, credential_id, public_key, counter, aaguid, device_name, created_at) VALUES ('first', 'alice', 'AQ==', 'Ag==', 7, 'Aw==', 'Alice key', 1), ('second', 'bob', 'AQ==', 'BA==', 9, 'BQ==', 'Bob key', 2)")
        .execute(&pool).await.unwrap();
    // Snapshot every credential and ledger field, not just the duplicate ID.
    let read_rows = || {
        sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                String,
                i64,
                String,
                Option<String>,
                i64,
            ),
        >(
            "SELECT id, user_id, credential_id, public_key, counter, aaguid, device_name, created_at FROM credentials_webauthn ORDER BY id",
        )
    };
    let read_ledger = || {
        sqlx::query_as::<_, (i64, String, String, i64, Vec<u8>, i64)>(
            "SELECT version, description, CAST(installed_on AS TEXT), success, checksum, execution_time FROM _sqlx_migrations ORDER BY version",
        )
    };
    let before = read_rows().fetch_all(&pool).await.unwrap();
    let ledger_before = read_ledger().fetch_all(&pool).await.unwrap();
    let error = repo.migrate().await.unwrap_err().to_string();
    assert!(error.contains("duplicate credential_id"), "{error}");
    assert!(
        error.contains("inspect/repair externally; retry"),
        "{error}"
    );
    assert_eq!(read_rows().fetch_all(&pool).await.unwrap(), before);
    assert_eq!(read_ledger().fetch_all(&pool).await.unwrap(), ledger_before);
    let index_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE name = 'idx_credentials_webauthn_credential_id_unique'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(index_count, 0, "failed migration retained its unique index");

    // This is an explicit test/operator repair, never migration-side selection.
    sqlx::query("UPDATE credentials_webauthn SET credential_id = 'Bg==' WHERE id = 'second'")
        .execute(&pool)
        .await
        .unwrap();
    let repaired = read_rows().fetch_all(&pool).await.unwrap();
    repo.migrate().await.unwrap();
    assert_eq!(read_rows().fetch_all(&pool).await.unwrap(), repaired);
    let ledger_after = read_ledger().fetch_all(&pool).await.unwrap();
    assert_eq!(&ledger_after[..ledger_before.len()], &ledger_before);
    assert!(ledger_after.len() > ledger_before.len());
    assert!(ledger_after.iter().any(|e| e.0 == VERSION && e.3 == 1));
    // Prove the migrated index itself, independent of repository checks.
    assert!(
        sqlx::query("UPDATE credentials_webauthn SET credential_id = 'AQ==' WHERE id = 'second'")
            .execute(&pool)
            .await
            .unwrap_err()
            .as_database_error()
            .unwrap()
            .is_unique_violation()
    );
    assert_eq!(read_rows().fetch_all(&pool).await.unwrap(), repaired);
    pool.close().await;
    repo.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn file_legacy_cross_tenant_app_catalog_reference_blocks_connector_delete() {
    use qid_storage::{FileRepository, SaasRepository};

    let dir = std::env::temp_dir().join(format!("qid-legacy-connector-ref-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.json");
    let empty = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    empty.migrate().await.unwrap();
    drop(empty);

    let mut store: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    store["store"]["marketplace_connectors"]["connector-a"] = serde_json::json!({
        "id": "connector-a",
        "tenant_id": "tenant-a",
        "provider": "example",
        "connector_type": "scim",
        "config_json": {},
        "enabled": true
    });
    store["store"]["app_catalog_entries"]["entry-b"] = serde_json::json!({
        "id": "entry-b",
        "tenant_id": "tenant-b",
        "realm_id": "realm-b",
        "display_name": "Legacy entry",
        "category": "other",
        "oidc_client_id": null,
        "saml_entity_id": null,
        "scim_enabled": false,
        "marketplace_connector_id": "connector-a"
    });
    let initial = serde_json::to_vec(&store).unwrap();
    std::fs::write(&path, &initial).unwrap();

    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.delete_app_catalog_entry("tenant-a", "entry-b")
        .await
        .expect("foreign tenant must not delete app catalog entry");
    repo.delete_app_catalog_entry("tenant-a", "missing")
        .await
        .expect("missing app catalog entry delete is a no-op");
    assert_eq!(
        repo.list_app_catalog_entries("tenant-b")
            .await
            .unwrap()
            .len(),
        1,
        "foreign and missing IDs must leave the catalog row intact"
    );
    let before = std::fs::read(&path).unwrap();
    let error = repo
        .delete_marketplace_connector("tenant-a", "connector-a")
        .await
        .expect_err("legacy cross-tenant connector reference must block deletion");
    assert!(
        matches!(error, qid_core::error::QidError::Storage { .. }),
        "referenced connector deletion must retain Storage classification, got {error:?}"
    );
    assert_eq!(
        repo.list_marketplace_connectors("tenant-a")
            .await
            .unwrap()
            .len(),
        1,
        "owner connector must remain intact"
    );
    let entries = repo.list_app_catalog_entries("tenant-b").await.unwrap();
    assert_eq!(entries.len(), 1, "legacy catalog row must remain intact");
    assert_eq!(
        entries[0].marketplace_connector_id.as_deref(),
        Some("connector-a")
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "refused deletion must not change persisted legacy rows"
    );
    drop(repo);
    std::fs::remove_dir_all(&dir).unwrap();
}
