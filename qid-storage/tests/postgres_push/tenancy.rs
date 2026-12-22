use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_realm_deletion_is_tenant_bound_across_locked_id_reuse() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL realm deletion: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    let options: PgConnectOptions = url.parse().expect("valid PostgreSQL test URL");
    let pool = PgPool::connect_with(options.clone()).await.unwrap();
    let app = format!("qid-realm-delete-{}", ulid::Ulid::new());
    let repo = SqlRepository::connect(&repository_url(&options, &app, "read committed"))
        .await
        .unwrap();
    repo.migrate().await.unwrap();
    let realm = format!("realm-delete-{}", ulid::Ulid::new());
    let id = realm.clone().into();
    let tenant_a = "tenant-a".into();
    let tenant_b = "tenant-b".into();
    let issuer = format!("https://{realm}.example");
    repo.create_realm(&tenant_a, &id, &issuer, None)
        .await
        .unwrap();
    let user = User {
        id: format!("user-{}", ulid::Ulid::new()),
        realm_id: realm.clone(),
        email: None,
        email_verified: false,
        display_name: Some("Replacement B".into()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await.unwrap();

    // Hold the old row while a stale A deletion enters its UPDATE. It must
    // block before touching any children, then recheck the vanished owner row.
    let mut lock = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM realms WHERE id = $1 FOR UPDATE")
        .bind(&realm)
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    let stale = repo.delete_realm(&id, &tenant_a);
    let replace = async {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM pg_stat_activity WHERE application_name = $1 AND wait_event_type = 'Lock' AND query LIKE 'UPDATE realms%'",
                ).bind(&app).fetch_one(&pool).await.unwrap();
                if waiting == 1 { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("realm deletion must lock its tenant-qualified parent first");
        assert!(repo.get_user_by_id(&user.id).await.unwrap().is_some());
        // Controlled parent deletion while holding its lock makes the waiter
        // exercise PostgreSQL's READ COMMITTED row recheck (not just a pre-read).
        sqlx::query("DELETE FROM realms WHERE id = $1")
            .bind(&realm)
            .execute(&mut *lock)
            .await
            .unwrap();
        lock.commit().await.unwrap();
        repo.create_realm(&tenant_b, &id, &issuer, None)
            .await
            .unwrap();
        repo.create_user(&user).await.unwrap();
    };
    let (deleted, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(stale, replace)
    })
    .await
    .expect("stale deletion and recreation must finish");
    deleted.unwrap();

    let account = ServiceAccount {
        id: format!("service-{}", ulid::Ulid::new()),
        client_id: "replacement-client".into(),
        realm_id: realm.clone(),
        description: Some("B non-FK live data".into()),
        created_at: now_seconds(),
    };
    // Fixture SQL keeps unrelated service-account CRUD placeholder portability
    // outside this realm-deletion slice; root/user setup uses Repository APIs.
    sqlx::query("INSERT INTO service_accounts (id, client_id, realm_id, description, created_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(&account.id).bind(&account.client_id).bind(&account.realm_id)
        .bind(&account.description).bind(account.created_at as i32)
        .execute(&pool).await.unwrap();
    // Also cover a request whose authorization preceded a fully committed B.
    repo.delete_realm(&id, &tenant_a).await.unwrap();
    assert_eq!(
        repo.get_realm_tenant(&id).await.unwrap().as_deref(),
        Some("tenant-b")
    );
    assert_eq!(repo.get_realm_issuer(&id).await.unwrap(), Some(issuer));
    assert_eq!(
        serde_json::to_value(repo.get_user_by_id(&user.id).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(&user).unwrap()
    );
    let stored: (String, String, String, Option<String>, i32) = sqlx::query_as(
        "SELECT id, client_id, realm_id, description, created_at FROM service_accounts WHERE id = $1",
    ).bind(&account.id).fetch_one(&pool).await.unwrap();
    assert_eq!(
        stored,
        (
            account.id.clone(),
            account.client_id.clone(),
            realm.clone(),
            account.description.clone(),
            account.created_at as i32
        )
    );
    repo.delete_realm(&id, &tenant_b).await.unwrap();
    assert!(repo.get_realm_tenant(&id).await.unwrap().is_none());
    assert!(repo.get_user_by_id(&user.id).await.unwrap().is_none());
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM service_accounts WHERE id = $1")
        .bind(&account.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(remaining, 0);
    repo.delete_realm(&id, &tenant_b).await.unwrap();
    repo.close().await;
    pool.close().await;
}

#[tokio::test]
async fn postgres_realm_creation_clears_legacy_non_fk_orphans() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL realm reuse: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    let options: PgConnectOptions = url.parse().expect("valid PostgreSQL test URL");
    let pool = PgPool::connect_with(options.clone()).await.unwrap();
    let repo = SqlRepository::connect(&repository_url(
        &options,
        "qid-realm-reuse",
        "read committed",
    ))
    .await
    .unwrap();
    repo.migrate().await.unwrap();
    let realm = format!("realm-reuse-{}", ulid::Ulid::new());
    let peer = format!("{realm}-peer");
    let id = realm.clone().into();
    let issuer = format!("https://{realm}.example");
    let peer_issuer = format!("https://{peer}.example");
    for (scope, issuer) in [(&realm, &issuer), (&peer, &peer_issuer)] {
        repo.create_realm(&"tenant-a".into(), &scope.clone().into(), issuer, None)
            .await
            .unwrap();
        // Non-FK legacy data/history only. Keep unrelated CRUD placeholder
        // portability outside this slice; parent creation uses Repository APIs.
        for statement in include_str!("../fixtures/realm_seed.sql")
            .lines()
            .filter(|s| {
                [
                    "service_accounts",
                    "ciam_brands",
                    "audit_events",
                    "audit_retention_configs",
                    "siem_delivery_queue",
                    "marketplace_connectors",
                    "relationship_tuples",
                ]
                .iter()
                .any(|table| s.starts_with(&format!("INSERT INTO {table} (")))
            })
        {
            // Scope is a fixed prefix plus a generated ULID and optional peer suffix.
            sqlx::raw_sql(sqlx::AssertSqlSafe(
                statement.replace("'realm", &format!("'{scope}")),
            ))
            .execute(&pool)
            .await
            .unwrap();
        }
    }
    let counts_sql = format!(
        "{} ORDER BY resource",
        include_str!("../fixtures/realm_counts.sql").replace('?', "$1")
    );
    let counts_query = || sqlx::query_as(sqlx::AssertSqlSafe(counts_sql.as_str()));
    let before: Vec<(String, i64)> = counts_query().bind(&peer).fetch_all(&pool).await.unwrap();
    sqlx::query("DELETE FROM realms WHERE id = $1")
        .bind(&realm)
        .execute(&pool)
        .await
        .unwrap();
    let orphans: Vec<(String, i64)> = counts_query().bind(&realm).fetch_all(&pool).await.unwrap();
    for table in ["service_accounts", "ciam_brands"] {
        assert_eq!(orphans.iter().find(|(t, _)| t == table).unwrap().1, 1);
    }
    // Unknown deletion is still unauthorized; issuer/ID conflicts must not
    // clean either the orphaned target or the incumbent peer.
    repo.delete_realm(&id, &"tenant-a".into()).await.unwrap();
    for (candidate, candidate_issuer) in [(&id, &peer_issuer), (&peer.clone().into(), &issuer)] {
        assert!(matches!(
            repo.create_realm(&"tenant-b".into(), candidate, candidate_issuer, None)
                .await,
            Err(qid_core::QidError::Conflict { .. })
        ));
        let remaining: Vec<(String, i64)> =
            counts_query().bind(&realm).fetch_all(&pool).await.unwrap();
        assert_eq!(remaining, orphans);
        let remaining: Vec<(String, i64)> =
            counts_query().bind(&peer).fetch_all(&pool).await.unwrap();
        assert_eq!(remaining, before);
    }
    repo.create_realm(&"tenant-b".into(), &id, &issuer, None)
        .await
        .unwrap();
    assert_eq!(
        repo.get_realm_tenant(&id).await.unwrap().as_deref(),
        Some("tenant-b")
    );
    let remaining: Vec<(String, i64)> = counts_query().bind(&realm).fetch_all(&pool).await.unwrap();
    for (table, count) in remaining {
        assert_eq!(count, i64::from(table == "realms"), "{table}");
    }
    let remaining: Vec<(String, i64)> = counts_query().bind(&peer).fetch_all(&pool).await.unwrap();
    assert_eq!(remaining, before);
    for scope in [&realm, &peer] {
        for statement in [
            "SELECT COUNT(*) FROM audit_events WHERE realm_id = $1",
            "SELECT COUNT(*) FROM audit_retention_configs WHERE realm_id = $1",
            "SELECT COUNT(*) FROM siem_delivery_queue WHERE realm_id = $1",
            "SELECT COUNT(*) FROM marketplace_connectors WHERE id = $1 || '-record'",
            "SELECT COUNT(*) FROM relationship_tuples WHERE namespace = $1",
        ] {
            let count: i64 = sqlx::query_scalar(statement)
                .bind(scope)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(count, 1, "{statement}");
        }
    }
    repo.delete_realm(&id, &"tenant-b".into()).await.unwrap();
    repo.delete_realm(&peer.clone().into(), &"tenant-a".into())
        .await
        .unwrap();
    for scope in [&realm, &peer] {
        for statement in [
            "DELETE FROM audit_events WHERE realm_id = $1",
            "DELETE FROM audit_retention_configs WHERE realm_id = $1",
            "DELETE FROM siem_delivery_queue WHERE realm_id = $1",
            "DELETE FROM marketplace_connectors WHERE id = $1 || '-record'",
            "DELETE FROM relationship_tuples WHERE namespace = $1",
        ] {
            sqlx::query(statement)
                .bind(scope)
                .execute(&pool)
                .await
                .unwrap();
        }
    }
    repo.close().await;
    pool.close().await;
}
