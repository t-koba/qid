#![cfg(test)]

//! Server-backed storage evidence. CI supplies a disposable database; local
//! runs skip unless QID_TEST_POSTGRES_URL is set. Never use a production database.
//! Push verification booleans stand in for signatures already checked by qid-mfa.
use qid_core::{QidError, QidResult, models::*, util::now_seconds};
use qid_storage::{SqlRepository, prelude::*};
use sqlx::{ConnectOptions, PgPool, Postgres, Transaction, postgres::PgConnectOptions};
use std::{future::Future, time::Duration};

fn registration(realm: &str, user: &str) -> PushRegistrationChallenge {
    let now = now_seconds();
    PushRegistrationChallenge {
        authenticator: PushAuthenticator {
            id: ulid::Ulid::new().to_string(),
            realm_id: realm.into(),
            user_id: user.into(),
            destination: "disposable-test-destination".into(),
            device_name: "Test Phone".into(),
            device_platform: "android".into(),
            public_jwk: PushPublicJwk::OKP {
                crv: "Ed25519".into(),
                x: "public-test-key".into(),
            },
            created_at: now,
            revoked_at: None,
        },
        nonce_verifier: "a".repeat(64),
        expires_at: now + 3600,
        max_attempts: 2,
        attempt_count: 0,
    }
}

fn login(a: &PushAuthenticator) -> PushLoginChallenge {
    let now = now_seconds();
    PushLoginChallenge {
        id: ulid::Ulid::new().to_string(),
        realm_id: a.realm_id.clone(),
        user_id: a.user_id.clone(),
        authenticator_id: a.id.clone(),
        purpose: PushPurpose::PasswordLogin,
        nonce_verifier: "b".repeat(64),
        browser_binding_verifier: "c".repeat(64),
        resend_admitted_at: Vec::new(),
        created_at: now,
        expires_at: now + 600,
        max_attempts: 2,
        attempt_count: 0,
        decision: None,
        decided_at: None,
        consumed_at: None,
    }
}

async fn enroll(repo: &SqlRepository, realm: &str, user: &str) -> PushAuthenticator {
    let c = registration(realm, user);
    assert!(
        repo.try_issue_push_registration(&c, 100, 86400)
            .await
            .unwrap()
    );
    assert!(
        repo.attempt_push_registration(&c, true, now_seconds())
            .await
            .unwrap()
    );
    repo.get_push_authenticator(&realm.into(), user, &c.authenticator.id)
        .await
        .unwrap()
        .unwrap()
}

async fn issue(repo: &SqlRepository, a: &PushAuthenticator) -> PushLoginChallenge {
    let c = login(a);
    assert!(repo.try_issue_push_login(&c, 100, 86400).await.unwrap());
    c
}

async fn row_lock<'a>(pool: &'a PgPool, a: &PushAuthenticator) -> Transaction<'a, Postgres> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM push_authenticators WHERE id = $1 FOR UPDATE")
        .bind(&a.id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx
}

// The control connection holds the relevant advisory/row lock until BOTH
// independent repository sessions are waiting inside PostgreSQL. No scheduler
// timing assumptions, shared SQLite connection, or process-local mutex race.
async fn contend(
    pool: &PgPool,
    app: &str,
    lock: Transaction<'_, Postgres>,
    left: impl Future<Output = QidResult<bool>>,
    right: impl Future<Output = QidResult<bool>>,
) -> (bool, bool) {
    let release = async {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let waiting: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM pg_stat_activity WHERE application_name = $1 AND wait_event_type = 'Lock'",
                ).bind(app).fetch_one(pool).await.unwrap();
                if waiting == 2 { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("both repository sessions must contend on a database lock");
        lock.commit().await.unwrap();
    };
    let (a, b, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(left, right, release)
    })
    .await
    .expect("push database race must complete without deadlock");
    (a.unwrap(), b.unwrap())
}

async fn quota_lock<'a>(
    pool: &'a PgPool,
    realm: &str,
    user: &str,
    purpose: &str,
) -> Transaction<'a, Postgres> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(serde_json::json!([realm, user, purpose]).to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

fn repository_url(options: &PgConnectOptions, app: &str, isolation: &str) -> String {
    // PgConnectOptions::to_url_lossy omits application_name and custom options.
    let mut url = options.to_url_lossy();
    let startup_options = format!(
        "-c default_transaction_isolation={}",
        isolation.replace(' ', r"\ ")
    );
    url.query_pairs_mut()
        .append_pair("application_name", app)
        .append_pair("options", &startup_options);
    url.to_string()
}

#[test]
fn postgres_repository_url_retains_application_name_and_isolation() {
    let options: PgConnectOptions = "postgres://qid_test:qid_test@localhost/qid_test"
        .parse()
        .unwrap();
    let url = repository_url(&options, "qid-push-test", "repeatable read");
    let parsed: PgConnectOptions = url.parse().unwrap();

    assert_eq!(parsed.get_application_name(), Some("qid-push-test"));
    assert_eq!(
        parsed.get_options(),
        Some(r"-c default_transaction_isolation=repeatable\ read")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_push_quota_and_row_lock_invariants() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL push evidence: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
    let app = format!("qid-push-{}", ulid::Ulid::new());
    let options: PgConnectOptions = url.parse().expect("valid PostgreSQL test URL");
    let pool = PgPool::connect_with(options.clone()).await.unwrap();
    // Deliberately hostile session default: admission must explicitly use READ
    // COMMITTED so a waiter sees the winner's insert after the advisory lock.
    let quota_url = repository_url(&options, &app, "repeatable read");
    let probe = PgPool::connect(quota_url.as_str()).await.unwrap();
    let isolation: String = sqlx::query_scalar("SHOW default_transaction_isolation")
        .fetch_one(&probe)
        .await
        .unwrap();
    assert_eq!(isolation, "repeatable read");
    probe.close().await;
    let first = SqlRepository::connect(quota_url.as_str()).await.unwrap();
    first.migrate().await.unwrap();
    let second = SqlRepository::connect(quota_url.as_str()).await.unwrap();
    let realm = format!("realm-{}", ulid::Ulid::new());
    let user = format!("user-{}", ulid::Ulid::new());
    first
        .create_realm(
            &ulid::Ulid::new().to_string().into(),
            &realm.clone().into(),
            "https://id.example.com",
            None,
        )
        .await
        .unwrap();
    first
        .create_user(&User {
            id: user.clone(),
            realm_id: realm.clone(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();

    sqlx::query("INSERT INTO credentials_password (user_id, hash, algorithm) VALUES ($1, $2, $3)")
        .bind(&user)
        .bind("disposable-original-hash")
        .bind("argon2id")
        .execute(&pool)
        .await
        .unwrap();
    let rehashed = PasswordCredential {
        user_id: user.clone(),
        hash: "disposable-replacement-hash".into(),
        algorithm: "argon2id".into(),
    };
    first
        .update_password_credential_in_realm(&rehashed, &realm)
        .await
        .unwrap();
    let stored_hash: String =
        sqlx::query_scalar("SELECT hash FROM credentials_password WHERE user_id = $1")
            .bind(&user)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_hash, rehashed.hash);

    let a = registration(&realm, &user);
    let b = registration(&realm, &user);
    let lock = quota_lock(&pool, &realm, &user, "registration").await;
    let result = contend(
        &pool,
        &app,
        lock,
        first.try_issue_push_registration(&a, 1, 86400),
        second.try_issue_push_registration(&b, 1, 86400),
    )
    .await;
    assert_ne!(
        result.0, result.1,
        "exactly one registration fits the quota"
    );
    let winner = if result.0 { &a } else { &b };
    assert!(
        first
            .attempt_push_registration(winner, true, now_seconds())
            .await
            .unwrap()
    );
    let auth = first
        .get_push_authenticator(&realm.clone().into(), &user, &winner.authenticator.id)
        .await
        .unwrap()
        .unwrap();
    let a = login(&auth);
    let b = login(&auth);
    let lock = quota_lock(&pool, &realm, &user, "password_login").await;
    let result = contend(
        &pool,
        &app,
        lock,
        first.try_issue_push_login(&a, 1, 86400),
        second.try_issue_push_login(&b, 1, 86400),
    )
    .await;
    assert_ne!(result.0, result.1, "exactly one login fits the quota");
    // Resends and initial sends share the same advisory lock and event quota,
    // even with a hostile REPEATABLE READ default on these pooled sessions.
    let c = if result.0 { &a } else { &b };
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let next = login(&auth);
    let nonce = qid_core::util::sha256_hex(b"resend nonce");
    let lock = quota_lock(&pool, &realm, &user, "password_login").await;
    let (resent, issued) = contend(
        &pool,
        &app,
        lock,
        async {
            first
                .try_resend_push_login(c, &c.browser_binding_verifier, &nonce, 2, 86400, 1)
                .await
                .map(|challenge| challenge.is_some())
        },
        second.try_issue_push_login(&next, 2, 86400),
    )
    .await;
    assert_ne!(
        resent, issued,
        "one last send admission, shared across send types"
    );
    let stored = first
        .get_push_login(&realm.clone().into(), &user, &c.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.resend_admitted_at.len(), usize::from(resent));
    if resent {
        assert_eq!(stored.nonce_verifier, nonce);
        assert!(
            !second
                .attempt_push_login(c, Some(PushDecision::Approve), now_seconds())
                .await
                .unwrap()
        );
    }
    first.close().await;
    second.close().await;

    // Row mutation races use READ COMMITTED, including if the supplied test DB
    // has a different default. Each repository owns an independent pool.
    let row_url = repository_url(&options, &app, "read committed");
    let first = SqlRepository::connect(row_url.as_str()).await.unwrap();
    let second = SqlRepository::connect(row_url.as_str()).await.unwrap();
    let c = issue(&first, &auth).await;
    let lock = row_lock(&pool, &auth).await;
    let (approved, denied) = contend(
        &pool,
        &app,
        lock,
        first.attempt_push_login(&c, Some(PushDecision::Approve), now_seconds()),
        second.attempt_push_login(&c, Some(PushDecision::Deny), now_seconds()),
    )
    .await;
    assert_ne!(approved, denied);
    let stored = first
        .get_push_login(&realm.clone().into(), &user, &c.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.attempt_count, 1);
    assert_eq!(
        stored.decision,
        Some(if approved {
            PushDecision::Approve
        } else {
            PushDecision::Deny
        })
    );
    assert!(
        !second
            .attempt_push_login(&c, Some(PushDecision::Approve), now_seconds())
            .await
            .unwrap()
    );

    // Concurrent invalid signatures cannot lose an attempt update or exceed the cap.
    let mut c = login(&auth);
    c.max_attempts = 1;
    assert!(first.try_issue_push_login(&c, 100, 86400).await.unwrap());
    let lock = row_lock(&pool, &auth).await;
    let result = contend(
        &pool,
        &app,
        lock,
        first.attempt_push_login(&c, None, now_seconds()),
        second.attempt_push_login(&c, None, now_seconds()),
    )
    .await;
    assert_ne!(result.0, result.1);
    assert_eq!(
        first
            .get_push_login(&realm.clone().into(), &user, &c.id)
            .await
            .unwrap()
            .unwrap()
            .attempt_count,
        1
    );
    assert!(
        !first
            .attempt_push_login(&c, Some(PushDecision::Approve), now_seconds())
            .await
            .unwrap()
    );

    let c = issue(&first, &auth).await;
    assert!(
        first
            .attempt_push_login(&c, Some(PushDecision::Approve), now_seconds())
            .await
            .unwrap()
    );
    let lock = row_lock(&pool, &auth).await;
    let result = contend(
        &pool,
        &app,
        lock,
        first.redeem_push_login(&c, &c.browser_binding_verifier, now_seconds()),
        second.redeem_push_login(&c, &c.browser_binding_verifier, now_seconds()),
    )
    .await;
    assert_ne!(
        result.0, result.1,
        "an approved challenge is redeemed exactly once"
    );
    assert!(
        first
            .get_push_login(&realm.clone().into(), &user, &c.id)
            .await
            .unwrap()
            .unwrap()
            .consumed_at
            .is_some()
    );
    assert!(
        !first
            .redeem_push_login(&c, &c.browser_binding_verifier, now_seconds())
            .await
            .unwrap()
    );

    // Either operation may get the authenticator row lock first. A decision or
    // redemption before revocation is valid, but none may succeed afterwards.
    for redeem in [false, true] {
        let auth = enroll(&first, &realm, &user).await;
        let c = issue(&first, &auth).await;
        if redeem {
            assert!(
                first
                    .attempt_push_login(&c, Some(PushDecision::Approve), now_seconds())
                    .await
                    .unwrap()
            );
        }
        let lock = row_lock(&pool, &auth).await;
        let operation = async {
            if redeem {
                first
                    .redeem_push_login(&c, &c.browser_binding_verifier, now_seconds())
                    .await
            } else {
                first
                    .attempt_push_login(&c, Some(PushDecision::Approve), now_seconds())
                    .await
            }
        };
        let (used, revoked) = contend(
            &pool,
            &app,
            lock,
            operation,
            second.revoke_push_authenticator(&realm.clone().into(), &user, &auth.id, now_seconds()),
        )
        .await;
        assert!(revoked);
        let stored = first
            .get_push_login(&realm.clone().into(), &user, &c.id)
            .await
            .unwrap()
            .unwrap();
        if redeem {
            assert_eq!(stored.consumed_at.is_some(), used);
        } else {
            assert_eq!(stored.decision.is_some(), used);
        }
        assert!(
            first
                .get_push_authenticator(&realm.clone().into(), &user, &auth.id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at
                .is_some()
        );
        assert!(
            !first
                .attempt_push_login(&c, Some(PushDecision::Approve), now_seconds())
                .await
                .unwrap()
        );
        assert!(
            !second
                .redeem_push_login(&c, &c.browser_binding_verifier, now_seconds())
                .await
                .unwrap()
        );
        assert!(
            first
                .try_issue_push_login(&login(&auth), 100, 86400)
                .await
                .is_err()
        );
    }
    first.close().await;
    second.close().await;
    pool.close().await;
}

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
        for statement in include_str!("fixtures/realm_seed.sql").lines().filter(|s| {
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
        }) {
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
        include_str!("fixtures/realm_counts.sql").replace('?', "$1")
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

#[tokio::test]
async fn postgres_scim_unchanged_preserves_updated_at() {
    use qid_storage::ScimMutation;

    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL SCIM no-op evidence: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    let pool = PgPool::connect(&url).await.unwrap();
    let id = format!("scim-unchanged-{}", ulid::Ulid::new());
    let realm = id.clone().into();
    let tenant = id.clone().into();
    repo.create_realm(&tenant, &realm, &format!("https://{id}.example.com"), None)
        .await
        .unwrap();
    let user = ScimUser {
        id: id.clone(),
        realm_id: id.clone(),
        external_id: None,
        user_name: "alice".into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    };
    let group = ScimGroup {
        id: id.clone(),
        realm_id: id.clone(),
        external_id: None,
        display_name: "Team".into(),
        members_json: serde_json::json!([]),
    };
    repo.create_scim_user(&user).await.unwrap();
    repo.create_scim_group(&group).await.unwrap();
    // Use a sentinel so an accidental UPDATE is observable in the same second.
    for sql in [
        "UPDATE scim_users SET updated_at = 1 WHERE id = $1",
        "UPDATE scim_groups SET updated_at = 1 WHERE id = $1",
    ] {
        assert_eq!(
            sqlx::query(sql)
                .bind(&id)
                .execute(&pool)
                .await
                .unwrap()
                .rows_affected(),
            1
        );
    }
    let result = repo
        .mutate_scim_user(
            &id,
            Box::new(|current| {
                assert_eq!(current, &user);
                Ok(ScimMutation::Unchanged)
            }),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!result.changed);
    assert_eq!(result.resource, user);
    let result = repo
        .mutate_scim_group(
            &id,
            Box::new(|current| {
                assert_eq!(current, &group);
                Ok(ScimMutation::Unchanged)
            }),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!result.changed);
    assert_eq!(result.resource, group);
    for sql in [
        "SELECT updated_at::BIGINT FROM scim_users WHERE id = $1",
        "SELECT updated_at::BIGINT FROM scim_groups WHERE id = $1",
    ] {
        let stamp: i64 = sqlx::query_scalar(sql)
            .bind(&id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stamp, 1);
    }
    repo.delete_realm(&realm, &tenant).await.unwrap();
    repo.close().await;
    pool.close().await;
}

#[tokio::test]
async fn postgres_scim_batch_rolls_back_on_later_insert_failure() {
    use qid_core::tenant::{RealmId, TenantId};
    use qid_storage::ScimCreate;

    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL SCIM batch rollback: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
    let repo = SqlRepository::connect(&url)
        .await
        .unwrap_or_else(|_| panic!("could not connect to PostgreSQL test database"));
    repo.migrate().await.unwrap();

    let suffix = ulid::Ulid::new();
    let tenant = TenantId::from(format!("tenant-{suffix}"));
    let realm = RealmId::from(format!("scim-batch-{suffix}"));
    repo.create_realm(
        &tenant,
        &realm,
        &format!("https://{suffix}.example.com"),
        None,
    )
    .await
    .unwrap();
    let prior = ScimUser {
        id: format!("user-{suffix}"),
        realm_id: realm.as_str().into(),
        external_id: None,
        user_name: "original".into(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    };
    repo.create_scim_user(&prior).await.unwrap();
    let group = ScimGroup {
        id: format!("group-{suffix}"),
        realm_id: realm.as_str().into(),
        external_id: None,
        display_name: "Staged team".into(),
        members_json: serde_json::json!([]),
    };
    let duplicate = ScimUser {
        user_name: "replacement".into(),
        ..prior.clone()
    };
    let batch = repo
        .create_scim_batch(&[ScimCreate::Group(&group), ScimCreate::User(&duplicate)])
        .await;
    let staged = repo.get_scim_group(&group.id).await;
    let stored = repo.get_scim_user(&prior.id).await;
    let cleanup = repo.delete_realm(&realm, &tenant).await;
    repo.close().await;

    let failure = batch.expect_err("the second insert must conflict on the existing user ID");
    assert_eq!(failure.index, Some(1));
    assert!(matches!(failure.error, QidError::Conflict { .. }));
    assert!(staged.unwrap().is_none(), "the staged group must roll back");
    assert_eq!(stored.unwrap(), Some(prior));
    cleanup.unwrap();
}

#[tokio::test]
async fn postgres_scim_filtered_pages_follow_field_comparison_rules() {
    use qid_core::{
        models::{ScimGroup, ScimUser},
        tenant::{RealmId, TenantId},
    };
    use qid_storage::{
        ScimCustomFilter, ScimCustomFilterKind, ScimCustomFilterValue, ScimCustomSubstringFilter,
        ScimDeviceRecord, ScimEnterpriseAttribute, ScimEventSubscriptionRecord, ScimGroupAttribute,
        ScimGroupFilter, ScimGroupSort, ScimListFilter,
        ScimNumericComparison::{Ge, Gt, Le, Lt},
        ScimNumericFilter, ScimNumericKind,
        ScimSubstring::{Contains, EndsWith, StartsWith},
        ScimUserAttribute, ScimUserFilter, ScimUserSort,
    };
    use sqlx::AssertSqlSafe;

    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL SCIM evidence: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();

    let suffix = ulid::Ulid::new().to_string();
    let tenant = TenantId::from(format!("tenant-{suffix}"));
    let realm = RealmId::from(format!("scim-filter-{suffix}"));
    repo.create_realm(
        &tenant,
        &realm,
        &format!("https://{suffix}.example.com"),
        None,
    )
    .await
    .unwrap();
    let foreign_realm = RealmId::from(format!("scim-filter-foreign-{suffix}"));
    let foreign_tenant = TenantId::from(format!("tenant-foreign-{suffix}"));
    repo.create_realm(
        &foreign_tenant,
        &foreign_realm,
        &format!("https://foreign-{suffix}.example.com"),
        None,
    )
    .await
    .unwrap();

    let external_id = format!("external-{suffix}");
    let department = format!(
        "R&D 'and' {}{}{} 東京 Café_%",
        char::from(92).to_string().repeat(2),
        '\0',
        '\u{1}'
    );
    const CUSTOM_SCHEMA: &str = "urn:example:scim:2.0:team'sprofile";
    let custom = format!("{department} \" ' OR '1'='1 \0");
    let custom_case_mismatch = custom.to_ascii_lowercase();
    let custom_sentinel_mismatch = custom.replace('\0', "\u{1}0");
    let huge: serde_json::Value = serde_json::from_str("1.01e99999999999999999999999").unwrap();
    let negative_huge: serde_json::Value =
        serde_json::from_str("-1.01e99999999999999999999999").unwrap();
    let amount: serde_json::Value = serde_json::from_str("0.10000000000000000001").unwrap();
    let other_amount: serde_json::Value = serde_json::from_str("0.10000000000000000002").unwrap();
    for (id, owner, value) in [
        (
            format!("{suffix}-user-b"),
            realm.clone(),
            Some(department.clone()),
        ),
        (
            format!("{suffix}-user-a"),
            realm.clone(),
            Some(department.clone()),
        ),
        (
            format!("{suffix}-user-other"),
            foreign_realm.clone(),
            Some(department.clone()),
        ),
        (
            format!("{suffix}-user-no-match"),
            realm.clone(),
            Some(String::new()),
        ),
    ] {
        let user_external_id =
            (value.as_deref() == Some(department.as_str())).then(|| external_id.clone());
        let custom_fields = if user_external_id.is_some() {
            serde_json::json!({"code": custom, "tags": ["other", custom, custom],
                "folded": ["Maße Café ΟΣ\0Tail", "Maße Café ΟΣ\0Tail"], "amount": amount,
                "enabled": false, "ranks": [null, 0], "label": "\0", "labels": ["", "\0"],
                "magnitudes": [null, negative_huge, [0], huge, "-9e999"]})
        } else {
            serde_json::json!({
                "code": [custom],
                "tags": [[custom], custom_case_mismatch, custom_sentinel_mismatch, 7],
                "folded": "Maße Café ΟΣ\0Tail", "amount": other_amount,
                "enabled": null, "ranks": [], "label": "", "labels": ["", null, ""],
                "magnitudes": [null, [huge], "1e99999999999999999999999"]
            })
        };
        let enterprise = value
            .map(|value| serde_json::json!({"department": value, "division": null, "costCenter": 42}))
            .unwrap_or_else(|| serde_json::json!({}));
        let emails_json = if user_external_id.is_some() {
            serde_json::json!([{"value":"alias@example.test"}, {"value":"MaßeCafé\0@example.test"}])
        } else {
            serde_json::json!([{"value":""}])
        };
        repo.create_scim_user(&ScimUser {
            id: id.clone(),
            realm_id: owner.0.clone(),
            external_id: user_external_id,
            user_name: id,
            name_json: serde_json::json!({}),
            emails_json,
            enterprise_json: enterprise,
            custom_attributes: serde_json::from_value(
                serde_json::json!({"urn:example:profile": {"badge": 7}, (CUSTOM_SCHEMA): custom_fields}),
            )
            .unwrap(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        })
        .await
        .unwrap();
    }
    let email = |value: &str| ScimListFilter::Atom(ScimUserFilter::EmailValue(value.into()));
    let folded_email = email("MASSECAFE\u{301}\0@EXAMPLE.TEST");
    let substring = |op, value: &str| {
        ScimListFilter::Atom(ScimUserFilter::EmailValueSubstring(op, value.into()))
    };
    for (filter, offset, expected_total, expected_id) in [
        (&folded_email, 1, 2, "b"),
        (&email(""), 0, 1, "no-match"),
        (
            &ScimListFilter::Atom(ScimUserFilter::Present(ScimUserAttribute::EmailValue)),
            0,
            2,
            "a",
        ),
        (&substring(Contains, "CAFÉ\0@"), 0, 2, "a"),
        (&substring(StartsWith, "MASSE"), 1, 2, "b"),
        (&substring(EndsWith, "@EXAMPLE.TEST"), 1, 2, "b"),
    ] {
        let (total, page) = repo
            .list_filtered_scim_users(&realm, filter, offset, 1)
            .await
            .unwrap();
        assert_eq!(total, expected_total);
        assert_eq!(page[0].id, format!("{suffix}-user-{expected_id}"));
    }
    assert_eq!(repo.count_scim_users(&realm).await.unwrap(), 3);
    let users = repo.list_scim_users_page(&realm, 0, 10).await.unwrap();
    assert_eq!(
        users[0].custom_attributes["urn:example:profile"]["badge"],
        7
    );
    for (sort, expected) in [
        (ScimUserSort::IdDescending, ["no-match", "b", "a"]),
        (
            ScimUserSort::ExternalId { descending: false },
            ["a", "b", "no-match"],
        ),
        (
            ScimUserSort::ExternalId { descending: true },
            ["no-match", "a", "b"],
        ),
    ] {
        let (total, page) = repo
            .query_scim_users(&realm, None, sort, 0, 3)
            .await
            .unwrap();
        assert_eq!(total, 3);
        assert_eq!(
            page.into_iter().map(|user| user.id).collect::<Vec<_>>(),
            expected.map(|id| format!("{suffix}-user-{id}"))
        );
    }
    use ScimCustomFilterKind::{CaselessString, Decimal, ExactString};
    use serde_json::json;
    let equivalent_amount: serde_json::Value =
        serde_json::from_str("10000000000000000001e-20").unwrap();
    let equality = [
        ("code", false, ExactString, json!(custom), 2),
        ("tags", true, ExactString, json!(custom), 2),
        (
            "tags",
            true,
            ExactString,
            json!(custom.split('\0').next().unwrap()),
            0,
        ),
        ("tags", true, ExactString, json!("7"), 0),
        (
            "folded",
            true,
            CaselessString,
            json!("MASSE CAFE\u{301} οσ\0tail"),
            2,
        ),
        ("folded", true, CaselessString, json!("MASSE CAFÉ οσ"), 0),
        ("amount", false, Decimal, equivalent_amount.clone(), 2),
        ("amount", false, Decimal, other_amount, 1),
    ]
    .map(|(attribute, multi, kind, value, total)| {
        let predicate = ScimCustomFilter::Eq(ScimCustomFilterValue::new(kind, &value).unwrap());
        (attribute, multi, predicate, total)
    });
    let inequality = [
        ("code", false, ExactString, json!(custom), 0),
        ("code", false, ExactString, json!(custom_case_mismatch), 2),
        ("labels", true, ExactString, json!(""), 2),
        ("ranks", true, ScimCustomFilterKind::Integer, json!(0), 0),
        (
            "folded",
            true,
            CaselessString,
            json!("MASSE CAFE\u{301} οσ\0tail"),
            0,
        ),
        (
            "folded",
            true,
            ExactString,
            json!("MASSE CAFE\u{301} οσ\0tail"),
            2,
        ),
        ("amount", false, Decimal, equivalent_amount, 1),
        ("missing", false, ExactString, json!(""), 0),
    ]
    .map(|(attribute, multi, kind, value, total)| {
        let predicate = ScimCustomFilter::Ne(ScimCustomFilterValue::new(kind, &value).unwrap());
        (attribute, multi, predicate, total)
    });
    let presence = [
        ("code", false),
        ("folded", true),
        ("enabled", false),
        ("ranks", true),
        ("label", false),
        ("labels", true),
    ]
    .map(|(attribute, multi)| (attribute, multi, ScimCustomFilter::Present, 2));
    let decimal = |op, raw: &str| {
        ScimCustomFilter::Range(
            ScimNumericFilter::new(
                ScimNumericKind::Decimal,
                op,
                &serde_json::from_str(raw).unwrap(),
            )
            .unwrap(),
        )
    };
    let ranges = [
        ("amount", false, decimal(Gt, "0.10000000000000000001"), 1),
        ("amount", false, decimal(Lt, "0.10000000000000000002"), 2),
        (
            "magnitudes",
            true,
            decimal(Ge, "1.010e99999999999999999999999"),
            2,
        ),
        (
            "magnitudes",
            true,
            decimal(Le, "-1.010e99999999999999999999999"),
            2,
        ),
    ];
    let substring = |op, exact, literal: &str| {
        ScimCustomFilter::Substring(ScimCustomSubstringFilter::new(op, exact, literal))
    };
    let substrings = [
        (
            "code",
            false,
            substring(Contains, true, "\" ' OR '1'='1 \0"),
            2,
        ),
        ("code", false, substring(Contains, true, r"\u0000"), 0),
        (
            "tags",
            true,
            substring(StartsWith, true, "R&D 'and' \\\\\0"),
            2,
        ),
        ("tags", true, substring(EndsWith, true, "OR '1'='1 \0"), 2),
        (
            "folded",
            true,
            substring(StartsWith, false, "MASSE CAFE\u{301}"),
            2,
        ),
        ("folded", true, substring(EndsWith, false, "οσ\0TAIL"), 2),
        ("folded", true, substring(Contains, true, "Cafe\u{301}"), 0),
        ("label", false, substring(Contains, true, ""), 2),
        ("labels", true, substring(EndsWith, false, ""), 2),
    ];
    for (attribute, multi_valued, predicate, expected_total) in equality
        .into_iter()
        .chain(inequality)
        .chain(presence)
        .chain(ranges)
        .chain(substrings)
    {
        let description = format!("{attribute}: {predicate:?}");
        let (total, page) = repo
            .list_filtered_scim_users(
                &realm,
                &ScimListFilter::All(vec![
                    ScimListFilter::Atom(ScimUserFilter::Active(true)),
                    ScimListFilter::Atom(ScimUserFilter::Custom {
                        schema: CUSTOM_SCHEMA.into(),
                        attribute: attribute.into(),
                        multi_valued,
                        predicate,
                    }),
                ]),
                1,
                1,
            )
            .await
            .unwrap();
        assert_eq!(total, expected_total, "{description}");
        if total == 2 {
            assert_eq!(page.len(), 1);
            assert_eq!(page[0].id, format!("{suffix}-user-b"));
        } else {
            assert!(page.is_empty());
        }
    }
    let range_atom = |op, raw| ScimUserFilter::Custom {
        schema: CUSTOM_SCHEMA.into(),
        attribute: "magnitudes".into(),
        multi_valued: true,
        predicate: decimal(op, raw),
    };
    let split = ScimListFilter::All(vec![
        ScimListFilter::Atom(range_atom(Gt, "1e99999999999999999999999")),
        ScimListFilter::Atom(range_atom(Lt, "-1e99999999999999999999999")),
    ]);
    let substring_atom = || ScimUserFilter::Custom {
        schema: CUSTOM_SCHEMA.into(),
        attribute: "folded".into(),
        multi_valued: true,
        predicate: substring(Contains, false, "CAFÉ ΟΣ\0"),
    };
    let either = ScimListFilter::Any(vec![
        ScimListFilter::Atom(substring_atom()),
        ScimListFilter::Atom(ScimUserFilter::UserName(format!("{suffix}-user-no-match"))),
    ]);
    let (total, page) = repo
        .list_filtered_scim_users(&realm, &either, 2, 1)
        .await
        .unwrap();
    assert_eq!(total, 3);
    assert_eq!(page[0].id, format!("{suffix}-user-no-match"));

    // Restore the state of one legacy row whose source predates the projections.
    let pool = PgPool::connect(&url).await.unwrap();
    sqlx::query("UPDATE scim_users SET custom_numeric_bounds_json = NULL, custom_substring_keys_json = NULL WHERE id = $1")
        .bind(&users[0].id)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    repo.migrate().await.unwrap();
    let (total, page) = repo
        .list_filtered_scim_users(&realm, &split, 0, 1)
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(page[0].id, users[0].id);

    let folded = ScimListFilter::Atom(substring_atom());
    let (total, page) = repo
        .list_filtered_scim_users(&realm, &folded, 0, 1)
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(page[0].id, users[0].id);

    let mut updated = users[0].clone();
    updated.custom_attributes.clear();
    repo.update_scim_user(&updated).await.unwrap();
    let (total, page) = repo
        .list_filtered_scim_users(&realm, &split, 0, 1)
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].id, format!("{suffix}-user-b"));
    let (total, page) = repo
        .list_filtered_scim_users(&realm, &folded, 0, 1)
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].id, format!("{suffix}-user-b"));
    assert!(
        repo.get_scim_user(&updated.id)
            .await
            .unwrap()
            .unwrap()
            .custom_attributes
            .is_empty()
    );
    assert_eq!(
        users
            .iter()
            .map(|user| user.id.as_str())
            .collect::<Vec<_>>(),
        [
            format!("{suffix}-user-a"),
            format!("{suffix}-user-b"),
            format!("{suffix}-user-no-match"),
        ]
    );
    assert_eq!(
        repo.get_scim_user(&format!("{suffix}-user-a"))
            .await
            .unwrap()
            .unwrap()
            .user_name,
        format!("{suffix}-user-a")
    );

    let mut updated_user = repo
        .get_scim_user(&format!("{suffix}-user-a"))
        .await
        .unwrap()
        .unwrap();
    updated_user.active = false;
    updated_user.emails_json = serde_json::json!([]);
    repo.update_scim_user(&updated_user).await.unwrap();
    let (total, page) = repo
        .list_filtered_scim_users(&realm, &folded_email, 0, 1)
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].id, format!("{suffix}-user-b"));
    assert!(
        !repo
            .get_scim_user(&updated_user.id)
            .await
            .unwrap()
            .unwrap()
            .active
    );

    let truncated_department = department.split('\0').next().unwrap().to_owned();
    for filter in [
        ScimUserFilter::Enterprise(
            ScimEnterpriseAttribute::Department,
            department.to_uppercase().replace('É', "E\u{301}"),
        ),
        ScimUserFilter::Present(ScimUserAttribute::Enterprise(
            ScimEnterpriseAttribute::Department,
        )),
        ScimUserFilter::Present(ScimUserAttribute::ExternalId),
        ScimUserFilter::ExternalIdSubstring(Contains, "ternal-".into()),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Department,
            Contains,
            "".into(),
        ),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Department,
            Contains,
            department.strip_prefix("R&D ").unwrap().to_owned(),
        ),
        ScimUserFilter::ExternalIdSubstring(StartsWith, "external-".into()),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Department,
            StartsWith,
            department.strip_suffix(" Café_%").unwrap().to_uppercase(),
        ),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Department,
            EndsWith,
            department.strip_prefix("R&D 'and' ").unwrap().into(),
        ),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Department,
            EndsWith,
            "".into(),
        ),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Department,
            Contains,
            "Cafe\u{301}".into(),
        ),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Department,
            EndsWith,
            "Cafe\u{301}_%".into(),
        ),
    ] {
        let filter = ScimListFilter::Atom(filter);
        let (total, page) = repo
            .list_filtered_scim_users(&realm, &filter, 1, 1)
            .await
            .unwrap();
        assert_eq!(total, 2, "{filter:?}");
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].id, format!("{suffix}-user-b"));
    }
    for filter in [
        ScimUserFilter::Enterprise(ScimEnterpriseAttribute::Department, truncated_department),
        ScimUserFilter::IdSubstring(Contains, "\0".into()),
        ScimUserFilter::ExternalId(external_id.to_uppercase()),
        ScimUserFilter::ExternalIdSubstring(Contains, "TERNAL-".into()),
        ScimUserFilter::ExternalIdSubstring(Contains, "\0".into()),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Department,
            Contains,
            "\u{1}0".into(),
        ),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Department,
            Contains,
            "%東京".into(),
        ),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::CostCenter,
            Contains,
            "42".into(),
        ),
        ScimUserFilter::EnterpriseSubstring(ScimEnterpriseAttribute::Division, Contains, "".into()),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Organization,
            Contains,
            "".into(),
        ),
        ScimUserFilter::ExternalIdSubstring(EndsWith, "\0".into()),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Department,
            StartsWith,
            department.replace('\0', "\u{1}0"),
        ),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Department,
            EndsWith,
            department.replace('\0', "\u{1}0"),
        ),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Department,
            EndsWith,
            "Caf%".into(),
        ),
        ScimUserFilter::EnterpriseSubstring(
            ScimEnterpriseAttribute::Division,
            StartsWith,
            "".into(),
        ),
    ] {
        let filter = ScimListFilter::Atom(filter);
        let (total, page) = repo
            .list_filtered_scim_users(&realm, &filter, 0, 10)
            .await
            .unwrap();
        assert_eq!(total, 0, "{filter:?}");
        assert!(page.is_empty());
    }
    // `ne` reuses the `eq` stored-value semantics: only present non-empty
    // values that differ match, and `active ne` is the opposite boolean.
    for (filter, expected) in [
        (
            ScimUserFilter::UserNameNotEqual(format!("{suffix}-USER-A")),
            vec![
                format!("{suffix}-user-b"),
                format!("{suffix}-user-no-match"),
            ],
        ),
        (
            ScimUserFilter::Id(format!("{suffix}-user-a")),
            vec![format!("{suffix}-user-a")],
        ),
        (ScimUserFilter::Id(format!("{suffix}-user-A")), vec![]),
        (ScimUserFilter::Id(format!("{suffix}-user-other")), vec![]),
        (ScimUserFilter::Id("\0".into()), vec![]),
        (
            ScimUserFilter::IdNotEqual("\0".into()),
            vec![
                format!("{suffix}-user-a"),
                format!("{suffix}-user-b"),
                format!("{suffix}-user-no-match"),
            ],
        ),
        (
            ScimUserFilter::ExternalIdNotEqual(external_id.clone()),
            vec![],
        ),
        (
            ScimUserFilter::ExternalIdNotEqual("other".into()),
            vec![format!("{suffix}-user-a"), format!("{suffix}-user-b")],
        ),
        (
            ScimUserFilter::ExternalIdNotEqual("\0".into()),
            vec![format!("{suffix}-user-a"), format!("{suffix}-user-b")],
        ),
        (
            ScimUserFilter::ActiveNotEqual(true),
            vec![format!("{suffix}-user-a")],
        ),
        (
            ScimUserFilter::ActiveNotEqual(false),
            vec![
                format!("{suffix}-user-b"),
                format!("{suffix}-user-no-match"),
            ],
        ),
        (
            ScimUserFilter::EnterpriseNotEqual(
                ScimEnterpriseAttribute::Department,
                department.clone(),
            ),
            vec![],
        ),
        (
            ScimUserFilter::EnterpriseNotEqual(ScimEnterpriseAttribute::Department, "other".into()),
            vec![format!("{suffix}-user-a"), format!("{suffix}-user-b")],
        ),
    ] {
        let description = format!("{filter:?}");
        let (total, page) = repo
            .list_filtered_scim_users(&realm, &ScimListFilter::Atom(filter), 0, 10)
            .await
            .unwrap();
        let mut expected = expected;
        expected.sort();
        let mut ids: Vec<String> = page.iter().map(|user| user.id.clone()).collect();
        ids.sort();
        assert_eq!(total, expected.len(), "{description}");
        assert_eq!(ids, expected, "{description}");
    }

    for (id, owner, name) in [
        (format!("{suffix}-group-b"), realm.clone(), "Research-B"),
        (format!("{suffix}-group-a"), realm.clone(), "Research-A"),
        (
            format!("{suffix}-group-other"),
            foreign_realm.clone(),
            "Research-A",
        ),
        (
            format!("{suffix}-group-no-match"),
            realm.clone(),
            "research",
        ),
    ] {
        repo.create_scim_group(&ScimGroup {
            id,
            realm_id: owner.0.clone(),
            external_id: name.starts_with("Research-").then(|| external_id.clone()),
            display_name: name.to_owned(),
            members_json: if name.starts_with("Research-") {
                json!([{"value":"Maße Café\0Tail"}])
            } else {
                json!([{"value":""}])
            },
        })
        .await
        .unwrap();
    }
    assert_eq!(repo.count_scim_groups(&realm).await.unwrap(), 3);
    let groups = repo.list_scim_groups_page(&realm, 0, 10).await.unwrap();
    assert_eq!(
        groups
            .iter()
            .map(|group| group.id.as_str())
            .collect::<Vec<_>>(),
        [
            format!("{suffix}-group-a"),
            format!("{suffix}-group-b"),
            format!("{suffix}-group-no-match"),
        ]
    );
    assert_eq!(
        repo.get_scim_group(&format!("{suffix}-group-a"))
            .await
            .unwrap()
            .unwrap()
            .display_name,
        "Research-A"
    );

    for (sort, expected) in [
        (ScimGroupSort::IdDescending, ["no-match", "b", "a"]),
        (
            ScimGroupSort::DisplayName { descending: true },
            ["b", "a", "no-match"],
        ),
        (
            ScimGroupSort::ExternalId { descending: false },
            ["a", "b", "no-match"],
        ),
        (
            ScimGroupSort::ExternalId { descending: true },
            ["no-match", "a", "b"],
        ),
    ] {
        let (total, page) = repo
            .query_scim_groups(&realm, None, sort, 0, 3)
            .await
            .unwrap();
        assert_eq!(total, 3);
        assert_eq!(
            page.into_iter().map(|g| g.id).collect::<Vec<_>>(),
            expected.map(|id| format!("{suffix}-group-{id}"))
        );
    }

    let mut updated_group = repo
        .get_scim_group(&format!("{suffix}-group-a"))
        .await
        .unwrap()
        .unwrap();
    updated_group.members_json = json!([{"value":"member"}, {"value":"Maße Café\0Tail"}]);
    repo.update_scim_group(&updated_group).await.unwrap();
    let stored_group = repo
        .get_scim_group(&updated_group.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_group.display_name, updated_group.display_name);
    assert_eq!(stored_group.members_json, updated_group.members_json);

    let (total, page) = repo
        .list_filtered_scim_groups(
            &realm,
            &ScimListFilter::All(vec![
                ScimListFilter::Atom(ScimGroupFilter::DisplayName("RESEARCH-A".to_owned())),
                ScimListFilter::Atom(ScimGroupFilter::ExternalId(external_id.clone())),
            ]),
            0,
            10,
        )
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id, format!("{suffix}-group-a"));
    for filter in [
        ScimGroupFilter::MemberValue("MASSE CAFE\u{301}\0tail".into()),
        ScimGroupFilter::Present(ScimGroupAttribute::MemberValue),
        ScimGroupFilter::Substring(ScimGroupAttribute::MemberValue, Contains, "CAFÉ\0T".into()),
        ScimGroupFilter::Substring(ScimGroupAttribute::MemberValue, StartsWith, "MASSE".into()),
        ScimGroupFilter::Substring(ScimGroupAttribute::MemberValue, EndsWith, "\0TAIL".into()),
        ScimGroupFilter::ExternalId(external_id.clone()),
        ScimGroupFilter::Present(ScimGroupAttribute::ExternalId),
        ScimGroupFilter::Substring(ScimGroupAttribute::DisplayName, Contains, "search-".into()),
        ScimGroupFilter::Substring(ScimGroupAttribute::ExternalId, Contains, "ternal-".into()),
        ScimGroupFilter::Substring(
            ScimGroupAttribute::DisplayName,
            StartsWith,
            "Research-".into(),
        ),
        ScimGroupFilter::Substring(ScimGroupAttribute::ExternalId, EndsWith, suffix.clone()),
    ] {
        let filter = ScimListFilter::Atom(filter);
        let (total, page) = repo
            .list_filtered_scim_groups(&realm, &filter, 1, 1)
            .await
            .unwrap();
        assert_eq!(total, 2, "{filter:?}");
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].id, format!("{suffix}-group-b"));
    }
    for (filter, expected) in [
        (
            ScimGroupFilter::DisplayNameNotEqual("Research-A".into()),
            vec![
                format!("{suffix}-group-b"),
                format!("{suffix}-group-no-match"),
            ],
        ),
        (
            ScimGroupFilter::Id(format!("{suffix}-group-a")),
            vec![format!("{suffix}-group-a")],
        ),
        (ScimGroupFilter::Id(format!("{suffix}-group-A")), vec![]),
        (ScimGroupFilter::Id(format!("{suffix}-group-other")), vec![]),
        (ScimGroupFilter::Id("\0".into()), vec![]),
        (
            ScimGroupFilter::IdNotEqual("\0".into()),
            vec![
                format!("{suffix}-group-a"),
                format!("{suffix}-group-b"),
                format!("{suffix}-group-no-match"),
            ],
        ),
        (
            ScimGroupFilter::ExternalIdNotEqual(external_id.clone()),
            vec![],
        ),
        (
            ScimGroupFilter::ExternalIdNotEqual("other".into()),
            vec![format!("{suffix}-group-a"), format!("{suffix}-group-b")],
        ),
    ] {
        let description = format!("{filter:?}");
        let (total, page) = repo
            .list_filtered_scim_groups(&realm, &ScimListFilter::Atom(filter), 0, 10)
            .await
            .unwrap();
        let mut expected = expected;
        expected.sort();
        let mut ids: Vec<String> = page.iter().map(|group| group.id.clone()).collect();
        ids.sort();
        assert_eq!(total, expected.len(), "{description}");
        assert_eq!(ids, expected, "{description}");
    }

    // Both disjunctions match a foreign row. Only local rows may contribute to the total or page, even if both terms match.
    let (total, page) = repo
        .list_filtered_scim_users(
            &realm,
            &ScimListFilter::Any(vec![
                ScimListFilter::Atom(ScimUserFilter::UserNameSubstring(
                    EndsWith,
                    "-user-a".into(),
                )),
                ScimListFilter::Atom(ScimUserFilter::Custom {
                    schema: CUSTOM_SCHEMA.into(),
                    attribute: "ranks".into(),
                    multi_valued: true,
                    predicate: ScimCustomFilter::Present,
                }),
            ]),
            1,
            1,
        )
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id, format!("{suffix}-user-b"));
    let (total, page) = repo
        .list_filtered_scim_groups(
            &realm,
            &ScimListFilter::Any(vec![
                ScimListFilter::Atom(ScimGroupFilter::Substring(
                    ScimGroupAttribute::DisplayName,
                    Contains,
                    "research".into(),
                )),
                ScimListFilter::Atom(ScimGroupFilter::Substring(
                    ScimGroupAttribute::ExternalId,
                    Contains,
                    "ternal-".into(),
                )),
                ScimListFilter::Atom(ScimGroupFilter::DisplayName("Research-A".into())),
            ]),
            1,
            2,
        )
        .await
        .unwrap();
    assert_eq!(total, 3);
    assert_eq!(
        page.iter()
            .map(|group| group.id.as_str())
            .collect::<Vec<_>>(),
        [
            format!("{suffix}-group-b"),
            format!("{suffix}-group-no-match")
        ]
    );

    // Negate the full child, including a false atom and SQL NULL for missing
    // external IDs. The realm restriction must still apply to the whole OR.
    use ScimListFilter::{All, Any, Atom, False, Not};
    let grouped = Any(vec![
        All(vec![
            Atom(ScimUserFilter::ExternalId(external_id.clone())),
            Atom(ScimUserFilter::UserNameNotEqual(format!("{suffix}-user-a"))),
        ]),
        Not(Box::new(Any(vec![
            False,
            Atom(ScimUserFilter::ExternalId(external_id.clone())),
        ]))),
    ]);
    let (total, page) = repo
        .list_filtered_scim_users(&realm, &grouped, 1, 1)
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(page[0].id, format!("{suffix}-user-no-match"));
    let grouped = Not(Box::new(All(vec![
        Atom(ScimGroupFilter::ExternalId(external_id.clone())),
        Any(vec![
            Atom(ScimGroupFilter::DisplayName("Research-A".into())),
            Atom(ScimGroupFilter::DisplayName("research-b".into())),
        ]),
    ])));
    let (total, page) = repo
        .list_filtered_scim_groups(&realm, &grouped, 0, 1)
        .await
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(page[0].id, format!("{suffix}-group-no-match"));

    // Arbitrary-length externalIds have no length limit: the bounded prefix
    // index must accept a value far beyond PostgreSQL's B-tree key limit, and
    // a pair sharing the first 128 characters must still filter exactly.
    let long_external = "L".repeat(5000);
    let prefix = "p".repeat(128);
    let collision_a = format!("{prefix}É-{suffix}");
    let collision_b = format!("{prefix}é-{suffix}");
    for (id, value) in [
        (format!("{suffix}-user-long"), long_external.clone()),
        (format!("{suffix}-user-collide-a"), collision_a.clone()),
        (format!("{suffix}-user-collide-b"), collision_b.clone()),
    ] {
        repo.create_scim_user(&ScimUser {
            id: id.clone(),
            realm_id: realm.0.clone(),
            external_id: Some(value),
            user_name: id,
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: serde_json::json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        })
        .await
        .unwrap();
    }
    for (id, value) in [
        (format!("{suffix}-group-long"), long_external.clone()),
        (format!("{suffix}-group-collide-a"), collision_a.clone()),
        (format!("{suffix}-group-collide-b"), collision_b.clone()),
    ] {
        repo.create_scim_group(&ScimGroup {
            id: id.clone(),
            realm_id: realm.0.clone(),
            external_id: Some(value),
            display_name: id,
            members_json: serde_json::json!([]),
        })
        .await
        .unwrap();
    }
    for (value, expected) in [
        (long_external.as_str(), format!("{suffix}-user-long")),
        (collision_a.as_str(), format!("{suffix}-user-collide-a")),
        (collision_b.as_str(), format!("{suffix}-user-collide-b")),
    ] {
        let (total, page) = repo
            .list_filtered_scim_users(
                &realm,
                &ScimListFilter::Atom(ScimUserFilter::ExternalId(value.to_owned())),
                0,
                10,
            )
            .await
            .unwrap();
        assert_eq!(total, 1, "{value:?}");
        assert_eq!(page.len(), 1, "{value:?}");
        assert_eq!(page[0].id, expected, "{value:?}");
        assert_eq!(page[0].external_id.as_deref(), Some(value), "{value:?}");
    }
    for (value, expected) in [
        (long_external.as_str(), format!("{suffix}-group-long")),
        (collision_a.as_str(), format!("{suffix}-group-collide-a")),
        (collision_b.as_str(), format!("{suffix}-group-collide-b")),
    ] {
        let (total, page) = repo
            .list_filtered_scim_groups(
                &realm,
                &ScimListFilter::Atom(ScimGroupFilter::ExternalId(value.to_owned())),
                0,
                10,
            )
            .await
            .unwrap();
        assert_eq!(total, 1, "{value:?}");
        assert_eq!(page.len(), 1, "{value:?}");
        assert_eq!(page[0].id, expected, "{value:?}");
        assert_eq!(page[0].external_id.as_deref(), Some(value), "{value:?}");
    }

    // Both external IDs share the indexed prefix and differ only by case.
    // Their full case-exact keys must decide the order instead of ID order.
    let user_filter = ScimListFilter::Any(
        [&collision_a, &collision_b]
            .map(|id| ScimListFilter::Atom(ScimUserFilter::ExternalId(id.clone())))
            .into(),
    );
    let (total, page) = repo
        .query_scim_users(
            &realm,
            Some(&user_filter),
            ScimUserSort::ExternalId { descending: true },
            0,
            1,
        )
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(page[0].id, format!("{suffix}-user-collide-b"));

    let filter = ScimListFilter::Any(
        [collision_a, collision_b]
            .map(|id| ScimListFilter::Atom(ScimGroupFilter::ExternalId(id)))
            .into(),
    );
    let (total, page) = repo
        .query_scim_groups(
            &realm,
            Some(&filter),
            ScimGroupSort::ExternalId { descending: true },
            0,
            1,
        )
        .await
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(page[0].id, format!("{suffix}-group-collide-b"));

    let device = ScimDeviceRecord {
        id: format!("{suffix}-device"),
        realm_id: realm.0.clone(),
        active: true,
        external_id: None,
        mud_url: None,
        display_name: Some("SCIM test device".to_owned()),
        manufacturer: Some("Example".to_owned()),
        model: Some("Test".to_owned()),
        os: Some("QidOS".to_owned()),
        os_version: Some("1".to_owned()),
        last_seen: Some(now_seconds()),
    };
    repo.upsert_scim_device(&device).await.unwrap();
    assert_eq!(
        repo.get_scim_device(&device.id).await.unwrap(),
        Some(device.clone())
    );
    assert_eq!(
        repo.list_scim_devices(&realm).await.unwrap().as_slice(),
        std::slice::from_ref(&device)
    );
    assert!(
        repo.delete_scim_device(&device.id, Some(realm.as_str()))
            .await
            .unwrap()
    );

    let subscription = ScimEventSubscriptionRecord {
        id: format!("{suffix}-subscription"),
        realm_id: realm.0.clone(),
        callback_url: "https://events.example.com/scim".to_owned(),
        event_types: vec!["user.created".to_owned()],
        enabled: true,
        created_at: now_seconds(),
    };
    repo.upsert_scim_event_subscription(&subscription)
        .await
        .unwrap();
    assert_eq!(
        repo.get_scim_event_subscription(&subscription.id)
            .await
            .unwrap(),
        Some(subscription.clone())
    );
    assert_eq!(
        repo.list_scim_event_subscriptions(&realm)
            .await
            .unwrap()
            .as_slice(),
        std::slice::from_ref(&subscription)
    );
    assert!(
        repo.delete_scim_event_subscription(&subscription.id, Some(realm.as_str()))
            .await
            .unwrap()
    );

    let pool = PgPool::connect(&url).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    // Check ordered index eligibility, not the cost crossover for a tiny fixture.
    // Keep the planner settings local to these EXPLAINs.
    sqlx::raw_sql("SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = off;")
        .execute(&mut *tx)
        .await
        .unwrap();
    for table in ["scim_users", "scim_groups"] {
        let index = format!("idx_{table}_realm_external_id");
        let definition: String = sqlx::query_scalar("SELECT pg_get_indexdef(to_regclass($1))")
            .bind(&index)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert!(
            definition.contains("substr(external_id, 1, 128)"),
            "{index}: {definition}"
        );
        assert!(
            definition.contains("COLLATE \"C\""),
            "{index}: {definition}"
        );
        assert!(definition.contains("realm_id"), "{index}: {definition}");

        let scope = format!(
            r#"FROM {table} WHERE realm_id = $1 AND substr(external_id, 1, 128) COLLATE "C" = substr($2, 1, 128) AND external_id COLLATE "C" = $2"#
        );
        for (select, tail) in [
            ("COUNT(*)", ""),
            ("*", " ORDER BY id ASC LIMIT $3 OFFSET $4"),
        ] {
            let mut query = sqlx::query_scalar(AssertSqlSafe(format!(
                "EXPLAIN (COSTS OFF) SELECT {select} {scope}{tail}"
            )))
            .bind(realm.as_str())
            .bind(&external_id);
            if !tail.is_empty() {
                query = query.bind(1_i64).bind(1_i64);
            }
            let plan: Vec<String> = query.fetch_all(&mut *tx).await.unwrap();
            assert!(
                plan.iter()
                    .any(|line| line.contains(&format!("using {index} on ")))
                    && plan.iter().any(|line| line.contains("Index Cond:")
                        && line.contains("realm_id =")
                        && line.contains("substr"))
                    && plan.iter().all(|line| !line.contains("Sort")),
                "{plan:?}"
            );
        }
    }
    tx.rollback().await.unwrap();
    pool.close().await;

    repo.delete_realm(&realm, &tenant).await.unwrap();
    repo.delete_realm(&foreign_realm, &foreign_tenant)
        .await
        .unwrap();
    repo.close().await;
}

#[tokio::test]
async fn postgres_federated_provisioning_rolls_back_final_audit_then_retries() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!(
                "skipping PostgreSQL JIT provisioning evidence: QID_TEST_POSTGRES_URL is unset"
            );
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    let pool = PgPool::connect(&url).await.unwrap();
    let suffix = ulid::Ulid::new();
    let realm = format!("jit-{suffix}").into();
    let tenant = format!("tenant-{suffix}").into();
    repo.create_realm(
        &tenant,
        &realm,
        &format!("https://id.example.com/jit/{suffix}"),
        None,
    )
    .await
    .unwrap();

    let user = User {
        id: format!("user-{suffix}"),
        realm_id: realm.as_str().to_owned(),
        email: Some(format!("jit-{suffix}@example.com")),
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    let link = CiamIdentityLink {
        id: format!("link-{suffix}"),
        realm_id: user.realm_id.clone(),
        user_id: user.id.clone(),
        provider: format!("https://upstream.example.com/{suffix}"),
        external_subject: format!("external-{suffix}"),
        external_email: user.email.clone(),
        profile_json: serde_json::json!({}),
        linked_at_epoch_seconds: 102,
        verified: true,
    };
    let audit = |kind, action: &str, created_at| AuditEvent {
        id: format!("jit-{kind}-{suffix}"),
        realm_id: Some(user.realm_id.clone()),
        actor: "federation-broker".into(),
        action: action.into(),
        target_type: "ciam_identity".into(),
        target_id: user.id.clone(),
        reason: "PostgreSQL provisioning test".into(),
        metadata_json: serde_json::json!({}),
        created_at,
        previous_hash: None,
        event_hash: None,
    };
    let prior = audit("prior", "test.prior_event", 100).with_chain_hashes(None);
    repo.append_audit_event(&prior).await.unwrap();
    let account_audit = audit("account", "federation.jit_account_created", 101);
    let link_audit = audit("link", "federation.ciam_identity_link_stored", 102);
    let duplicate = AuditEvent {
        id: prior.id.clone(),
        ..link_audit.clone()
    };
    let provision = async |event: &AuditEvent| {
        tokio::time::timeout(
            Duration::from_secs(10),
            repo.provision_federated_identity(&user, &link, &account_audit, event),
        )
        .await
        .expect("federated provisioning must complete without waiting on locks")
    };
    // A conflict naming this ID can only come from the final audit append.
    let error = provision(&duplicate).await.unwrap_err();
    assert!(
        matches!(&error, QidError::Conflict { message } if message.contains(&prior.id)),
        "expected duplicate final audit ID, got {error}"
    );

    // Read committed rows through a separate PostgreSQL pool. Include unverified
    // links too so a partial write cannot hide from the rollback assertion.
    let users = || {
        sqlx::query_as::<_, (String, Option<String>, bool)>(
            "SELECT id, email, email_verified <> 0 FROM users WHERE realm_id = $1 LIMIT 2",
        )
        .bind(realm.as_str())
        .fetch_all(&pool)
    };
    let links = || {
        sqlx::query_as::<_, (String, String, String, String, bool)>(
            "SELECT id, user_id, provider, external_subject, verified <> 0 FROM ciam_identity_links WHERE realm_id = $1 LIMIT 2",
        )
        .bind(realm.as_str())
        .fetch_all(&pool)
    };
    assert!(users().await.unwrap().is_empty());
    assert!(links().await.unwrap().is_empty());
    let events = repo.list_audit_events(Some(&realm), 4).await.unwrap();
    let [original] = events.as_slice() else {
        panic!("only the pre-existing audit should survive rollback: {events:?}");
    };
    assert_eq!(original.id, prior.id);
    assert_eq!(original.action, prior.action);
    assert_eq!(original.event_hash, prior.event_hash);
    let chain = repo.verify_audit_chain(Some(&realm)).await.unwrap();
    assert!(chain.valid, "{chain:?}");

    provision(&link_audit).await.unwrap();
    assert_eq!(
        users().await.unwrap(),
        [(user.id.clone(), user.email, false)]
    );
    assert_eq!(
        links().await.unwrap(),
        [(link.id, user.id, link.provider, link.external_subject, true)]
    );
    let events = repo.list_audit_events(Some(&realm), 4).await.unwrap();
    let [stored, created, original] = events.as_slice() else {
        panic!("expected the original audit and both success audits: {events:?}");
    };
    for (event, expected) in [
        (original, &prior),
        (created, &account_audit),
        (stored, &link_audit),
    ] {
        assert_eq!(event.id, expected.id);
        assert_eq!(event.action, expected.action);
    }
    assert_eq!(original.event_hash, prior.event_hash);
    assert_eq!(created.previous_hash, original.event_hash);
    assert_eq!(stored.previous_hash, created.event_hash);
    let chain = repo.verify_audit_chain(Some(&realm)).await.unwrap();
    assert!(chain.valid, "{chain:?}");
    assert_eq!(chain.checked_events, 3);

    repo.delete_realm(&realm, &tenant).await.unwrap();
    // Realm deletion preserves audit history; remove only this fixture's stream.
    for (statement, key) in [
        (
            "DELETE FROM audit_events WHERE realm_id = $1",
            realm.as_str().to_owned(),
        ),
        (
            "DELETE FROM audit_chain_locks WHERE stream_id = $1",
            format!("realm:{}", realm.as_str()),
        ),
    ] {
        sqlx::query(statement)
            .bind(key)
            .execute(&pool)
            .await
            .unwrap();
    }
    pool.close().await;
    repo.close().await;
}
