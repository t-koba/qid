use super::*;

#[test]
fn push_debug_omits_sensitive_contents() {
    let r = registration("debug-device");
    let c = login("debug-login", "debug-device");
    let pending = PushAuthenticatorRecord::Pending(r.clone());
    let enrolled = PushAuthenticatorRecord::Enrolled(r.authenticator.clone());
    let debug = format!(
        "{:?} {:?} {:?} {:?} {:?}",
        r.authenticator, r, c, pending, enrolled
    );
    for secret in [
        &r.authenticator.destination,
        &r.nonce_verifier,
        &c.nonce_verifier,
        &c.browser_binding_verifier,
        "public-x",
    ] {
        assert!(!debug.contains(secret));
    }
}

fn assert_enrolled_payload(value: &serde_json::Value) {
    assert_eq!(value["state"], "enrolled");
    let record = value["record"].as_object().unwrap();
    assert_eq!(record.len(), 9); // exactly the PushAuthenticator fields, including device metadata
    for field in [
        "nonce_verifier",
        "expires_at",
        "max_attempts",
        "attempt_count",
        "completed_at",
        "authenticator",
    ] {
        assert!(!record.contains_key(field));
    }
}

async fn prepare_durable(repo: &impl FixtureRepository) {
    let mut r = registration("durable");
    r.authenticator.user_id = "peer".into();
    expect_true(repo.fixture_registration(&r, 10_000, 86_400)).await;
    expect_true(repo.attempt_push_registration(&r, true, 110)).await;
    let mut c = login("durable-login", "durable");
    c.user_id = "peer".into();
    expect_true(repo.fixture_login(&c, 10_000, 86_400)).await;
    expect_true(repo.attempt_push_login(&c, Some(PushDecision::Approve), 130)).await;
    expect_true(repo.redeem_push_login(&c, &c.browser_binding_verifier, 140)).await;
    expect_true(repo.revoke_push_authenticator(&"realm".into(), "peer", "durable", 150)).await;
}
async fn check_durable(repo: &impl FixtureRepository) {
    let realm = "realm".into();
    expect_none(repo.get_push_registration(&realm, "peer", "durable")).await;
    let mut r = registration("durable");
    r.authenticator.user_id = "peer".into();
    let a = repo
        .get_push_authenticator(&realm, "peer", "durable")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.created_at, 110);
    assert_eq!(a.revoked_at, Some(150));
    let c = repo
        .get_push_login(&realm, "peer", "durable-login")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(c.consumed_at, Some(140));
    expect_refused(repo.attempt_push_registration(&r, true, 160)).await;
    expect_refused(repo.redeem_push_login(&c, &c.browser_binding_verifier, 160)).await;
}

#[test]
fn file_push_immediate_durability_and_failure_rollback_in_interval_mode() {
    let dir = std::env::temp_dir().join(format!("qid-push-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let tmp = path.with_added_extension("stage").join("current.tmp");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let repo = FileRepository::new_with_flush_mode(
            path.to_str().unwrap(),
            crate::FileFlushMode::Interval(std::time::Duration::from_secs(3600)),
        )
        .await
        .unwrap();
        repo.migrate().await.unwrap();
        seed(&repo).await;
        let r = registration("rollback");
        expect_true(repo.fixture_registration(&r, 10_000, 86_400)).await;
        let disk = std::fs::read(&path).unwrap();
        std::fs::create_dir(&tmp).unwrap();
        for verified in [false, true] {
            expect_err(repo.attempt_push_registration(&r, verified, 110)).await;
            assert_eq!(
                expect_some(repo.get_push_registration(&"realm".into(), "owner", "rollback")).await,
                r.clone()
            );
            expect_none(repo.get_push_authenticator(&"realm".into(), "owner", "rollback")).await;
            assert_eq!(std::fs::read(&path).unwrap(), disk);
        }
        std::fs::remove_dir(&tmp).unwrap();
        expect_true(repo.attempt_push_registration(&r, true, 110)).await;
        let c = login("rollback-login", "rollback");
        expect_true(repo.fixture_login(&c, 10_000, 86_400)).await;
        let disk = std::fs::read(&path).unwrap();
        std::fs::create_dir(&tmp).unwrap();
        expect_err(repo.attempt_push_login(&c, Some(PushDecision::Approve), 130)).await;
        assert_eq!(stored_login(&repo, &c).await, c);
        assert_eq!(std::fs::read(&path).unwrap(), disk);
        std::fs::remove_dir(&tmp).unwrap();
        expect_true(repo.attempt_push_login(&c, Some(PushDecision::Approve), 130)).await;
        let approved = stored_login(&repo, &c).await;
        let disk = std::fs::read(&path).unwrap();
        std::fs::create_dir(&tmp).unwrap();
        expect_err(repo.redeem_push_login(&c, &c.browser_binding_verifier, 140)).await;
        expect_err(repo.revoke_push_authenticator(&"realm".into(), "owner", "rollback", 140)).await;
        assert_eq!(stored_login(&repo, &c).await, approved);
        assert_eq!(
            expect_some(repo.get_push_authenticator(&"realm".into(), "owner", "rollback"))
                .await
                .revoked_at,
            None
        );
        assert_eq!(std::fs::read(&path).unwrap(), disk);
        std::fs::remove_dir(&tmp).unwrap();
        let disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(disk["store"]["push"].get("registrations").is_none());
        assert_enrolled_payload(&disk["store"]["push"]["authenticators"]["rollback"]);
        prepare_durable(&repo).await;
    });
    drop(runtime); // release the interval worker/file lock, including on Windows
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let reopened = FileRepository::new(path.to_str().unwrap()).await.unwrap();
        check_durable(&reopened).await;
    });
    drop(runtime);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sql_push_activation_failure_rolls_back_and_state_survives_reopen() {
    let dir = std::env::temp_dir().join(format!("qid-push-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.db");
    let url = format!("sqlite:{}", path.display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    seed(&repo).await;
    let r = registration("rollback");
    expect_true(repo.fixture_registration(&r, 10_000, 86_400)).await;
    let pool = sqlx::AnyPool::connect(&url).await.unwrap();
    // Fail the lifecycle replacement. Pending proof state must remain unchanged.
    sqlx::query("CREATE TRIGGER fail_registration BEFORE UPDATE ON push_authenticators WHEN NEW.record_json <> OLD.record_json BEGIN SELECT RAISE(ABORT, 'injected error'); END").execute(&pool).await.unwrap();
    expect_err(repo.attempt_push_registration(&r, true, 110)).await;
    expect_none(repo.get_push_authenticator(&"realm".into(), "owner", "rollback")).await;
    assert_eq!(
        expect_some(repo.get_push_registration(&"realm".into(), "owner", "rollback")).await,
        r
    );
    sqlx::query("DROP TRIGGER fail_registration")
        .execute(&pool)
        .await
        .unwrap();
    prepare_durable(&repo).await;
    let persisted: String =
        sqlx::query_scalar("SELECT record_json FROM push_authenticators WHERE id = 'durable'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_enrolled_payload(&serde_json::from_str(&persisted).unwrap());
    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM push_authenticators WHERE id = 'durable'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(rows, 1);
    let old_tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'push_registrations'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(old_tables, 0);
    pool.close().await;
    #[cfg(windows)]
    {
        eprintln!("SQL_CLEANUP_STAGE=after_pool_close");
        windows_sqlite_cleanup_diagnostic::capture(&path);
    }
    repo.close().await;
    #[cfg(windows)]
    {
        eprintln!("SQL_CLEANUP_STAGE=after_repo_close");
        windows_sqlite_cleanup_diagnostic::capture(&path);
    }
    let reopened = SqlRepository::connect(&url).await.unwrap();
    check_durable(&reopened).await;
    reopened.close().await;
    #[cfg(windows)]
    let diagnostic_ok = {
        eprintln!("SQL_CLEANUP_STAGE=after_reopened_close");
        windows_sqlite_cleanup_diagnostic::capture(&path)
    };
    std::fs::remove_dir_all(dir).unwrap();
    #[cfg(windows)]
    assert!(diagnostic_ok, "Windows cleanup diagnostic failed");
}

#[tokio::test]
async fn malformed_file_push_records_fail_closed() {
    let dir = std::env::temp_dir().join(format!("qid-push-corrupt-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.migrate().await.unwrap();
    seed(&repo).await;
    active(&repo, "device").await;
    let challenge = login("login", "device");
    expect_true(repo.fixture_login(&challenge, 10_000, 86_400)).await;
    let pending = registration("pending-corrupt");
    expect_true(repo.fixture_registration(&pending, 10_000, 86_400)).await;
    drop(repo);

    let mut store: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    store["store"]["push"]["authenticators"]["device"]["record"]["id"] =
        serde_json::json!("mismatched-id");
    store["store"]["push"]["logins"]["login"]["decision"] = serde_json::json!("approve");
    store["store"]["push"]["logins"]["login"]["decided_at"] = serde_json::json!(130);
    store["store"]["push"]["logins"]["login"]["attempt_count"] = serde_json::json!(0);
    store["store"]["push"]["authenticators"]["pending-corrupt"]["record"]["attempt_count"] =
        serde_json::json!(3);
    std::fs::write(&path, serde_json::to_vec(&store).unwrap()).unwrap();

    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    expect_internal(
        repo.get_push_authenticator(&"realm".into(), "owner", "device")
            .await,
    );
    expect_internal(repo.get_push_login(&"realm".into(), "owner", "login").await);
    assert_corrupt_pending(&repo, &pending).await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn malformed_sql_push_records_fail_closed() {
    let db = IsolatedDb::setup().await;
    let url = db.url().to_string();
    let repo = db.repo();
    seed(repo).await;
    active(repo, "device").await;
    let challenge = login("login", "device");
    expect_true(repo.fixture_login(&challenge, 10_000, 86_400)).await;
    let pending = registration("pending-corrupt");
    expect_true(repo.fixture_registration(&pending, 10_000, 86_400)).await;
    let pool = sqlx::AnyPool::connect(&url).await.unwrap();

    let auth_json: String =
        sqlx::query_scalar("SELECT record_json FROM push_authenticators WHERE id = 'device'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut auth: serde_json::Value = serde_json::from_str(&auth_json).unwrap();
    auth["record"]["realm_id"] = serde_json::json!("other");
    sqlx::query("UPDATE push_authenticators SET record_json = $1 WHERE id = 'device'")
        .bind(auth.to_string())
        .execute(&pool)
        .await
        .unwrap();

    let login_json: String =
        sqlx::query_scalar("SELECT record_json FROM push_login_challenges WHERE id = 'login'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut login_record: serde_json::Value = serde_json::from_str(&login_json).unwrap();
    login_record["decision"] = serde_json::json!("approve");
    login_record["decided_at"] = serde_json::json!(130);
    login_record["attempt_count"] = serde_json::json!(0);
    sqlx::query("UPDATE push_login_challenges SET record_json = $1 WHERE id = 'login'")
        .bind(login_record.to_string())
        .execute(&pool)
        .await
        .unwrap();
    let mut bad_pending = pending.clone();
    bad_pending.attempt_count = 3;
    sqlx::query("UPDATE push_authenticators SET record_json = $1 WHERE id = 'pending-corrupt'")
        .bind(serde_json::to_string(&PushAuthenticatorRecord::Pending(bad_pending)).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    expect_internal(
        repo.get_push_authenticator(&"realm".into(), "owner", "device")
            .await,
    );
    expect_internal(repo.get_push_login(&"realm".into(), "owner", "login").await);
    assert_corrupt_pending(repo, &pending).await;
    db.cleanup().await;
}

async fn assert_corrupt_pending(
    repo: &impl FixtureRepository,
    pending: &PushRegistrationChallenge,
) {
    let realm = "realm".into();
    expect_internal(
        repo.get_push_registration(&realm, "owner", "pending-corrupt")
            .await,
    );
    expect_internal(
        repo.get_push_authenticator(&realm, "owner", "pending-corrupt")
            .await,
    );
    expect_internal(repo.list_push_authenticators(&realm, "owner").await);
    expect_internal(repo.attempt_push_registration(pending, true, 110).await);
    expect_internal(
        repo.revoke_push_authenticator(&realm, "owner", "pending-corrupt", 110)
            .await,
    );
    expect_internal(
        repo.fixture_login(&login("corrupt-proof", "pending-corrupt"), 10_000, 86_400)
            .await,
    );
}
