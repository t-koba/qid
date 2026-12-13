#![cfg(test)]

//! Server-backed AAuth person-token consent lifecycle evidence. CI supplies a
//! reachable PostgreSQL server; this test creates its own owned database and
//! drops it afterwards. Local runs skip unless QID_TEST_POSTGRES_URL is set.
//! Never use a production database.
use qid_core::{
    aauth::{
        AgentEnrollment, PersonTokenConsentDecision, PersonTokenConsentDecisionOutcome,
        PersonTokenInteraction, PersonTokenInteractionStatus, consent_grant_expiry,
    },
    models::{AuditEvent, User},
    tenant::RealmId,
};
use qid_storage::{SqlRepository, prelude::*};
use sqlx::{ConnectOptions, PgPool, postgres::PgConnectOptions};

const ISSUER: &str = "https://ps.example.com";
const RESOURCE: &str = "https://api.example.com";
const RESOURCE_EXP: &str = "https://expired.example.com";
const AGENT_ALICE: &str = "aauth:alice@example.com";
const AGENT_BOB: &str = "aauth:bob@example.com";

fn account(realm: &str, id: &str) -> User {
    User {
        id: id.into(),
        realm_id: realm.into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    }
}

fn jwk() -> serde_json::Value {
    serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "abc"})
}

fn thumbprint() -> String {
    qid_core::aauth::jwk_thumbprint(&jwk()).unwrap()
}

fn enrollment(realm: &str, agent: &str, user: &str, created: u64, expires: u64) -> AgentEnrollment {
    AgentEnrollment {
        realm_id: realm.into(),
        person_server_issuer: ISSUER.into(),
        agent_id: agent.into(),
        user_id: user.into(),
        public_key_jwk: jwk(),
        created_at_epoch_seconds: created,
        expires_at_epoch_seconds: expires,
        revoked_at_epoch_seconds: None,
    }
}

fn enrollment_audit(realm: &str, user: &str, id: &str, op: &str, created: u64) -> AuditEvent {
    AuditEvent {
        id: id.into(),
        realm_id: Some(realm.into()),
        actor: "admin".into(),
        action: format!("aauth.agent_enrollment.{op}"),
        target_type: "user".into(),
        target_id: user.into(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: created,
        previous_hash: None,
        event_hash: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn interaction(
    realm: &str,
    id: &str,
    code_hash: &str,
    agent: &str,
    user: &str,
    resource: &str,
    created: u64,
    expires: u64,
) -> PersonTokenInteraction {
    PersonTokenInteraction {
        id: id.into(),
        code_hash: code_hash.into(),
        realm_id: realm.into(),
        person_server_issuer: ISSUER.into(),
        agent_id: agent.into(),
        agent_key_thumbprint: thumbprint(),
        user_id: user.into(),
        resource: resource.into(),
        status: PersonTokenInteractionStatus::Pending,
        created_at: created,
        expires_at: expires,
        decided_at: None,
    }
}

fn consent_audit(realm: &str, user: &str, id: &str, op: &str, created: u64) -> AuditEvent {
    AuditEvent {
        id: id.into(),
        realm_id: Some(realm.into()),
        actor: "admin".into(),
        action: format!("aauth.person_token_consent.{op}"),
        target_type: "user".into(),
        target_id: user.into(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: created,
        previous_hash: None,
        event_hash: None,
    }
}

#[tokio::test]
async fn postgres_aauth_consent_lifecycle() {
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!(
                "skipping PostgreSQL AAuth consent lifecycle: QID_TEST_POSTGRES_URL is unset"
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
        panic!("configured PostgreSQL AAuth test must create owned database {db_name}: {e}");
    }
    let owned_options = options.clone().database(&db_name);
    let repo_url = owned_options.to_url_lossy().to_string();

    // Run the lifecycle in a spawned task so a panic still reaches cleanup:
    // the join handle captures the panic, we drop the owned database, then
    // re-raise via unwrap. Inner errors surface via the second unwrap.
    let result = tokio::spawn(aauth_lifecycle(repo_url)).await;
    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {db_name} WITH (FORCE)"
    )))
    .execute(&admin)
    .await;
    admin.close().await;
    result.unwrap().unwrap();
}

async fn aauth_lifecycle(repo_url: String) -> anyhow::Result<()> {
    let repo = SqlRepository::connect(&repo_url).await?;
    repo.migrate().await?;

    // Unique realm/user/audit IDs isolate this run; harmless in the owned database.
    let suffix = ulid::Ulid::new().to_string().to_lowercase();
    let tenant = format!("tenant-aauth-{suffix}");
    let realm = format!("aauth-r-{suffix}");
    let user = format!("aauth-u-{suffix}");
    let peer_user = format!("aauth-v-{suffix}");
    let aid = |name: &str| format!("aauth-{suffix}-{name}");
    let realm_id = RealmId::from(realm.clone());

    repo.create_realm(
        &tenant.clone().into(),
        &realm.clone().into(),
        &format!("https://{realm}.example.org"),
        None,
    )
    .await?;
    for id in [&user, &peer_user] {
        repo.create_user(&account(&realm, id)).await?;
    }
    // Alice's enrollment lives long; Bob's caps at 2000 so his grant expires
    // early and exercises the cleanup path while Alice's grant stays live.
    repo.put_aauth_agent_enrollment(
        &enrollment(&realm, AGENT_ALICE, &user, 100, 100_000),
        &enrollment_audit(&realm, &user, &aid("enr-alice"), "put", 100),
    )
    .await?;
    repo.put_aauth_agent_enrollment(
        &enrollment(&realm, AGENT_BOB, &peer_user, 100, 2000),
        &enrollment_audit(&realm, &peer_user, &aid("enr-bob"), "put", 100),
    )
    .await?;
    // Issuer-wide listing matches the file/SQLite contract: exact
    // (realm, issuer) scope in (user_id, agent_id) order.
    let mut expected = vec![
        (user.clone(), AGENT_ALICE.to_string()),
        (peer_user.clone(), AGENT_BOB.to_string()),
    ];
    expected.sort();
    let issuer_wide = repo
        .list_aauth_agent_enrollments_by_issuer(&realm_id, ISSUER)
        .await?;
    assert_eq!(
        issuer_wide
            .iter()
            .map(|enrollment| (enrollment.user_id.clone(), enrollment.agent_id.clone()))
            .collect::<Vec<_>>(),
        expected
    );
    let thumb = thumbprint();

    // Put a pending interaction, then read it back by id and by code hash.
    repo.put_aauth_person_token_interaction(&interaction(
        &realm,
        &aid("a0"),
        &aid("ha0"),
        AGENT_ALICE,
        &user,
        RESOURCE,
        1000,
        1600,
    ))
    .await?;
    let by_id = repo
        .aauth_person_token_interaction_by_id(&realm_id, ISSUER, &aid("a0"))
        .await?
        .expect("pending interaction readable by id");
    assert_eq!(by_id.status, PersonTokenInteractionStatus::Pending);
    assert_eq!(by_id.decided_at, None);
    let by_hash = repo
        .aauth_person_token_interaction_by_code_hash(&realm_id, ISSUER, &aid("ha0"))
        .await?
        .expect("pending interaction readable by code hash");
    assert_eq!(by_hash.id, by_id.id);
    assert_eq!(by_hash.status, PersonTokenInteractionStatus::Pending);

    // Concurrent put storm on the same consent tuple
    // (realm, issuer, agent, key thumbprint, user, resource): the PostgreSQL
    // path serializes same-tuple writers through a transaction-scoped advisory
    // lock (`qid-storage/src/sql/ciam.rs:1089`), so the second committer
    // supersedes the first writer's committed row instead of leaving two
    // pending rows. Same `created_at` keeps the supersede `decided_at` valid
    // (`decided_at >= created_at`) regardless of commit order.
    let repo_a = SqlRepository::connect(&repo_url).await?;
    let repo_b = SqlRepository::connect(&repo_url).await?;
    let storm_a = interaction(
        &realm,
        &aid("c1"),
        &aid("hc1"),
        AGENT_ALICE,
        &user,
        RESOURCE,
        2000,
        2600,
    );
    let storm_b = interaction(
        &realm,
        &aid("c2"),
        &aid("hc2"),
        AGENT_ALICE,
        &user,
        RESOURCE,
        2000,
        2600,
    );
    let (put_a, put_b) = tokio::join!(
        tokio::spawn({
            let repo_a = repo_a.clone();
            async move { repo_a.put_aauth_person_token_interaction(&storm_a).await }
        }),
        tokio::spawn({
            let repo_b = repo_b.clone();
            async move { repo_b.put_aauth_person_token_interaction(&storm_b).await }
        }),
    );
    put_a.unwrap()?;
    put_b.unwrap()?;
    let one = repo
        .aauth_person_token_interaction_by_id(&realm_id, ISSUER, &aid("c1"))
        .await?
        .expect("storm row c1 present");
    let two = repo
        .aauth_person_token_interaction_by_id(&realm_id, ISSUER, &aid("c2"))
        .await?
        .expect("storm row c2 present");
    // Exactly one row stays pending; the other is superseded with the
    // winner's `created_at` as decision timestamp. Commit order decides the
    // winner, so either outcome is valid.
    let pending_count = [&one, &two]
        .iter()
        .filter(|row| row.status == PersonTokenInteractionStatus::Pending)
        .count();
    assert_eq!(pending_count, 1, "one={one:?} two={two:?}");
    for row in [&one, &two] {
        if row.status == PersonTokenInteractionStatus::Superseded {
            assert_eq!(row.decided_at, Some(2000), "{row:?}");
        } else {
            assert_eq!(row.decided_at, None, "{row:?}");
        }
    }
    // The earlier phase-A row for the same tuple is superseded too.
    let seeded = repo
        .aauth_person_token_interaction_by_id(&realm_id, ISSUER, &aid("a0"))
        .await?
        .expect("seeded interaction still present");
    assert_eq!(seeded.status, PersonTokenInteractionStatus::Superseded);
    let pending_hash = if one.status == PersonTokenInteractionStatus::Pending {
        aid("hc1")
    } else {
        aid("hc2")
    };

    // Concurrent decide storm on the surviving pending code hash: the
    // PostgreSQL path takes `FOR UPDATE` on the interaction row
    // (`qid-storage/src/sql/ciam.rs:1297`), so the second decider blocks until
    // the winner commits and then observes a non-pending row. Exactly one
    // caller wins `Decided`; the loser returns the trait-defined
    // `Unavailable` carrying the winner's approved interaction, and only the
    // winner's audit is recorded.
    let audit_a = consent_audit(&realm, &user, &aid("decide-a"), "granted", 2100);
    let audit_b = consent_audit(&realm, &user, &aid("decide-b"), "granted", 2100);
    let (decide_a, decide_b) = tokio::join!(
        tokio::spawn({
            let repo = repo_a.clone();
            let realm_id = realm_id.clone();
            let pending_hash = pending_hash.clone();
            let user = user.clone();
            async move {
                repo.decide_aauth_person_token_interaction(
                    &realm_id,
                    ISSUER,
                    &pending_hash,
                    &user,
                    PersonTokenConsentDecision::Approve,
                    2100,
                    &audit_a,
                )
                .await
            }
        }),
        tokio::spawn({
            let repo = repo_b.clone();
            let realm_id = realm_id.clone();
            let pending_hash = pending_hash.clone();
            let user = user.clone();
            async move {
                repo.decide_aauth_person_token_interaction(
                    &realm_id,
                    ISSUER,
                    &pending_hash,
                    &user,
                    PersonTokenConsentDecision::Approve,
                    2100,
                    &audit_b,
                )
                .await
            }
        }),
    );
    let mut decided = 0;
    let mut unavailable = 0;
    for outcome in [decide_a.unwrap()?, decide_b.unwrap()?] {
        match outcome {
            PersonTokenConsentDecisionOutcome::Decided { interaction, grant } => {
                decided += 1;
                assert_eq!(interaction.status, PersonTokenInteractionStatus::Approved);
                assert_eq!(interaction.decided_at, Some(2100));
                let grant = grant.expect("approve yields grant");
                // Grant expiry is min(now + 30d, enrollment expiry).
                assert_eq!(grant.expires_at, consent_grant_expiry(2100, 100_000));
                assert_eq!(grant.expires_at, 100_000);
                assert_eq!(grant.granted_at, 2100);
                assert_eq!(grant.revoked_at, None);
            }
            PersonTokenConsentDecisionOutcome::Unavailable(found) => {
                unavailable += 1;
                // The loser observes the winner's committed approval.
                assert_eq!(found.status, PersonTokenInteractionStatus::Approved);
                assert_eq!(found.decided_at, Some(2100));
            }
            other => panic!("expected decided/unavailable, got {other:?}"),
        }
    }
    assert_eq!(decided, 1, "exactly one decide wins");
    assert_eq!(unavailable, 1, "exactly one decide loses");
    // Exactly one grant row exists for the tuple, and the exact-tuple read
    // hits it while it is active.
    let grants = repo
        .list_aauth_person_token_consent_grants(&realm_id, ISSUER, &user)
        .await?;
    assert_eq!(grants.len(), 1, "{grants:?}");
    assert_eq!(grants[0].resource, RESOURCE);
    assert_eq!(grants[0].granted_at, 2100);
    assert!(
        repo.aauth_person_token_consent_grant(
            &realm_id,
            ISSUER,
            AGENT_ALICE,
            &thumb,
            &user,
            RESOURCE,
            2101
        )
        .await?
        .is_some()
    );
    // Exactly one of the two racing audits is recorded, with the granted
    // action matching the persisted grant.
    let events = repo.list_audit_events(Some(&realm_id), 100).await?;
    let candidates = [aid("decide-a"), aid("decide-b")];
    let decided_ids: Vec<String> = candidates
        .into_iter()
        .filter(|id| events.iter().any(|event| &event.id == id))
        .collect();
    assert_eq!(decided_ids.len(), 1, "{decided_ids:?}");
    let recorded = events
        .iter()
        .find(|event| event.id == decided_ids[0])
        .unwrap();
    assert_eq!(recorded.action, "aauth.person_token_consent.granted");
    assert!(recorded.event_hash.is_some());

    // Revoking the grant hides it from the active-tuple read while the row
    // (with its earlier timestamp) stays listed; revoking an unknown tuple
    // reports false yet still records its audit.
    assert!(
        repo.revoke_aauth_person_token_consent_grant(
            &realm_id,
            ISSUER,
            AGENT_ALICE,
            &thumb,
            &user,
            RESOURCE,
            2200,
            &consent_audit(&realm, &user, &aid("revoke"), "revoked", 2200),
        )
        .await?
    );
    assert!(
        repo.aauth_person_token_consent_grant(
            &realm_id,
            ISSUER,
            AGENT_ALICE,
            &thumb,
            &user,
            RESOURCE,
            2201
        )
        .await?
        .is_none()
    );
    let grants = repo
        .list_aauth_person_token_consent_grants(&realm_id, ISSUER, &user)
        .await?;
    assert_eq!(grants.len(), 1, "{grants:?}");
    assert_eq!(grants[0].revoked_at, Some(2200));
    assert!(
        !repo
            .revoke_aauth_person_token_consent_grant(
                &realm_id,
                ISSUER,
                AGENT_ALICE,
                &thumb,
                &user,
                "https://missing.example.com",
                2200,
                &consent_audit(&realm, &user, &aid("revoke-missing"), "revoked", 2200),
            )
            .await?
    );
    let events = repo.list_audit_events(Some(&realm_id), 100).await?;
    assert!(events.iter().any(|event| event.id == aid("revoke-missing")));

    // Deciding a fresh interaction for the revoked tuple resurrects the grant:
    // the approve upsert clears `revoked_at`
    // (`qid-storage/src/sql/ciam.rs:1458`).
    repo.put_aauth_person_token_interaction(&interaction(
        &realm,
        &aid("i3"),
        &aid("hi3"),
        AGENT_ALICE,
        &user,
        RESOURCE,
        3000,
        3600,
    ))
    .await?;
    let outcome = repo
        .decide_aauth_person_token_interaction(
            &realm_id,
            ISSUER,
            &aid("hi3"),
            &user,
            PersonTokenConsentDecision::Approve,
            3100,
            &consent_audit(&realm, &user, &aid("decide-c"), "granted", 3100),
        )
        .await?;
    match outcome {
        PersonTokenConsentDecisionOutcome::Decided { grant, .. } => {
            let grant = grant.expect("approve yields grant");
            assert_eq!(grant.granted_at, 3100);
            assert_eq!(grant.revoked_at, None);
        }
        other => panic!("expected resurrected grant, got {other:?}"),
    }
    assert!(
        repo.aauth_person_token_consent_grant(
            &realm_id,
            ISSUER,
            AGENT_ALICE,
            &thumb,
            &user,
            RESOURCE,
            3101
        )
        .await?
        .is_some()
    );

    // Seed expired rows: a pending interaction past its TTL, plus Bob's
    // short-lived grant (approved at 1500, capped at his enrollment expiry
    // 2000). A far-future pending interaction stays live through cleanup.
    repo.put_aauth_person_token_interaction(&interaction(
        &realm,
        &aid("exp1"),
        &aid("hexp1"),
        AGENT_ALICE,
        &user,
        RESOURCE_EXP,
        1000,
        1100,
    ))
    .await?;
    repo.put_aauth_person_token_interaction(&interaction(
        &realm,
        &aid("ib-exp"),
        &aid("hib-exp"),
        AGENT_BOB,
        &peer_user,
        RESOURCE,
        1000,
        1600,
    ))
    .await?;
    let outcome = repo
        .decide_aauth_person_token_interaction(
            &realm_id,
            ISSUER,
            &aid("hib-exp"),
            &peer_user,
            PersonTokenConsentDecision::Approve,
            1500,
            &consent_audit(&realm, &peer_user, &aid("decide-bob"), "granted", 1500),
        )
        .await?;
    assert!(
        matches!(outcome, PersonTokenConsentDecisionOutcome::Decided { .. }),
        "{outcome:?}"
    );
    repo.put_aauth_person_token_interaction(&interaction(
        &realm,
        &aid("live1"),
        &aid("hlive1"),
        AGENT_ALICE,
        &user,
        RESOURCE,
        49_500,
        60_000,
    ))
    .await?;

    // Global expiry cleanup removes every expired interaction (any status)
    // and every expired grant (revoked or not); live rows remain. The owned
    // database holds only this test's rows, so the deleted count is exact:
    // six expired interactions (a0, c1, c2, i3, exp1, ib-exp) plus Bob's
    // expired grant.
    let deleted = repo
        .cleanup_expired_aauth_person_token_records(50_000, 1000)
        .await?;
    assert_eq!(deleted, 7);
    for id in ["a0", "c1", "c2", "i3", "exp1", "ib-exp"] {
        assert!(
            repo.aauth_person_token_interaction_by_id(&realm_id, ISSUER, &aid(id))
                .await?
                .is_none(),
            "{id}"
        );
    }
    let live = repo
        .aauth_person_token_interaction_by_id(&realm_id, ISSUER, &aid("live1"))
        .await?
        .expect("live interaction survives cleanup");
    assert_eq!(live.status, PersonTokenInteractionStatus::Pending);
    assert!(
        repo.aauth_person_token_consent_grant(
            &realm_id,
            ISSUER,
            AGENT_ALICE,
            &thumb,
            &user,
            RESOURCE,
            50_001
        )
        .await?
        .is_some()
    );
    assert!(
        repo.list_aauth_person_token_consent_grants(&realm_id, ISSUER, &peer_user)
            .await?
            .is_empty()
    );

    repo.close().await;
    Ok(())
}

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
