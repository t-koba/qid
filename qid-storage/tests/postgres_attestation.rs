#![cfg(test)]

//! Server-backed attestation lifecycle evidence. CI supplies a reachable
//! PostgreSQL server; this test creates its own owned database and drops it
//! afterwards. Local runs skip unless QID_TEST_POSTGRES_URL is set. Never use
//! a production database.
use qid_core::{
    identity_assurance::Attestation,
    models::{AuditEvent, User},
    tenant::RealmId,
};
use qid_storage::{SqlRepository, prelude::*};
use sqlx::{ConnectOptions, PgPool, postgres::PgConnectOptions};
use std::collections::BTreeMap;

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

fn proof(realm: &str, user: &str) -> Attestation {
    Attestation {
        realm_id: realm.into(),
        user_id: user.into(),
        trust_framework: "test".into(),
        verified_at_epoch_seconds: 10,
        expires_at_epoch_seconds: 20,
        claims: [("name".into(), "Verified".into())].into(),
    }
}

fn audit(realm: &str, user: &str, id: &str, op: &str) -> AuditEvent {
    AuditEvent {
        id: id.into(),
        realm_id: Some(realm.into()),
        actor: "admin".into(),
        action: format!("ciam.attestation.{op}"),
        target_type: "user".into(),
        target_id: user.into(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: 10,
        previous_hash: None,
        event_hash: None,
    }
}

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
    let tenant = format!("tenant-attest-{suffix}");
    let realm = format!("attest-r-{suffix}");
    let peer = format!("attest-peer-{suffix}");
    let user = format!("attest-u-{suffix}");
    let aid = |name: &str| format!("attest-{suffix}-{name}");
    let realm_id = RealmId::from(realm.clone());
    let peer_id = RealmId::from(peer.clone());

    for name in [&realm, &peer] {
        repo.create_realm(
            &tenant.clone().into(),
            &name.clone().into(),
            &format!("https://{name}.example.org"),
            None,
        )
        .await?;
    }
    repo.create_user(&account(&realm, &user)).await?;

    // Put with audit, then read back the active attestation.
    let seed = proof(&realm, &user);
    repo.put_ciam_attestation(&seed, 10, &audit(&realm, &user, &aid("seed"), "put"))
        .await?;

    // Invalid snapshots are rejected, mirroring the file/SQLite contract.
    for change in [
        serde_json::json!({"realm_id":"peer"}),
        serde_json::json!({"user_id":"missing"}),
        serde_json::json!({"realm_id":""}),
        serde_json::json!({"user_id":" "}),
        serde_json::json!({"trust_framework":" "}),
        serde_json::json!({"claims":{"time":"x"}}),
        serde_json::json!({"claims":{"":"x"}}),
        serde_json::json!({"verified_at_epoch_seconds":0}),
        serde_json::json!({"verified_at_epoch_seconds":16}),
        serde_json::json!({"expires_at_epoch_seconds":15}),
        serde_json::json!({"expires_at_epoch_seconds":253402300800u64}),
        serde_json::json!({"expires_at_epoch_seconds":u64::MAX}),
    ] {
        let mut value = serde_json::to_value(proof(&realm, &user))?;
        value
            .as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        let snapshot: Attestation = serde_json::from_value(value)?;
        let event = AuditEvent {
            realm_id: Some(snapshot.realm_id.clone()),
            target_id: snapshot.user_id.clone(),
            ..audit(&realm, &user, &aid("invalid"), "put")
        };
        assert!(
            repo.put_ciam_attestation(&snapshot, 15, &event)
                .await
                .is_err(),
            "{change}"
        );
    }

    // Revoking the peer realm is a no-op for this realm's attestation.
    repo.revoke_ciam_attestation(
        &peer_id,
        &user,
        &AuditEvent {
            realm_id: Some(peer.clone()),
            ..audit(&peer, &user, &aid("peer"), "revoke")
        },
    )
    .await?;
    assert!(
        repo.current_ciam_attestation(&peer_id, &user, 10)
            .await?
            .is_none()
    );

    // Active only within [verified_at, expires_at).
    for now in [9, 20] {
        assert!(
            repo.current_ciam_attestation(&realm_id, &user, now)
                .await?
                .is_none()
        );
    }
    assert_eq!(
        repo.current_ciam_attestation(&realm_id, &user, 10).await?,
        Some(seed.clone())
    );

    // Invalid audits are rejected and leave the stored attestation untouched.
    let replacement = Attestation {
        claims: BTreeMap::new(),
        expires_at_epoch_seconds: 30,
        ..proof(&realm, &user)
    };
    let put = audit(&realm, &user, &aid("replace"), "put");
    let revoke = audit(&realm, &user, &aid("remove"), "revoke");
    for bad in [
        AuditEvent {
            actor: " ".into(),
            ..put.clone()
        },
        AuditEvent {
            realm_id: None,
            ..put.clone()
        },
        AuditEvent {
            target_type: "client".into(),
            ..put.clone()
        },
        AuditEvent {
            target_id: "v".into(),
            ..put.clone()
        },
        revoke.clone(),
        audit(&realm, &user, &aid("seed"), "put"),
    ] {
        assert!(
            repo.put_ciam_attestation(&replacement, 11, &bad)
                .await
                .is_err()
        );
    }
    for bad in [&put, &audit(&realm, &user, &aid("seed"), "revoke")] {
        assert!(
            repo.revoke_ciam_attestation(&realm_id, &user, bad)
                .await
                .is_err()
        );
    }
    assert_eq!(
        repo.current_ciam_attestation(&realm_id, &user, 11).await?,
        Some(seed.clone()),
        "a failing audit must leave no attestation behind"
    );

    // Replacement commits atomically with its audit.
    repo.put_ciam_attestation(&replacement, 11, &put).await?;

    // Expiry cleanup removes expired records while the unexpired survives.
    for (id, name) in [("v", "v"), ("w", "w")] {
        let user_id = format!("{user}-{id}");
        repo.create_user(&account(&realm, &user_id)).await?;
        repo.put_ciam_attestation(
            &Attestation {
                user_id: user_id.clone(),
                ..proof(&realm, &user)
            },
            10,
            &AuditEvent {
                target_id: user_id.clone(),
                ..audit(&realm, &user_id, &aid(name), "put")
            },
        )
        .await?;
    }
    assert!(repo.cleanup_expired_ciam_attestations(20, 0).await.is_err());
    // The owned database starts empty, so limit-1 cleanup is exact: the two
    // seeded expired rows delete one by one, then a third call deletes nothing.
    let deleted = repo.cleanup_expired_ciam_attestations(20, 1).await?;
    assert_eq!(deleted, 1);
    let deleted = repo.cleanup_expired_ciam_attestations(20, 1).await?;
    assert_eq!(deleted, 1);
    let deleted = repo.cleanup_expired_ciam_attestations(20, 1).await?;
    assert_eq!(deleted, 0);
    // Read back at 10, when the seeded v/w attestations were valid: at 20
    // an expired-but-stored row would also read as None, proving nothing
    // about deletion. None at 10 proves the rows were actually removed.
    for id in ["v", "w"] {
        assert!(
            repo.current_ciam_attestation(&realm_id, &format!("{user}-{id}"), 10)
                .await?
                .is_none(),
            "expired attestation {id} must be gone after cleanup"
        );
    }
    assert_eq!(
        repo.current_ciam_attestation(&realm_id, &user, 20).await?,
        Some(replacement.clone())
    );

    // Revoke and read back the revoked (inactive) semantics.
    repo.revoke_ciam_attestation(&realm_id, &user, &revoke)
        .await?;
    assert!(
        repo.current_ciam_attestation(&realm_id, &user, 11)
            .await?
            .is_none()
    );

    // The replacement and revocation audits are chained into history.
    let events = repo.list_audit_events(Some(&realm_id), 10).await?;
    assert_eq!(events.len(), 5);
    for expected in [&put, &revoke] {
        let event = events.iter().find(|e| e.id == expected.id).unwrap();
        assert_eq!(event.action, expected.action);
        assert!(event.event_hash.is_some());
    }

    // Deleting the user cascades its attestation; a recreated user starts clean.
    repo.put_ciam_attestation(&seed, 11, &audit(&realm, &user, &aid("restore"), "put"))
        .await?;
    repo.delete_user(&user, Some(&realm)).await?;
    repo.create_user(&account(&realm, &user)).await?;
    assert!(
        repo.current_ciam_attestation(&realm_id, &user, 11)
            .await?
            .is_none()
    );

    repo.close().await;
    Ok(())
}
