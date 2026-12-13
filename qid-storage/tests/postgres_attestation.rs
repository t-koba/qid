#![cfg(test)]

//! Server-backed attestation lifecycle evidence. CI supplies a disposable
//! database; local runs skip unless QID_TEST_POSTGRES_URL is set. Never use
//! a production database.
use qid_core::{
    identity_assurance::Attestation,
    models::{AuditEvent, User},
    tenant::RealmId,
};
use qid_storage::{SqlRepository, prelude::*};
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
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();

    // Unique realm/user/audit IDs isolate this run on the shared CI database.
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
        .await
        .unwrap();
    }
    repo.create_user(&account(&realm, &user)).await.unwrap();

    // Put with audit, then read back the active attestation.
    let seed = proof(&realm, &user);
    repo.put_ciam_attestation(&seed, 10, &audit(&realm, &user, &aid("seed"), "put"))
        .await
        .unwrap();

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
        let mut value = serde_json::to_value(proof(&realm, &user)).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        let snapshot: Attestation = serde_json::from_value(value).unwrap();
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
    .await
    .unwrap();
    assert!(
        repo.current_ciam_attestation(&peer_id, &user, 10)
            .await
            .unwrap()
            .is_none()
    );

    // Active only within [verified_at, expires_at).
    for now in [9, 20] {
        assert!(
            repo.current_ciam_attestation(&realm_id, &user, now)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        repo.current_ciam_attestation(&realm_id, &user, 10)
            .await
            .unwrap(),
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
        repo.current_ciam_attestation(&realm_id, &user, 11)
            .await
            .unwrap(),
        Some(seed.clone()),
        "a failing audit must leave no attestation behind"
    );

    // Replacement commits atomically with its audit.
    repo.put_ciam_attestation(&replacement, 11, &put)
        .await
        .unwrap();

    // Expiry cleanup removes expired records while the unexpired survives.
    for (id, name) in [("v", "v"), ("w", "w")] {
        let user_id = format!("{user}-{id}");
        repo.create_user(&account(&realm, &user_id)).await.unwrap();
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
        .await
        .unwrap();
    }
    assert!(repo.cleanup_expired_ciam_attestations(20, 0).await.is_err());
    // Cleanup is global across realms, and this disposable database may
    // already hold expired attestations from other fixtures. With limit 1
    // each call still deletes exactly one row while our two seeded expired
    // rows remain, so the first two counts are exact; a third call must not
    // be asserted to return 0. Drain instead and prove isolation by
    // read-back: our expired rows are gone, the unexpired replacement stays.
    for _ in 0..2 {
        assert_eq!(
            repo.cleanup_expired_ciam_attestations(20, 1).await.unwrap(),
            1
        );
    }
    for _ in 0..100 {
        if repo
            .cleanup_expired_ciam_attestations(20, 1000)
            .await
            .unwrap()
            == 0
        {
            break;
        }
    }
    // Read back at 10, when the seeded v/w attestations were valid: at 20
    // an expired-but-stored row would also read as None, proving nothing
    // about deletion. None at 10 proves the rows were actually removed.
    for id in ["v", "w"] {
        assert!(
            repo.current_ciam_attestation(&realm_id, &format!("{user}-{id}"), 10)
                .await
                .unwrap()
                .is_none(),
            "expired attestation {id} must be gone after cleanup"
        );
    }
    assert_eq!(
        repo.current_ciam_attestation(&realm_id, &user, 20)
            .await
            .unwrap(),
        Some(replacement.clone())
    );

    // Revoke and read back the revoked (inactive) semantics.
    repo.revoke_ciam_attestation(&realm_id, &user, &revoke)
        .await
        .unwrap();
    assert!(
        repo.current_ciam_attestation(&realm_id, &user, 11)
            .await
            .unwrap()
            .is_none()
    );

    // The replacement and revocation audits are chained into history.
    let events = repo.list_audit_events(Some(&realm_id), 10).await.unwrap();
    assert_eq!(events.len(), 5);
    for expected in [&put, &revoke] {
        let event = events.iter().find(|e| e.id == expected.id).unwrap();
        assert_eq!(event.action, expected.action);
        assert!(event.event_hash.is_some());
    }

    // Deleting the user cascades its attestation; a recreated user starts clean.
    repo.put_ciam_attestation(&seed, 11, &audit(&realm, &user, &aid("restore"), "put"))
        .await
        .unwrap();
    repo.delete_user(&user, Some(&realm)).await.unwrap();
    repo.create_user(&account(&realm, &user)).await.unwrap();
    assert!(
        repo.current_ciam_attestation(&realm_id, &user, 11)
            .await
            .unwrap()
            .is_none()
    );

    repo.close().await;
}
