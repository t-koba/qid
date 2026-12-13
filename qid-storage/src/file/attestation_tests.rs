use super::*;
use crate::AnyRepository;
use qid_core::identity_assurance::Attestation;
use sqlx::Connection;

fn account(id: &str) -> User {
    User {
        id: id.into(),
        realm_id: "r".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    }
}

fn proof() -> Attestation {
    Attestation {
        realm_id: "r".into(),
        user_id: "u".into(),
        trust_framework: "test".into(),
        verified_at_epoch_seconds: 10,
        expires_at_epoch_seconds: 20,
        claims: [("name".into(), "Verified".into())].into(),
    }
}

fn audit(id: &str, op: &str) -> AuditEvent {
    AuditEvent {
        id: id.into(),
        realm_id: Some("r".into()),
        actor: "admin".into(),
        action: format!("ciam.attestation.{op}"),
        target_type: "user".into(),
        target_id: "u".into(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: 10,
        previous_hash: None,
        event_hash: None,
    }
}

async fn seed(repo: &impl crate::Repository) {
    for realm in ["r", "peer"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.org"),
            None,
        )
        .await
        .unwrap();
    }
    repo.create_user(&account("u")).await.unwrap();
    repo.put_ciam_attestation(&proof(), 10, &audit("seed", "put"))
        .await
        .unwrap();
}

#[tokio::test]
async fn file_and_sqlite_attestation_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    for url in [
        path.display().to_string(),
        format!("sqlite:{}", dir.path().join("store.db").display()),
    ] {
        let repo = AnyRepository::connect(&url).await.unwrap();
        seed(&repo).await;
        let realm = RealmId::from("r");
        let peer = RealmId::from("peer");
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
            let mut value = serde_json::to_value(proof()).unwrap();
            value
                .as_object_mut()
                .unwrap()
                .extend(change.as_object().unwrap().clone());
            let snapshot: Attestation = serde_json::from_value(value).unwrap();
            let event = AuditEvent {
                realm_id: Some(snapshot.realm_id.clone()),
                target_id: snapshot.user_id.clone(),
                ..audit("invalid", "put")
            };
            assert!(
                repo.put_ciam_attestation(&snapshot, 15, &event)
                    .await
                    .is_err(),
                "{change}"
            );
        }
        repo.store_ciam_progressive_profile(&CiamProgressiveProfile {
            id: "p".into(),
            realm_id: "r".into(),
            user_id: "u".into(),
            profile_json: serde_json::json!({"name":"Edited"}),
            passwordless_migrated_at: None,
            created_at: 11,
            updated_at: 11,
        })
        .await
        .unwrap();
        repo.revoke_ciam_attestation(
            &peer,
            "u",
            &AuditEvent {
                realm_id: Some("peer".into()),
                ..audit("peer", "revoke")
            },
        )
        .await
        .unwrap();
        assert!(
            repo.current_ciam_attestation(&peer, "u", 10)
                .await
                .unwrap()
                .is_none()
        );
        for now in [9, 20] {
            assert!(
                repo.current_ciam_attestation(&realm, "u", now)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(
            repo.current_ciam_attestation(&realm, "u", 10)
                .await
                .unwrap(),
            Some(proof())
        );
        let replacement = Attestation {
            claims: BTreeMap::new(),
            expires_at_epoch_seconds: 30,
            ..proof()
        };
        let put = audit("replace", "put");
        let revoke = audit("remove", "revoke");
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
            audit("seed", "put"),
        ] {
            assert!(
                repo.put_ciam_attestation(&replacement, 11, &bad)
                    .await
                    .is_err()
            );
        }
        for bad in [&put, &audit("seed", "revoke")] {
            assert!(
                repo.revoke_ciam_attestation(&realm, "u", bad)
                    .await
                    .is_err()
            );
        }
        // Fail replacement, revocation, cleanup and cascade at the persistence boundary.
        let mut sql = if matches!(repo, AnyRepository::Sql(_)) {
            let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
            sqlx::raw_sql("CREATE TRIGGER fail_replace BEFORE UPDATE ON ciam_attestations BEGIN SELECT RAISE(ABORT,'failure'); END; CREATE TRIGGER fail_remove BEFORE DELETE ON ciam_attestations BEGIN SELECT RAISE(ABORT,'failure'); END;").execute(&mut conn).await.unwrap();
            Some(conn)
        } else {
            let stage_block = path.with_added_extension("stage");
            let _ = std::fs::remove_dir_all(&stage_block);
            std::fs::write(&stage_block, b"block").unwrap();
            None
        };
        assert!(
            repo.put_ciam_attestation(&replacement, 11, &put)
                .await
                .is_err()
        );
        assert!(
            repo.revoke_ciam_attestation(&realm, "u", &revoke)
                .await
                .is_err()
        );
        assert!(repo.cleanup_expired_ciam_attestations(20, 1).await.is_err());
        assert!(repo.delete_user("u", Some("r")).await.is_err());
        assert_eq!(
            repo.current_ciam_attestation(&realm, "u", 11)
                .await
                .unwrap(),
            Some(proof())
        );
        if let Some(conn) = sql.as_mut() {
            sqlx::raw_sql("DROP TRIGGER fail_replace; DROP TRIGGER fail_remove;")
                .execute(conn)
                .await
                .unwrap();
        } else {
            std::fs::remove_file(path.with_added_extension("stage")).unwrap();
        }
        repo.put_ciam_attestation(&replacement, 11, &put)
            .await
            .unwrap();
        for id in ["v", "w"] {
            repo.create_user(&account(id)).await.unwrap();
            repo.put_ciam_attestation(
                &Attestation {
                    user_id: id.into(),
                    ..proof()
                },
                10,
                &AuditEvent {
                    target_id: id.into(),
                    ..audit(id, "put")
                },
            )
            .await
            .unwrap();
        }
        drop(repo);
        let repo = AnyRepository::connect(&url).await.unwrap();
        assert!(repo.cleanup_expired_ciam_attestations(20, 0).await.is_err());
        for expected in [1, 1, 0] {
            assert_eq!(
                repo.cleanup_expired_ciam_attestations(20, 1).await.unwrap(),
                expected
            );
        }
        assert_eq!(
            repo.current_ciam_attestation(&realm, "u", 20)
                .await
                .unwrap(),
            Some(replacement)
        );
        repo.revoke_ciam_attestation(&realm, "u", &revoke)
            .await
            .unwrap();
        assert!(
            repo.current_ciam_attestation(&realm, "u", 11)
                .await
                .unwrap()
                .is_none()
        );
        let events = repo.list_audit_events(Some(&realm), 10).await.unwrap();
        assert_eq!(events.len(), 5);
        for expected in [put, revoke] {
            let event = events.iter().find(|e| e.id == expected.id).unwrap();
            assert_eq!(event.action, expected.action);
            assert!(event.event_hash.is_some());
        }
        repo.put_ciam_attestation(&proof(), 11, &audit("restore", "put"))
            .await
            .unwrap();
        repo.delete_user("u", Some("r")).await.unwrap();
        repo.create_user(&account("u")).await.unwrap();
        assert!(
            repo.current_ciam_attestation(&realm, "u", 11)
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn cancelled_attestation_write_completes_rollback() {
    use super::persistence_tests::{TestFile, assert_pending, complete, pause_next_write};
    let (file, repo) = TestFile::new().await;
    seed(&repo).await;
    let (reached, resume) = pause_next_write(&repo, false);
    let realm = RealmId::from("r");
    let revoke = audit("remove", "revoke");
    let mut revoke = Box::pin(repo.revoke_ciam_attestation(&realm, "u", &revoke));
    assert_pending(revoke.as_mut()).await;
    complete(reached).await.unwrap();
    drop(revoke);
    assert!(repo.store.try_read().is_err());
    resume.send(()).unwrap();
    assert_eq!(
        complete(repo.current_ciam_attestation(&realm, "u", 10))
            .await
            .unwrap(),
        Some(proof())
    );
    assert_eq!(repo.list_audit_events(None, 10).await.unwrap().len(), 1);
    drop(repo);
    assert_eq!(
        file.reopen()
            .await
            .cleanup_expired_ciam_attestations(20, 1)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn failed_attestation_replacement_discards_staged_claim_and_audit() {
    use super::persistence_tests::{assert_pending, complete, pause_next_write};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.tmp");
    let tmp = path.with_added_extension("stage").join("current.tmp");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    seed(&repo).await;
    let before = std::fs::read(&path).unwrap();
    let replacement = Attestation {
        claims: [("name".into(), "Uncommitted".into())].into(),
        ..proof()
    };
    let put = audit("replace", "put");
    let (reached, resume) = pause_next_write(&repo, true);
    let mut attempt = Box::pin(repo.put_ciam_attestation(&replacement, 11, &put));
    assert_pending(attempt.as_mut()).await;
    complete(reached).await.unwrap();
    let staged: Store = serde_json::from_slice(&std::fs::read(&tmp).unwrap()).unwrap();
    assert_eq!(staged.ciam_attestations["u"], replacement);
    assert_eq!(staged.audit_events.len(), 2);
    resume.send(()).unwrap();
    assert!(complete(attempt).await.is_err());
    assert!(!tmp.exists());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        repo.current_ciam_attestation(&"r".into(), "u", 11)
            .await
            .unwrap(),
        Some(proof())
    );
    let events = repo.list_audit_events(None, 10).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id, "seed");

    std::fs::write(&tmp, "unrelated").unwrap();
    assert!(
        repo.put_ciam_attestation(&replacement, 11, &put)
            .await
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&tmp).unwrap(), "unrelated");
}
