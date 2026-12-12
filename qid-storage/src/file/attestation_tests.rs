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
    repo.put_ciam_attestation(&proof(), 10).await.unwrap();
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
            assert!(
                repo.put_ciam_attestation(&serde_json::from_value(value).unwrap(), 15)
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
        repo.revoke_ciam_attestation(&peer, "u").await.unwrap();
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
        // Fail replacement, revocation, cleanup and cascade at the persistence boundary.
        let mut sql = if matches!(repo, AnyRepository::Sql(_)) {
            let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
            sqlx::raw_sql("CREATE TRIGGER fail_replace BEFORE UPDATE ON ciam_attestations BEGIN SELECT RAISE(ABORT,'failure'); END; CREATE TRIGGER fail_remove BEFORE DELETE ON ciam_attestations BEGIN SELECT RAISE(ABORT,'failure'); END;").execute(&mut conn).await.unwrap();
            Some(conn)
        } else {
            std::fs::create_dir(path.with_extension("tmp")).unwrap();
            None
        };
        assert!(repo.put_ciam_attestation(&replacement, 11).await.is_err());
        assert!(repo.revoke_ciam_attestation(&realm, "u").await.is_err());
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
            std::fs::remove_dir(path.with_extension("tmp")).unwrap();
        }
        repo.put_ciam_attestation(&replacement, 11).await.unwrap();
        for id in ["v", "w"] {
            repo.create_user(&account(id)).await.unwrap();
            repo.put_ciam_attestation(
                &Attestation {
                    user_id: id.into(),
                    ..proof()
                },
                10,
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
        repo.revoke_ciam_attestation(&realm, "u").await.unwrap();
        assert!(
            repo.current_ciam_attestation(&realm, "u", 11)
                .await
                .unwrap()
                .is_none()
        );
        repo.put_ciam_attestation(&proof(), 11).await.unwrap();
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
    let (reached, resume) = pause_next_write(&repo, true);
    let realm = RealmId::from("r");
    let mut revoke = Box::pin(repo.revoke_ciam_attestation(&realm, "u"));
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
