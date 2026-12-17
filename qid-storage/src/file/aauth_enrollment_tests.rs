use super::*;
use crate::AnyRepository;
use qid_core::aauth::AgentEnrollment;
use sqlx::Connection;

const ISSUER: &str = "https://ps.example.com";
const OTHER_ISSUER: &str = "https://other.example.com";

fn account(id: &str, realm: &str) -> User {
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

fn enrollment() -> AgentEnrollment {
    AgentEnrollment {
        realm_id: "r".into(),
        person_server_issuer: ISSUER.into(),
        agent_id: "aauth:alice@example.com".into(),
        user_id: "u".into(),
        public_key_jwk: serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "abc"}),
        created_at_epoch_seconds: 10,
        expires_at_epoch_seconds: 20,
        revoked_at_epoch_seconds: None,
    }
}

fn sibling(agent: &str, user: &str, realm: &str, issuer: &str, expires: u64) -> AgentEnrollment {
    AgentEnrollment {
        realm_id: realm.into(),
        person_server_issuer: issuer.into(),
        agent_id: agent.into(),
        user_id: user.into(),
        public_key_jwk: serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "abc"}),
        created_at_epoch_seconds: 10,
        expires_at_epoch_seconds: expires,
        revoked_at_epoch_seconds: None,
    }
}

fn audit(id: &str, op: &str) -> AuditEvent {
    AuditEvent {
        id: id.into(),
        realm_id: Some("r".into()),
        actor: "admin".into(),
        action: format!("aauth.agent_enrollment.{op}"),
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
    for (id, realm) in [("u", "r"), ("v", "r"), ("w", "peer")] {
        repo.create_user(&account(id, realm)).await.unwrap();
    }
    repo.put_aauth_agent_enrollment(&enrollment(), &audit("seed", "put"))
        .await
        .unwrap();
}

#[tokio::test]
async fn sqlite_legacy_enrollment_null_thumbprint_found_and_revocable() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("store.db").display());
    let repo = AnyRepository::connect(&url).await.unwrap();
    seed(&repo).await;
    let realm = RealmId::from("r");
    // Insert pre-thumbprint rows directly (NULL thumbprint), as written
    // before migration 20261212000005: one with a currently valid key, one
    // with a key shape earlier rules accepted (`oth: []`) that current
    // validation rejects.
    let legacy_jwk = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "legacy-key"});
    let thumbprint = qid_core::aauth::jwk_thumbprint(&legacy_jwk).expect("thumbprint");
    let oth_jwk = serde_json::json!({"kty": "RSA", "n": "abc", "e": "AQAB", "oth": []});
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, created_at, expires_at, revoked_at, key_thumbprint) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)")
        .bind("r").bind(ISSUER).bind("aauth:legacy@example.com").bind("u")
        .bind(legacy_jwk.to_string()).bind(10i64).bind(20i64).bind(None::<i64>)
        .execute(&mut conn).await.unwrap();
    sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, created_at, expires_at, revoked_at, key_thumbprint) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)")
        .bind("r").bind(ISSUER).bind("aauth:legacy-oth@example.com").bind("u")
        .bind(oth_jwk.to_string()).bind(10i64).bind(20i64).bind(None::<i64>)
        .execute(&mut conn).await.unwrap();
    drop(conn);
    let found = repo
        .aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
        .await
        .unwrap()
        .expect("legacy row repaired and found");
    assert_eq!(found.agent_id, "aauth:legacy@example.com");
    assert_eq!(found.user_id, "u");
    // The stored thumbprint was persisted by the repair.
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    let stored: Option<(String,)> =
        sqlx::query_as("SELECT key_thumbprint FROM aauth_agent_enrollments WHERE agent_id = $1")
            .bind("aauth:legacy@example.com")
            .fetch_optional(&mut conn)
            .await
            .unwrap();
    assert_eq!(stored.map(|(value,)| value), Some(thumbprint.clone()));
    drop(conn);
    // Revocation succeeds for both rows: the repaired one, and the `oth`
    // one whose key fails current enrollment validation.
    for agent_id in ["aauth:legacy@example.com", "aauth:legacy-oth@example.com"] {
        assert!(
            repo.revoke_aauth_agent_enrollment(
                &realm,
                ISSUER,
                agent_id,
                15,
                &audit(&format!("legacy-revoke-{agent_id}"), "revoke"),
            )
            .await
            .unwrap(),
            "{agent_id}"
        );
    }
    assert_eq!(
        repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:legacy@example.com")
            .await
            .unwrap()
            .and_then(|enrollment| enrollment.revoked_at_epoch_seconds),
        Some(15)
    );
}

#[tokio::test]
async fn file_and_sqlite_aauth_enrollment_lifecycle() {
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
            serde_json::json!({"agent_id":" "}),
            serde_json::json!({"person_server_issuer":"http://ps.example.com"}),
            serde_json::json!({"person_server_issuer":"https://ps.example.com/"}),
            serde_json::json!({"agent_id":"alice@example.com"}),
            serde_json::json!({"agent_id":"aauth:alice"}),
            serde_json::json!({"agent_id":"aauth:@example.com"}),
            serde_json::json!({"agent_id":"aauth:alice@a@b"}),
            serde_json::json!({"public_key_jwk":{"kty":"oct","k":"secret"}}),
            serde_json::json!({"public_key_jwk":{"kty":"RSA","n":"x","e":"AQAB","d":"s"}}),
            serde_json::json!({"public_key_jwk":{"n":"x"}}),
            serde_json::json!({"created_at_epoch_seconds":20}),
            serde_json::json!({"expires_at_epoch_seconds":10}),
            serde_json::json!({"expires_at_epoch_seconds":u64::MAX}),
            serde_json::json!({"revoked_at_epoch_seconds":9}),
        ] {
            let mut value = serde_json::to_value(enrollment()).unwrap();
            value
                .as_object_mut()
                .unwrap()
                .extend(change.as_object().unwrap().clone());
            let candidate: AgentEnrollment = serde_json::from_value(value).unwrap();
            let event = AuditEvent {
                realm_id: Some(candidate.realm_id.clone()),
                target_id: candidate.user_id.clone(),
                ..audit("invalid", "put")
            };
            assert!(
                repo.put_aauth_agent_enrollment(&candidate, &event)
                    .await
                    .is_err(),
                "{change}"
            );
        }
        for bad in [
            AuditEvent {
                actor: " ".into(),
                ..audit("bad-actor", "put")
            },
            AuditEvent {
                realm_id: None,
                ..audit("bad-realm", "put")
            },
            AuditEvent {
                target_type: "client".into(),
                ..audit("bad-target", "put")
            },
            AuditEvent {
                target_id: "v".into(),
                ..audit("bad-user", "put")
            },
            audit("seed", "put"),
            AuditEvent {
                action: "aauth.agent_enrollment.revoke".into(),
                ..audit("bad-action", "put")
            },
        ] {
            assert!(
                repo.put_aauth_agent_enrollment(&enrollment(), &bad)
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:alice@example.com")
                .await
                .unwrap(),
            Some(enrollment())
        );
        for (realm_id, issuer, agent) in [
            (&peer, ISSUER, "aauth:alice@example.com"),
            (&realm, OTHER_ISSUER, "aauth:alice@example.com"),
            (&realm, ISSUER, "aauth:ghost@example.com"),
        ] {
            assert!(
                repo.aauth_agent_enrollment(realm_id, issuer, agent)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        // Insert-or-replace keeps one row per binding.
        let replacement = AgentEnrollment {
            public_key_jwk: serde_json::json!({"kty":"RSA","n":"x","e":"AQAB","x5c":["c"]}),
            ..enrollment()
        };
        let put = audit("replace", "put");
        repo.put_aauth_agent_enrollment(&replacement, &put)
            .await
            .unwrap();
        assert_eq!(
            repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:alice@example.com")
                .await
                .unwrap(),
            Some(replacement.clone())
        );
        // List isolation across realms, issuers and users, in agent order.
        for candidate in [
            sibling("aauth:bob@example.com", "u", "r", ISSUER, 30),
            sibling("aauth:v@example.com", "v", "r", ISSUER, 20),
            sibling("aauth:alice@example.com", "u", "r", OTHER_ISSUER, 20),
            sibling("aauth:alice@example.com", "w", "peer", ISSUER, 25),
        ] {
            let event = AuditEvent {
                realm_id: Some(candidate.realm_id.clone()),
                target_id: candidate.user_id.clone(),
                ..audit(
                    &format!("seed-{}-{}", candidate.user_id, candidate.agent_id),
                    "put",
                )
            };
            repo.put_aauth_agent_enrollment(&candidate, &event)
                .await
                .unwrap();
        }
        let listed = repo
            .list_aauth_agent_enrollments(&realm, ISSUER, "u")
            .await
            .unwrap();
        assert_eq!(
            listed
                .iter()
                .map(|enrollment| enrollment.agent_id.clone())
                .collect::<Vec<_>>(),
            ["aauth:alice@example.com", "aauth:bob@example.com"]
        );
        assert_eq!(
            repo.list_aauth_agent_enrollments(&realm, ISSUER, "v")
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            repo.list_aauth_agent_enrollments(&realm, OTHER_ISSUER, "u")
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            repo.list_aauth_agent_enrollments(&peer, ISSUER, "w")
                .await
                .unwrap()
                .len(),
            1
        );
        // Issuer-wide listing stays scoped to the exact (realm, issuer)
        // binding and orders by (user_id, agent_id) on every backend.
        let issuer_wide = repo
            .list_aauth_agent_enrollments_by_issuer(&realm, ISSUER)
            .await
            .unwrap();
        assert_eq!(
            issuer_wide
                .iter()
                .map(|enrollment| (enrollment.user_id.clone(), enrollment.agent_id.clone()))
                .collect::<Vec<_>>(),
            [
                ("u".to_string(), "aauth:alice@example.com".to_string()),
                ("u".to_string(), "aauth:bob@example.com".to_string()),
                ("v".to_string(), "aauth:v@example.com".to_string()),
            ]
        );
        assert_eq!(
            repo.list_aauth_agent_enrollments_by_issuer(&realm, OTHER_ISSUER)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            repo.list_aauth_agent_enrollments_by_issuer(&peer, ISSUER)
                .await
                .unwrap()
                .len(),
            1
        );
        // Unknown bindings report false but still record the audit.
        assert!(
            !repo
                .revoke_aauth_agent_enrollment(
                    &realm,
                    ISSUER,
                    "aauth:ghost@example.com",
                    12,
                    &AuditEvent {
                        target_id: "ghost".into(),
                        ..audit("ghost-revoke", "revoke")
                    },
                )
                .await
                .unwrap()
        );
        assert!(
            repo.list_audit_events(Some(&realm), 20)
                .await
                .unwrap()
                .iter()
                .any(|event| event.id == "ghost-revoke")
        );
        let revoke = audit("revoke", "revoke");
        assert!(
            repo.revoke_aauth_agent_enrollment(
                &realm,
                ISSUER,
                "aauth:alice@example.com",
                12,
                &revoke
            )
            .await
            .unwrap()
        );
        assert_eq!(
            repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:alice@example.com")
                .await
                .unwrap()
                .and_then(|enrollment| enrollment.revoked_at_epoch_seconds),
            Some(12)
        );
        // Idempotent revocation keeps the earlier timestamp.
        assert!(
            repo.revoke_aauth_agent_enrollment(
                &realm,
                ISSUER,
                "aauth:alice@example.com",
                14,
                &audit("revoke-again", "revoke"),
            )
            .await
            .unwrap()
        );
        assert_eq!(
            repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:alice@example.com")
                .await
                .unwrap()
                .and_then(|enrollment| enrollment.revoked_at_epoch_seconds),
            Some(12)
        );
        for bad in [
            audit("revoke", "revoke"),
            AuditEvent {
                action: "aauth.agent_enrollment.put".into(),
                ..audit("bad-action", "revoke")
            },
            AuditEvent {
                target_id: "v".into(),
                ..audit("bad-user", "revoke")
            },
        ] {
            assert!(
                repo.revoke_aauth_agent_enrollment(
                    &realm,
                    ISSUER,
                    "aauth:alice@example.com",
                    12,
                    &bad
                )
                .await
                .is_err()
            );
        }
        assert!(
            repo.delete_expired_aauth_agent_enrollments(20, 0)
                .await
                .is_err()
        );
        // A fresh, unrevoked enrollment for the revocation failure below:
        // idempotent re-revocation of alice's row writes nothing, so the
        // persistence-boundary failure is exercised on bob's row instead.
        let bob = AgentEnrollment {
            agent_id: "aauth:bob@example.com".into(),
            expires_at_epoch_seconds: 30,
            ..enrollment()
        };
        repo.put_aauth_agent_enrollment(&bob, &audit("seed-bob", "put"))
            .await
            .unwrap();
        // Fail replacement, revocation, cleanup and cascade at the persistence boundary.
        let mut sql = if matches!(repo, AnyRepository::Sql(_)) {
            let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
            sqlx::raw_sql("CREATE TRIGGER fail_replace BEFORE UPDATE ON aauth_agent_enrollments BEGIN SELECT RAISE(ABORT,'failure'); END; CREATE TRIGGER fail_remove BEFORE DELETE ON aauth_agent_enrollments BEGIN SELECT RAISE(ABORT,'failure'); END;").execute(&mut conn).await.unwrap();
            Some(conn)
        } else {
            let stage_block = path.with_added_extension("stage");
            let _ = std::fs::remove_dir_all(&stage_block);
            std::fs::write(&stage_block, b"block").unwrap();
            None
        };
        let failed_put = audit("failed-put", "put");
        assert!(
            repo.put_aauth_agent_enrollment(&replacement, &failed_put)
                .await
                .is_err()
        );
        assert_eq!(
            repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:alice@example.com")
                .await
                .unwrap()
                .and_then(|enrollment| enrollment.revoked_at_epoch_seconds),
            Some(12)
        );
        assert!(
            !repo
                .list_audit_events(Some(&realm), 50)
                .await
                .unwrap()
                .iter()
                .any(|event| event.id == "failed-put")
        );
        assert!(
            repo.revoke_aauth_agent_enrollment(
                &realm,
                ISSUER,
                "aauth:bob@example.com",
                13,
                &audit("failed-revoke", "revoke"),
            )
            .await
            .is_err()
        );
        assert_eq!(
            repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:bob@example.com")
                .await
                .unwrap()
                .and_then(|enrollment| enrollment.revoked_at_epoch_seconds),
            None
        );
        assert!(
            !repo
                .list_audit_events(Some(&realm), 50)
                .await
                .unwrap()
                .iter()
                .any(|event| event.id == "failed-revoke")
        );
        assert!(
            repo.delete_expired_aauth_agent_enrollments(20, 1)
                .await
                .is_err()
        );
        assert!(repo.delete_user("u", Some("r")).await.is_err());
        assert!(repo.get_user_by_id("u").await.unwrap().is_some());
        if let Some(conn) = sql.as_mut() {
            sqlx::raw_sql("DROP TRIGGER fail_replace; DROP TRIGGER fail_remove;")
                .execute(conn)
                .await
                .unwrap();
        } else {
            std::fs::remove_file(path.with_added_extension("stage")).unwrap();
        }
        // Expired rows go in expiry order regardless of revocation; the live
        // bob (expires 30) and peer (expires 25) rows survive.
        for expected in [1, 1, 1, 0] {
            assert_eq!(
                repo.delete_expired_aauth_agent_enrollments(20, 1)
                    .await
                    .unwrap(),
                expected
            );
        }
        assert!(
            repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:alice@example.com")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            repo.list_aauth_agent_enrollments(&realm, ISSUER, "u")
                .await
                .unwrap()
                .len(),
            1
        );
        repo.delete_user("u", Some("r")).await.unwrap();
        assert!(
            repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:bob@example.com")
                .await
                .unwrap()
                .is_none()
        );
        // Deleting the realm purges its remaining enrollments.
        repo.delete_realm(&peer, &"tenant".into()).await.unwrap();
        assert!(
            repo.aauth_agent_enrollment(&peer, ISSUER, "aauth:alice@example.com")
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn file_and_sqlite_aauth_enrollment_thumbprint_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    for url in [
        path.display().to_string(),
        format!("sqlite:{}", dir.path().join("thumb.db").display()),
    ] {
        let repo = AnyRepository::connect(&url).await.unwrap();
        seed(&repo).await;
        let realm = RealmId::from("r");
        let thumbprint = qid_core::aauth::jwk_thumbprint(&enrollment().public_key_jwk).unwrap();
        // The seeded enrollment resolves by thumbprint.
        assert_eq!(
            repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
                .await
                .unwrap()
                .map(|enrollment| enrollment.agent_id),
            Some("aauth:alice@example.com".to_string())
        );
        // Wrong thumbprint, realm, or issuer misses.
        for (realm_id, issuer, candidate) in [
            (RealmId::from("r"), ISSUER, "no-such-thumbprint"),
            (RealmId::from("peer"), ISSUER, thumbprint.as_str()),
            (RealmId::from("r"), OTHER_ISSUER, thumbprint.as_str()),
        ] {
            assert!(
                repo.aauth_agent_enrollment_by_thumbprint(&realm_id, issuer, candidate)
                    .await
                    .unwrap()
                    .is_none(),
                "{url} {realm_id:?} {issuer} {candidate}"
            );
        }
        // Shared key material resolves to the smallest agent_id on both backends.
        let bob = AgentEnrollment {
            agent_id: "aauth:bob@example.com".into(),
            expires_at_epoch_seconds: 30,
            ..enrollment()
        };
        repo.put_aauth_agent_enrollment(&bob, &audit("seed-bob", "put"))
            .await
            .unwrap();
        assert_eq!(
            repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
                .await
                .unwrap()
                .map(|enrollment| enrollment.agent_id),
            Some("aauth:alice@example.com".to_string())
        );
        // Revocation is reported, not filtered: deleting the expired alice
        // hands the lookup to the revoked bob, revocation state included.
        repo.revoke_aauth_agent_enrollment(
            &realm,
            ISSUER,
            "aauth:bob@example.com",
            12,
            &audit("revoke-bob", "revoke"),
        )
        .await
        .unwrap();
        repo.delete_expired_aauth_agent_enrollments(21, 100)
            .await
            .unwrap();
        assert_eq!(
            repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
                .await
                .unwrap()
                .map(|enrollment| (enrollment.agent_id, enrollment.revoked_at_epoch_seconds)),
            Some(("aauth:bob@example.com".to_string(), Some(12)))
        );
        if matches!(repo, AnyRepository::Sql(_)) {
            // Rows predating the thumbprint column carry NULL and stay
            // invisible until a re-put recomputes the column.
            let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
            sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, created_at, expires_at, revoked_at) VALUES ('r','https://ps.example.com','aauth:aardvark@example.com','u','{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"abc\"}',10,60,NULL)")
                .execute(&mut conn)
                .await
                .unwrap();
            assert_eq!(
                repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
                    .await
                    .unwrap()
                    .map(|enrollment| enrollment.agent_id),
                Some("aauth:bob@example.com".to_string())
            );
            let aardvark = AgentEnrollment {
                agent_id: "aauth:aardvark@example.com".into(),
                expires_at_epoch_seconds: 60,
                ..enrollment()
            };
            repo.put_aauth_agent_enrollment(&aardvark, &audit("reput-aardvark", "put"))
                .await
                .unwrap();
            assert_eq!(
                repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
                    .await
                    .unwrap()
                    .map(|enrollment| enrollment.agent_id),
                Some("aauth:aardvark@example.com".to_string())
            );
        }
        // Rotating alice's key moves only her binding to the new thumbprint.
        let mut rotated = enrollment();
        rotated.expires_at_epoch_seconds = 40;
        rotated.public_key_jwk = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"});
        let rotated_thumbprint = qid_core::aauth::jwk_thumbprint(&rotated.public_key_jwk).unwrap();
        assert_ne!(rotated_thumbprint, thumbprint);
        repo.put_aauth_agent_enrollment(&rotated, &audit("rotate", "put"))
            .await
            .unwrap();
        assert_eq!(
            repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &rotated_thumbprint)
                .await
                .unwrap()
                .map(|enrollment| enrollment.agent_id),
            Some("aauth:alice@example.com".to_string())
        );
        let legacy = repo
            .aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
            .await
            .unwrap()
            .map(|enrollment| enrollment.agent_id);
        if matches!(repo, AnyRepository::Sql(_)) {
            assert_eq!(legacy, Some("aauth:aardvark@example.com".to_string()));
        } else {
            assert_eq!(legacy, Some("aauth:bob@example.com".to_string()));
        }
    }
}

#[tokio::test]
async fn sqlite_legacy_thumbprint_repair_pages_past_checked_invalid_rows() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("paged-repair.db").display());
    let repo = AnyRepository::connect(&url).await.unwrap();
    seed(&repo).await;
    let realm = RealmId::from("r");
    let valid_jwk = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "paged-legacy-key"});
    let thumbprint = qid_core::aauth::jwk_thumbprint(&valid_jwk).expect("thumbprint");
    // The seeded enrollment uses a different key, so the direct thumbprint
    // hit misses and the bounded legacy repair runs.
    assert_ne!(
        thumbprint,
        qid_core::aauth::jwk_thumbprint(&enrollment().public_key_jwk).unwrap()
    );
    let invalid_jwk = serde_json::json!({"kty": "OKP", "crv": "Ed25519"});
    assert!(qid_core::aauth::jwk_thumbprint(&invalid_jwk).is_none());
    let valid_agent = "aauth:legacy-zzzz@example.com";
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    for index in 0..1000 {
        let agent_id = format!("aauth:legacy-{index:04}@example.com");
        assert!(agent_id.as_str() < valid_agent);
        sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, created_at, expires_at, revoked_at, key_thumbprint) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)")
            .bind("r").bind(ISSUER).bind(agent_id).bind("u")
            .bind(invalid_jwk.to_string()).bind(10i64).bind(20i64).bind(None::<i64>)
            .execute(&mut conn).await.unwrap();
    }
    sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, created_at, expires_at, revoked_at, key_thumbprint) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)")
        .bind("r").bind(ISSUER).bind(valid_agent).bind("u")
        .bind(valid_jwk.to_string()).bind(10i64).bind(20i64).bind(None::<i64>)
        .execute(&mut conn).await.unwrap();
    drop(conn);
    // The valid row sorts after the 1000 invalid rows, so the first bounded
    // page only inspects invalid rows while the valid row stays pending, so
    // the lookup reports the transient repair-incomplete storage error
    // rather than a definitive miss.
    match repo
        .aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
        .await
    {
        Err(qid_core::QidError::Storage { message }) => assert!(
            message.contains("aauth enrollment thumbprint repair incomplete"),
            "{message}"
        ),
        other => panic!("expected incomplete-repair storage error, got {other:?}"),
    }
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    let marked: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM aauth_agent_enrollments WHERE realm_id = $1 AND person_server_issuer = $2 AND key_thumbprint IS NULL AND key_thumbprint_checked = 1")
            .bind("r").bind(ISSUER)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(marked.0, 1000);
    let valid_state: (Option<String>, i64) =
        sqlx::query_as("SELECT key_thumbprint, key_thumbprint_checked FROM aauth_agent_enrollments WHERE agent_id = $1")
            .bind(valid_agent)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(valid_state, (None, 0));
    drop(conn);
    // The next lookup pages past the checked rows, repairs the valid row,
    // and returns it with its owner.
    let found = repo
        .aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
        .await
        .unwrap()
        .expect("valid legacy row repaired after paging past checked rows");
    assert_eq!(found.agent_id, valid_agent);
    assert_eq!(found.user_id, "u");
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    let stored: (Option<String>, i64) =
        sqlx::query_as("SELECT key_thumbprint, key_thumbprint_checked FROM aauth_agent_enrollments WHERE agent_id = $1")
            .bind(valid_agent)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(stored, (Some(thumbprint), 1));
    // Invalid rows stay marked without becoming authenticatable.
    let invalid_sample: (Option<String>, i64) =
        sqlx::query_as("SELECT key_thumbprint, key_thumbprint_checked FROM aauth_agent_enrollments WHERE agent_id = $1")
            .bind("aauth:legacy-0000@example.com")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(invalid_sample, (None, 1));
    drop(conn);
}

#[tokio::test]
async fn sqlite_migrate_backfills_aauth_enrollment_thumbprints() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite:{}",
        dir.path().join("migrate-backfill.db").display()
    );
    let repo = AnyRepository::connect(&url).await.unwrap();
    seed(&repo).await;
    let realm = RealmId::from("r");
    let valid_jwk =
        serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "migrate-backfill-key"});
    let thumbprint = qid_core::aauth::jwk_thumbprint(&valid_jwk).expect("thumbprint");
    assert_ne!(
        thumbprint,
        qid_core::aauth::jwk_thumbprint(&enrollment().public_key_jwk).unwrap()
    );
    let invalid_jwk = serde_json::json!({"kty": "OKP", "crv": "Ed25519"});
    assert!(qid_core::aauth::jwk_thumbprint(&invalid_jwk).is_none());
    let valid_agent = "aauth:legacy-zzzz@example.com";
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    for index in 0..1001 {
        let agent_id = format!("aauth:legacy-{index:04}@example.com");
        assert!(agent_id.as_str() < valid_agent);
        sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, created_at, expires_at, revoked_at, key_thumbprint) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)")
            .bind("r").bind(ISSUER).bind(agent_id).bind("u")
            .bind(invalid_jwk.to_string()).bind(10i64).bind(20i64).bind(None::<i64>)
            .execute(&mut conn).await.unwrap();
    }
    sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, created_at, expires_at, revoked_at, key_thumbprint) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)")
        .bind("r").bind(ISSUER).bind(valid_agent).bind("u")
        .bind(valid_jwk.to_string()).bind(10i64).bind(20i64).bind(None::<i64>)
        .execute(&mut conn).await.unwrap();
    drop(conn);
    // Startup migration repairs every pending row, so the first lookup hits
    // the indexed thumbprint directly instead of paging.
    repo.migrate().await.unwrap();
    let found = repo
        .aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
        .await
        .unwrap()
        .expect("migrate backfill must repair the valid legacy row");
    assert_eq!(found.agent_id, valid_agent);
    assert_eq!(found.user_id, "u");
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    let stored: (Option<String>, i64) =
        sqlx::query_as("SELECT key_thumbprint, key_thumbprint_checked FROM aauth_agent_enrollments WHERE agent_id = $1")
            .bind(valid_agent)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(stored, (Some(thumbprint), 1));
    let marked: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM aauth_agent_enrollments WHERE realm_id = $1 AND person_server_issuer = $2 AND key_thumbprint IS NULL AND key_thumbprint_checked = 1")
            .bind("r").bind(ISSUER)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(marked.0, 1001);
    drop(conn);
}

#[tokio::test]
async fn sqlite_legacy_thumbprint_repair_lost_race_falls_back_to_fresh_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("race-repair.db").display());
    let repo = AnyRepository::connect(&url).await.unwrap();
    seed(&repo).await;
    let realm = RealmId::from("r");
    let valid_jwk = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "race-legacy-key"});
    let thumbprint = qid_core::aauth::jwk_thumbprint(&valid_jwk).expect("thumbprint");
    // The seeded enrollment uses a different key, so the direct thumbprint
    // hit misses and the bounded legacy repair runs.
    assert_ne!(
        thumbprint,
        qid_core::aauth::jwk_thumbprint(&enrollment().public_key_jwk).unwrap()
    );
    let race_agent = "aauth:legacy-race@example.com";
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, created_at, expires_at, revoked_at, key_thumbprint) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)")
        .bind("r").bind(ISSUER).bind(race_agent).bind("u")
        .bind(valid_jwk.to_string()).bind(10i64).bind(20i64).bind(None::<i64>)
        .execute(&mut conn).await.unwrap();
    // Simulate a competing lookup winning the repair race: persist the
    // expected thumbprint, then IGNORE the outer conditional write so it
    // reports 0 rows affected. `recursive_triggers` stays off, so the
    // inner repair does not re-fire this trigger.
    let escaped_agent = race_agent.replace('\'', "''");
    let escaped_thumbprint = thumbprint.replace('\'', "''");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER aauth_race_sim BEFORE UPDATE ON aauth_agent_enrollments \
         WHEN OLD.agent_id = '{escaped_agent}' AND OLD.key_thumbprint IS NULL AND NEW.key_thumbprint IS NOT NULL \
         BEGIN \
           UPDATE aauth_agent_enrollments SET key_thumbprint = '{escaped_thumbprint}', key_thumbprint_checked = 1 \
           WHERE realm_id = OLD.realm_id AND person_server_issuer = OLD.person_server_issuer AND agent_id = OLD.agent_id; \
           SELECT RAISE(IGNORE); \
         END"
    )))
    .execute(&mut conn)
    .await
    .unwrap();
    drop(conn);
    // The loser's conditional repair affects 0 rows, so without the fresh
    // indexed re-read this lookup would return None.
    let found = repo
        .aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &thumbprint)
        .await
        .unwrap()
        .expect("lost repair race must fall back to the fresh thumbprint lookup");
    assert_eq!(found.agent_id, race_agent);
    assert_eq!(found.user_id, "u");
    assert_eq!(found.public_key_jwk, valid_jwk);
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    let stored: (Option<String>, i64) =
        sqlx::query_as("SELECT key_thumbprint, key_thumbprint_checked FROM aauth_agent_enrollments WHERE agent_id = $1")
            .bind(race_agent)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(stored, (Some(thumbprint), 1));
    sqlx::query("DROP TRIGGER IF EXISTS aauth_race_sim")
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
}

#[tokio::test]
async fn sqlite_legacy_thumbprint_lookup_sees_concurrent_backfill() {
    // Deterministic regression guard for the final indexed recheck: the
    // indexed lookup misses a legacy NULL-thumbprint row, ANOTHER handle's
    // startup backfill thumbprints it, the legacy pending-page query in the
    // SAME lookup then sees no pending row, and the final indexed recheck
    // returns the enrollment. This replaces the earlier uncontrolled
    // `tokio::join!` version, whose timing could let the backfill win before
    // the initial indexed miss and therefore pass even with the recheck
    // deleted. Interleaving is controlled through
    // `SqlRepository::aauth_agent_enrollment_by_thumbprint_with_hook`, whose
    // hook runs exactly between the initial indexed miss and the legacy
    // page query.
    let dir = tempfile::tempdir().unwrap();
    let url = format!(
        "sqlite:{}",
        dir.path().join("concurrent-backfill.db").display()
    );
    let repo = AnyRepository::connect(&url).await.unwrap();
    seed(&repo).await;
    let second = AnyRepository::connect(&url).await.unwrap();
    let realm = RealmId::from("r");
    let valid_jwk =
        serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "concurrent-backfill-key"});
    let thumbprint = qid_core::aauth::jwk_thumbprint(&valid_jwk).expect("thumbprint");
    // The seeded enrollment uses a different key, so the direct thumbprint
    // hit misses and the bounded legacy repair runs.
    assert_ne!(
        thumbprint,
        qid_core::aauth::jwk_thumbprint(&enrollment().public_key_jwk).unwrap()
    );
    let race_agent = "aauth:legacy-concurrent@example.com";
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::query("INSERT INTO aauth_agent_enrollments (realm_id, person_server_issuer, agent_id, user_id, public_key_jwk, created_at, expires_at, revoked_at, key_thumbprint) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL)")
        .bind("r").bind(ISSUER).bind(race_agent).bind("u")
        .bind(valid_jwk.to_string()).bind(10i64).bind(20i64).bind(None::<i64>)
        .execute(&mut conn).await.unwrap();
    // Setup precondition: the row is pending, and nothing is indexed under
    // the target thumbprint, so the lookup's initial indexed query misses.
    let pending: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM aauth_agent_enrollments WHERE realm_id = $1 AND person_server_issuer = $2 AND agent_id = $3 AND key_thumbprint IS NULL AND key_thumbprint_checked = 0")
            .bind("r").bind(ISSUER).bind(race_agent)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(pending.0, 1);
    let indexed_hit: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM aauth_agent_enrollments WHERE realm_id = $1 AND person_server_issuer = $2 AND key_thumbprint = $3 LIMIT 1")
            .bind("r").bind(ISSUER).bind(&thumbprint)
            .fetch_optional(&mut conn)
            .await
            .unwrap();
    assert!(indexed_hit.is_none());
    drop(conn);
    let AnyRepository::Sql(repo_sql) = &repo else {
        panic!("sqlite test requires SQL backend");
    };
    let found = repo_sql
        .aauth_agent_enrollment_by_thumbprint_with_hook(&realm, ISSUER, &thumbprint, async {
            // The hook runs after the initial indexed miss and before the
            // legacy page query. Prove the ordering instead of assuming it:
            // the row is still pending here ...
            let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
            let still_pending: (i64,) =
                sqlx::query_as("SELECT COUNT(*) FROM aauth_agent_enrollments WHERE realm_id = $1 AND person_server_issuer = $2 AND agent_id = $3 AND key_thumbprint IS NULL AND key_thumbprint_checked = 0")
                    .bind("r").bind(ISSUER).bind(race_agent)
                    .fetch_one(&mut conn)
                    .await
                    .unwrap();
            assert_eq!(
                still_pending.0, 1,
                "hook must run while the legacy row is still pending"
            );
            drop(conn);
            // ... then ANOTHER handle backfills/thumbprints it (`migrate`
            // also runs the thumbprint backfill) ...
            second.migrate().await.unwrap();
            // ... and the row is thumbprinted before the legacy page query
            // runs, so that query sees no pending row and only the final
            // indexed recheck can return the enrollment.
            let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
            let thumbprinted: (Option<String>, i64) =
                sqlx::query_as("SELECT key_thumbprint, key_thumbprint_checked FROM aauth_agent_enrollments WHERE agent_id = $1")
                    .bind(race_agent)
                    .fetch_one(&mut conn)
                    .await
                    .unwrap();
            assert_eq!(
                thumbprinted,
                (Some(thumbprint.clone()), 1),
                "second handle must thumbprint the row before the legacy page is read"
            );
            drop(conn);
        })
        .await
        .unwrap()
        .expect("concurrent backfill must not turn a hit into a miss");
    assert_eq!(found.agent_id, race_agent);
    assert_eq!(found.user_id, "u");
    assert_eq!(found.public_key_jwk, valid_jwk);
}

#[tokio::test]
async fn file_legacy_invalid_enrollment_preserved_but_not_authenticatable() {
    // Fixture only: a persisted store holding a valid enrollment plus one
    // legacy row current validation rejects (its validity window is empty,
    // a shape older writers permitted) while its public key still
    // thumbprints normally. No real upgrade is performed; the fixture
    // stands in for a store written under older rules.
    let legacy_agent = "aauth:legacy-invalid@example.com";
    let legacy_value = serde_json::json!({
        "realm_id": "r",
        "person_server_issuer": ISSUER,
        "agent_id": legacy_agent,
        "user_id": "u",
        "public_key_jwk": {"kty": "OKP", "crv": "Ed25519", "x": "legacy-key"},
        "created_at_epoch_seconds": 10,
        "expires_at_epoch_seconds": 10,
        "revoked_at_epoch_seconds": null
    });
    let legacy: AgentEnrollment = serde_json::from_value(legacy_value.clone()).unwrap();
    assert!(
        legacy.validate().is_err(),
        "fixture legacy enrollment must fail current validate()"
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let url = path.display().to_string();
    let repo = AnyRepository::connect(&url).await.unwrap();
    seed(&repo).await;
    drop(repo);

    // Manipulate the persisted JSON directly, then reopen.
    let legacy_key = format!(
        "{}:{}:{}:{}{}{}",
        "r".len(),
        ISSUER.len(),
        legacy_agent.len(),
        "r",
        ISSUER,
        legacy_agent
    );
    let raw = std::fs::read_to_string(&path).unwrap();
    let mut stored: serde_json::Value = serde_json::from_str(&raw).unwrap();
    stored["store"]["aauth_agent_enrollments"][&legacy_key] = legacy_value;
    std::fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();

    // Reopen must succeed instead of rejecting the whole store.
    let repo = AnyRepository::connect(&url).await.unwrap();
    let realm = RealmId::from("r");
    // Valid enrollment lookup and auth path keep working.
    assert_eq!(
        repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:alice@example.com")
            .await
            .unwrap(),
        Some(enrollment())
    );
    let valid_thumbprint = qid_core::aauth::jwk_thumbprint(&enrollment().public_key_jwk).unwrap();
    assert_eq!(
        repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &valid_thumbprint)
            .await
            .unwrap()
            .map(|enrollment| enrollment.agent_id),
        Some("aauth:alice@example.com".to_string())
    );
    // The legacy row is preserved and admin-visible (by binding and list),
    // but never returned by the auth-facing thumbprint lookup.
    assert_eq!(
        repo.aauth_agent_enrollment(&realm, ISSUER, legacy_agent)
            .await
            .unwrap()
            .map(|enrollment| enrollment.agent_id),
        Some(legacy_agent.to_string())
    );
    let listed = repo
        .list_aauth_agent_enrollments(&realm, ISSUER, "u")
        .await
        .unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|enrollment| enrollment.agent_id.as_str())
            .collect::<Vec<_>>(),
        ["aauth:alice@example.com", legacy_agent]
    );
    // The legacy public key has a real RFC 7638 thumbprint, but the legacy
    // row itself (rejected by current validation for its empty validity
    // window) is never indexed under it.
    let legacy_thumbprint =
        qid_core::aauth::jwk_thumbprint(&legacy.public_key_jwk).expect("thumbprint");
    assert!(
        repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &legacy_thumbprint)
            .await
            .unwrap()
            .is_none(),
        "legacy row must not resolve by its key thumbprint"
    );
    // The person-token gate also rejects the legacy agent: a new interaction
    // for its agent/thumbprint must error instead of silently succeeding.
    let legacy_interaction = qid_core::aauth::PersonTokenInteraction {
        id: "legacy-i".into(),
        code_hash: "legacy-h".into(),
        realm_id: "r".into(),
        person_server_issuer: ISSUER.into(),
        agent_id: legacy_agent.into(),
        agent_key_thumbprint: legacy_thumbprint,
        user_id: "u".into(),
        resource: "https://api.example.com".into(),
        status: qid_core::aauth::PersonTokenInteractionStatus::Pending,
        created_at: 1000,
        expires_at: 1600,
        decided_at: None,
    };
    assert!(
        repo.put_aauth_person_token_interaction(&legacy_interaction)
            .await
            .is_err(),
        "legacy agent must not back a new person-token interaction"
    );
    // New writes stay strict: the legacy JWK is rejected on put.
    assert!(
        repo.put_aauth_agent_enrollment(
            &legacy,
            &AuditEvent {
                realm_id: Some("r".into()),
                target_id: "u".into(),
                ..audit("legacy-put", "put")
            },
        )
        .await
        .is_err()
    );
    // Revocation uses transition-only validation, so it succeeds for the
    // legacy row and persists through the flush and another reopen.
    assert!(
        repo.revoke_aauth_agent_enrollment(
            &realm,
            ISSUER,
            legacy_agent,
            15,
            &audit("legacy-revoke", "revoke"),
        )
        .await
        .unwrap()
    );
    assert_eq!(
        repo.aauth_agent_enrollment(&realm, ISSUER, legacy_agent)
            .await
            .unwrap()
            .and_then(|enrollment| enrollment.revoked_at_epoch_seconds),
        Some(15)
    );
    // The flush preserved the legacy row instead of silently dropping it.
    let raw = std::fs::read_to_string(&path).unwrap();
    let stored: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        stored["store"]["aauth_agent_enrollments"][&legacy_key]["revoked_at_epoch_seconds"],
        serde_json::json!(15)
    );
    drop(repo);
    let repo = AnyRepository::connect(&url).await.unwrap();
    assert_eq!(
        repo.aauth_agent_enrollment(&realm, ISSUER, legacy_agent)
            .await
            .unwrap()
            .and_then(|enrollment| enrollment.revoked_at_epoch_seconds),
        Some(15)
    );
    assert_eq!(
        repo.aauth_agent_enrollment_by_thumbprint(&realm, ISSUER, &valid_thumbprint)
            .await
            .unwrap()
            .map(|enrollment| enrollment.agent_id),
        Some("aauth:alice@example.com".to_string())
    );
    // An unrelated user is still readable.
    assert!(repo.get_user_by_id("v").await.unwrap().is_some());
}
