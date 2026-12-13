use super::*;
use crate::AnyRepository;
use qid_core::aauth::{
    PersonTokenConsentDecision, PersonTokenConsentDecisionOutcome, PersonTokenInteraction,
    PersonTokenInteractionStatus, consent_grant_expiry,
};
use sqlx::Connection;

const ISSUER: &str = "https://ps.example.com";
const RESOURCE: &str = "https://api.example.com";
const OTHER_RESOURCE: &str = "https://other.example.com";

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

fn enrollment_for(user: &str) -> qid_core::aauth::AgentEnrollment {
    qid_core::aauth::AgentEnrollment {
        realm_id: "r".into(),
        person_server_issuer: ISSUER.into(),
        agent_id: "aauth:alice@example.com".into(),
        user_id: user.into(),
        public_key_jwk: serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "abc"}),
        created_at_epoch_seconds: 100,
        expires_at_epoch_seconds: 100_000,
        revoked_at_epoch_seconds: None,
    }
}

fn thumbprint() -> String {
    qid_core::aauth::jwk_thumbprint(
        &serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "abc"}),
    )
    .unwrap()
}

fn interaction(id: &str, code_hash: &str, resource: &str, created: u64) -> PersonTokenInteraction {
    PersonTokenInteraction {
        id: id.into(),
        code_hash: code_hash.into(),
        realm_id: "r".into(),
        person_server_issuer: ISSUER.into(),
        agent_id: "aauth:alice@example.com".into(),
        agent_key_thumbprint: thumbprint(),
        user_id: "u".into(),
        resource: resource.into(),
        status: PersonTokenInteractionStatus::Pending,
        created_at: created,
        expires_at: created + 600,
        decided_at: None,
    }
}

fn consent_audit(id: &str, op: &str) -> AuditEvent {
    AuditEvent {
        id: id.into(),
        realm_id: Some("r".into()),
        actor: "admin".into(),
        action: format!("aauth.person_token_consent.{op}"),
        target_type: "user".into(),
        target_id: "u".into(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: 1500,
        previous_hash: None,
        event_hash: None,
    }
}

fn enrollment_audit(id: &str, op: &str) -> AuditEvent {
    AuditEvent {
        id: format!("enr-{id}"),
        realm_id: Some("r".into()),
        actor: "admin".into(),
        action: format!("aauth.agent_enrollment.{op}"),
        target_type: "user".into(),
        target_id: "u".into(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: 100,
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
    repo.put_aauth_agent_enrollment(&enrollment_for("u"), &enrollment_audit("seed", "put"))
        .await
        .unwrap();
}

async fn audit_ids(repo: &impl crate::Repository, realm: &RealmId) -> Vec<String> {
    repo.list_audit_events(Some(realm), 100)
        .await
        .unwrap()
        .into_iter()
        .map(|event| event.id)
        .collect()
}

#[tokio::test]
async fn file_and_sqlite_consent_supersede_and_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    for url in [
        path.display().to_string(),
        format!("sqlite:{}", dir.path().join("store.db").display()),
    ] {
        let repo = AnyRepository::connect(&url).await.unwrap();
        seed(&repo).await;
        let realm = RealmId::from("r");
        repo.put_aauth_person_token_interaction(&interaction("i1", "h1", RESOURCE, 1000))
            .await
            .unwrap();
        // Same tuple supersedes the first.
        repo.put_aauth_person_token_interaction(&interaction("i2", "h2", RESOURCE, 1100))
            .await
            .unwrap();
        let first = repo
            .aauth_person_token_interaction_by_id(&realm, ISSUER, "i1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.status, PersonTokenInteractionStatus::Superseded);
        assert_eq!(first.decided_at, Some(1100));
        // Other resource does not supersede.
        repo.put_aauth_person_token_interaction(&interaction("i3", "h3", OTHER_RESOURCE, 1200))
            .await
            .unwrap();
        let second = repo
            .aauth_person_token_interaction_by_id(&realm, ISSUER, "i2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(second.status, PersonTokenInteractionStatus::Pending);
        // Other thumbprint does not supersede: put with different key requires
        // a matching enrollment, so it fails ownership before superseding.
        let mut other_key = interaction("i4", "h4", RESOURCE, 1300);
        other_key.agent_key_thumbprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
        assert!(
            repo.put_aauth_person_token_interaction(&other_key)
                .await
                .is_err()
        );
        let second = repo
            .aauth_person_token_interaction_by_id(&realm, ISSUER, "i2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(second.status, PersonTokenInteractionStatus::Pending);
        // Duplicate id and duplicate code hash conflict.
        assert!(
            repo.put_aauth_person_token_interaction(&interaction("i2", "h-new", RESOURCE, 1400))
                .await
                .is_err()
        );
        assert!(
            repo.put_aauth_person_token_interaction(&interaction("i-new", "h2", RESOURCE, 1400))
                .await
                .is_err()
        );
        // Code-hash lookup hits the pending row.
        let by_hash = repo
            .aauth_person_token_interaction_by_code_hash(&realm, ISSUER, "h2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_hash.id, "i2");
    }
}

#[tokio::test]
async fn file_and_sqlite_consent_approve_grant_and_single_use() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    for url in [
        path.display().to_string(),
        format!("sqlite:{}", dir.path().join("store.db").display()),
    ] {
        let repo = AnyRepository::connect(&url).await.unwrap();
        seed(&repo).await;
        let realm = RealmId::from("r");
        repo.put_aauth_person_token_interaction(&interaction("i1", "h1", RESOURCE, 1000))
            .await
            .unwrap();
        let outcome = repo
            .decide_aauth_person_token_interaction(
                &realm,
                ISSUER,
                "h1",
                "u",
                PersonTokenConsentDecision::Approve,
                1500,
                &consent_audit(&format!("g-{}-1", url.len()), "granted"),
            )
            .await
            .unwrap();
        let (decided, grant) = match outcome {
            PersonTokenConsentDecisionOutcome::Decided { interaction, grant } => {
                (interaction, grant)
            }
            other => panic!("expected decided, got {other:?}"),
        };
        assert_eq!(decided.status, PersonTokenInteractionStatus::Approved);
        assert_eq!(decided.decided_at, Some(1500));
        let grant = grant.expect("approve yields grant");
        // Grant expiry is min(now+30d, enrollment expiry).
        assert_eq!(grant.expires_at, consent_grant_expiry(1500, 100_000));
        assert_eq!(grant.expires_at, 100_000);
        assert_eq!(grant.granted_at, 1500);
        assert_eq!(grant.revoked_at, None);
        // Exact-tuple hit while active; wrong bindings miss.
        assert!(
            repo.aauth_person_token_consent_grant(
                &realm,
                ISSUER,
                "aauth:alice@example.com",
                &thumbprint(),
                "u",
                RESOURCE,
                1501
            )
            .await
            .unwrap()
            .is_some()
        );
        let thumb = thumbprint();
        for (agent, print, user, resource) in [
            ("aauth:bob@example.com", thumb.as_str(), "u", RESOURCE),
            (
                "aauth:alice@example.com",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "u",
                RESOURCE,
            ),
            ("aauth:alice@example.com", thumb.as_str(), "v", RESOURCE),
            (
                "aauth:alice@example.com",
                thumb.as_str(),
                "u",
                OTHER_RESOURCE,
            ),
        ] {
            assert!(
                repo.aauth_person_token_consent_grant(
                    &realm, ISSUER, agent, print, user, resource, 1501
                )
                .await
                .unwrap()
                .is_none(),
                "{agent}/{print}/{user}/{resource}"
            );
        }
        // Second decide is single-use: Unavailable with no second audit.
        let before = audit_ids(&repo, &realm).await;
        let outcome = repo
            .decide_aauth_person_token_interaction(
                &realm,
                ISSUER,
                "h1",
                "u",
                PersonTokenConsentDecision::Approve,
                1501,
                &consent_audit(&format!("g-{}-2", url.len()), "granted"),
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            PersonTokenConsentDecisionOutcome::Unavailable(_)
        ));
        assert_eq!(audit_ids(&repo, &realm).await, before);
        // Approval with an enrollment cap below now+30d uses the cap.
        let mut capped = enrollment_for("v");
        capped.agent_id = "aauth:bob@example.com".into();
        capped.user_id = "v".into();
        capped.expires_at_epoch_seconds = 2000;
        repo.put_aauth_agent_enrollment(
            &capped,
            &AuditEvent {
                id: format!("enr-v-{}", url.len()),
                realm_id: Some("r".into()),
                actor: "admin".into(),
                action: "aauth.agent_enrollment.put".to_string(),
                target_type: "user".into(),
                target_id: "v".into(),
                reason: String::new(),
                metadata_json: serde_json::json!({}),
                created_at: 100,
                previous_hash: None,
                event_hash: None,
            },
        )
        .await
        .unwrap();
        let bob_thumb = thumbprint();
        let bob = PersonTokenInteraction {
            id: "ib".into(),
            code_hash: "hb".into(),
            realm_id: "r".into(),
            person_server_issuer: ISSUER.into(),
            agent_id: "aauth:bob@example.com".into(),
            agent_key_thumbprint: bob_thumb.clone(),
            user_id: "v".into(),
            resource: RESOURCE.into(),
            status: PersonTokenInteractionStatus::Pending,
            created_at: 1000,
            expires_at: 1600,
            decided_at: None,
        };
        repo.put_aauth_person_token_interaction(&bob).await.unwrap();
        let outcome = repo
            .decide_aauth_person_token_interaction(
                &realm,
                ISSUER,
                "hb",
                "v",
                PersonTokenConsentDecision::Approve,
                1500,
                &AuditEvent {
                    id: format!("gb-{}", url.len()),
                    realm_id: Some("r".into()),
                    actor: "admin".into(),
                    action: "aauth.person_token_consent.granted".into(),
                    target_type: "user".into(),
                    target_id: "v".into(),
                    reason: String::new(),
                    metadata_json: serde_json::json!({}),
                    created_at: 1500,
                    previous_hash: None,
                    event_hash: None,
                },
            )
            .await
            .unwrap();
        match outcome {
            PersonTokenConsentDecisionOutcome::Decided { grant, .. } => {
                assert_eq!(grant.unwrap().expires_at, 2000);
            }
            other => panic!("expected capped grant, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn file_and_sqlite_consent_deny_mismatch_expiry_and_enrollment_gates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    for url in [
        path.display().to_string(),
        format!("sqlite:{}", dir.path().join("store.db").display()),
    ] {
        let repo = AnyRepository::connect(&url).await.unwrap();
        seed(&repo).await;
        let realm = RealmId::from("r");
        // Deny leaves no grant.
        repo.put_aauth_person_token_interaction(&interaction("d1", "hd1", RESOURCE, 1000))
            .await
            .unwrap();
        let outcome = repo
            .decide_aauth_person_token_interaction(
                &realm,
                ISSUER,
                "hd1",
                "u",
                PersonTokenConsentDecision::Deny,
                1500,
                &consent_audit(&format!("d-{}-1", url.len()), "denied"),
            )
            .await
            .unwrap();
        match outcome {
            PersonTokenConsentDecisionOutcome::Decided { interaction, grant } => {
                assert_eq!(interaction.status, PersonTokenInteractionStatus::Denied);
                assert!(grant.is_none());
            }
            other => panic!("expected denied, got {other:?}"),
        }
        assert!(
            repo.aauth_person_token_consent_grant(
                &realm,
                ISSUER,
                "aauth:alice@example.com",
                &thumbprint(),
                "u",
                RESOURCE,
                1501
            )
            .await
            .unwrap()
            .is_none()
        );
        // Unknown hash is NotFound.
        assert!(matches!(
            repo.decide_aauth_person_token_interaction(
                &realm,
                ISSUER,
                "missing",
                "u",
                PersonTokenConsentDecision::Approve,
                1500,
                &consent_audit(&format!("nf-{}", url.len()), "granted"),
            )
            .await
            .unwrap(),
            PersonTokenConsentDecisionOutcome::NotFound
        ));
        // User mismatch mutates nothing and records no audit.
        repo.put_aauth_person_token_interaction(&interaction("m1", "hm1", RESOURCE, 1000))
            .await
            .unwrap();
        let before = audit_ids(&repo, &realm).await;
        assert!(matches!(
            repo.decide_aauth_person_token_interaction(
                &realm,
                ISSUER,
                "hm1",
                "v",
                PersonTokenConsentDecision::Approve,
                1500,
                &consent_audit(&format!("mm-{}", url.len()), "granted"),
            )
            .await
            .unwrap(),
            PersonTokenConsentDecisionOutcome::UserMismatch
        ));
        let still = repo
            .aauth_person_token_interaction_by_id(&realm, ISSUER, "m1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(still.status, PersonTokenInteractionStatus::Pending);
        assert_eq!(audit_ids(&repo, &realm).await, before);
        // Expired pending persists Expired with no audit.
        repo.put_aauth_person_token_interaction(&interaction("e1", "he1", RESOURCE, 1000))
            .await
            .unwrap();
        let before = audit_ids(&repo, &realm).await;
        let outcome = repo
            .decide_aauth_person_token_interaction(
                &realm,
                ISSUER,
                "he1",
                "u",
                PersonTokenConsentDecision::Approve,
                1600,
                &consent_audit(&format!("ex-{}", url.len()), "granted"),
            )
            .await
            .unwrap();
        match outcome {
            PersonTokenConsentDecisionOutcome::Unavailable(found) => {
                assert_eq!(found.status, PersonTokenInteractionStatus::Expired);
                assert_eq!(found.decided_at, Some(1600));
            }
            other => panic!("expected expired, got {other:?}"),
        }
        assert_eq!(audit_ids(&repo, &realm).await, before);
        // Revoked enrollment blocks approval without mutation or audit.
        repo.revoke_aauth_agent_enrollment(
            &realm,
            ISSUER,
            "aauth:alice@example.com",
            1200,
            &enrollment_audit(&format!("rev-{}", url.len()), "revoke"),
        )
        .await
        .unwrap();
        repo.put_aauth_person_token_interaction(&interaction("r1", "hr1", RESOURCE, 1300))
            .await
            .unwrap();
        let before = audit_ids(&repo, &realm).await;
        let outcome = repo
            .decide_aauth_person_token_interaction(
                &realm,
                ISSUER,
                "hr1",
                "u",
                PersonTokenConsentDecision::Approve,
                1400,
                &consent_audit(&format!("rv-{}", url.len()), "granted"),
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            PersonTokenConsentDecisionOutcome::Unavailable(_)
        ));
        let still = repo
            .aauth_person_token_interaction_by_id(&realm, ISSUER, "r1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(still.status, PersonTokenInteractionStatus::Pending);
        assert!(
            repo.aauth_person_token_consent_grant(
                &realm,
                ISSUER,
                "aauth:alice@example.com",
                &thumbprint(),
                "u",
                RESOURCE,
                1400
            )
            .await
            .unwrap()
            .is_none()
        );
        assert_eq!(audit_ids(&repo, &realm).await, before);
    }
}

#[tokio::test]
async fn file_and_sqlite_consent_revoke_cleanup_and_purge() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    for url in [
        path.display().to_string(),
        format!("sqlite:{}", dir.path().join("store.db").display()),
    ] {
        let repo = AnyRepository::connect(&url).await.unwrap();
        seed(&repo).await;
        let realm = RealmId::from("r");
        repo.put_aauth_person_token_interaction(&interaction("i1", "h1", RESOURCE, 1000))
            .await
            .unwrap();
        repo.decide_aauth_person_token_interaction(
            &realm,
            ISSUER,
            "h1",
            "u",
            PersonTokenConsentDecision::Approve,
            1500,
            &consent_audit(&format!("g-{}", url.len()), "granted"),
        )
        .await
        .unwrap();
        // Revoke keeps the first timestamp.
        assert!(
            repo.revoke_aauth_person_token_consent_grant(
                &realm,
                ISSUER,
                "aauth:alice@example.com",
                &thumbprint(),
                "u",
                RESOURCE,
                1600,
                &consent_audit(&format!("rv-{}-1", url.len()), "revoked"),
            )
            .await
            .unwrap()
        );
        assert!(
            repo.revoke_aauth_person_token_consent_grant(
                &realm,
                ISSUER,
                "aauth:alice@example.com",
                &thumbprint(),
                "u",
                RESOURCE,
                1700,
                &consent_audit(&format!("rv-{}-2", url.len()), "revoked"),
            )
            .await
            .unwrap()
        );
        let listed = repo
            .list_aauth_person_token_consent_grants(&realm, ISSUER, "u")
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].revoked_at, Some(1600));
        assert!(
            repo.aauth_person_token_consent_grant(
                &realm,
                ISSUER,
                "aauth:alice@example.com",
                &thumbprint(),
                "u",
                RESOURCE,
                1650
            )
            .await
            .unwrap()
            .is_none()
        );
        // Unknown grant revocation is false but still audited.
        let before = audit_ids(&repo, &realm).await;
        assert!(
            !repo
                .revoke_aauth_person_token_consent_grant(
                    &realm,
                    ISSUER,
                    "aauth:ghost@example.com",
                    &thumbprint(),
                    "u",
                    RESOURCE,
                    1600,
                    &AuditEvent {
                        id: format!("rv-unknown-{}", url.len()),
                        realm_id: Some("r".into()),
                        actor: "admin".into(),
                        action: "aauth.person_token_consent.revoked".into(),
                        target_type: "user".into(),
                        target_id: "u".into(),
                        reason: String::new(),
                        metadata_json: serde_json::json!({}),
                        created_at: 1600,
                        previous_hash: None,
                        event_hash: None,
                    },
                )
                .await
                .unwrap()
        );
        assert!(audit_ids(&repo, &realm).await.len() == before.len() + 1);
        // Cleanup honors the limit and expiry order; 0 deletes nothing.
        assert_eq!(
            repo.cleanup_expired_aauth_person_token_records(10_000, 0)
                .await
                .unwrap(),
            0
        );
        let deleted = repo
            .cleanup_expired_aauth_person_token_records(3_000_000, 100)
            .await
            .unwrap();
        assert!(deleted >= 2);
        assert!(
            repo.aauth_person_token_interaction_by_id(&realm, ISSUER, "i1")
                .await
                .unwrap()
                .is_none()
        );
        // User deletion purges remaining consent rows.
        repo.put_aauth_person_token_interaction(&interaction("keep", "hkeep", RESOURCE, 9000))
            .await
            .unwrap();
        repo.delete_user("u", Some("r")).await.unwrap();
        assert!(
            repo.aauth_person_token_interaction_by_id(&realm, ISSUER, "keep")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.list_aauth_person_token_consent_grants(&realm, ISSUER, "u")
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn sqlite_consent_decide_audit_failure_rolls_back() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("audit.db").display());
    let repo = AnyRepository::connect(&url).await.unwrap();
    seed(&repo).await;
    let realm = RealmId::from("r");
    repo.put_aauth_person_token_interaction(&interaction("a1", "ha1", RESOURCE, 1000))
        .await
        .unwrap();
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::query(
        "CREATE TRIGGER fail_consent_audit BEFORE INSERT ON audit_events WHEN NEW.action = 'aauth.person_token_consent.granted' BEGIN SELECT RAISE(ABORT, 'injected consent audit failure'); END",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    drop(conn);
    let error = repo
        .decide_aauth_person_token_interaction(
            &realm,
            ISSUER,
            "ha1",
            "u",
            PersonTokenConsentDecision::Approve,
            1500,
            &consent_audit("audit-fail", "granted"),
        )
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("injected consent audit failure"),
        "{error}"
    );
    let still = repo
        .aauth_person_token_interaction_by_id(&realm, ISSUER, "a1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still.status, PersonTokenInteractionStatus::Pending);
    assert!(
        repo.aauth_person_token_consent_grant(
            &realm,
            ISSUER,
            "aauth:alice@example.com",
            &thumbprint(),
            "u",
            RESOURCE,
            1501
        )
        .await
        .unwrap()
        .is_none()
    );
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::query("DROP TRIGGER fail_consent_audit")
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    let outcome = repo
        .decide_aauth_person_token_interaction(
            &realm,
            ISSUER,
            "ha1",
            "u",
            PersonTokenConsentDecision::Approve,
            1500,
            &consent_audit("audit-retry", "granted"),
        )
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        PersonTokenConsentDecisionOutcome::Decided { .. }
    ));
}

#[tokio::test]
async fn sqlite_concurrent_same_tuple_puts_serialize_to_single_pending() {
    // Two writers racing the same (realm, issuer, agent, key, user, resource)
    // tuple must leave exactly one pending row. SQLite writers serialize
    // (`BEGIN IMMEDIATE`), so the later committer supersedes the earlier one;
    // the PostgreSQL path takes the same ordering through a transaction-scoped
    // advisory lock keyed by the tuple (compile-reviewed here, no live PG run).
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("concurrent.db").display());
    let repo_a = AnyRepository::connect(&url).await.unwrap();
    seed(&repo_a).await;
    let repo_b = AnyRepository::connect(&url).await.unwrap();
    let realm = RealmId::from("r");
    // Same `created_at`: the supersede `decided_at` (the winner's `created_at`)
    // always satisfies `decided_at >= created_at` regardless of commit order.
    let first = interaction("c1", "hc1", RESOURCE, 2000);
    let second = interaction("c2", "hc2", RESOURCE, 2000);
    let (a, b) = tokio::join!(
        repo_a.put_aauth_person_token_interaction(&first),
        repo_b.put_aauth_person_token_interaction(&second),
    );
    a.unwrap();
    b.unwrap();
    let one = repo_a
        .aauth_person_token_interaction_by_id(&realm, ISSUER, "c1")
        .await
        .unwrap()
        .unwrap();
    let two = repo_a
        .aauth_person_token_interaction_by_id(&realm, ISSUER, "c2")
        .await
        .unwrap()
        .unwrap();
    // Exactly one row stays pending; the other is superseded with a decision
    // timestamp. Commit order decides the winner, so either outcome is valid.
    let pending_count = [&one, &two]
        .iter()
        .filter(|row| row.status == PersonTokenInteractionStatus::Pending)
        .count();
    assert_eq!(pending_count, 1, "one={one:?} two={two:?}");
    for row in [&one, &two] {
        if row.status == PersonTokenInteractionStatus::Superseded {
            assert!(row.decided_at.is_some(), "{row:?}");
        } else {
            assert!(row.decided_at.is_none(), "{row:?}");
        }
    }
    // Code-hash lookups stay consistent with the id lookups.
    for (id, hash) in [("c1", "hc1"), ("c2", "hc2")] {
        let by_hash = repo_a
            .aauth_person_token_interaction_by_code_hash(&realm, ISSUER, hash)
            .await
            .unwrap()
            .unwrap();
        let by_id = repo_a
            .aauth_person_token_interaction_by_id(&realm, ISSUER, id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_hash.id, by_id.id, "{id}");
        assert_eq!(by_hash.status, by_id.status, "{id}");
    }
    // Duplicate id and duplicate code hash still conflict.
    assert!(
        repo_a
            .put_aauth_person_token_interaction(&interaction("c1", "hc-new", RESOURCE, 2200))
            .await
            .is_err()
    );
    assert!(
        repo_a
            .put_aauth_person_token_interaction(&interaction("c-new", "hc1", RESOURCE, 2200))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn file_and_sqlite_aauth_replay_signatures() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    for url in [
        path.display().to_string(),
        format!("sqlite:{}", dir.path().join("store.db").display()),
    ] {
        let repo = AnyRepository::connect(&url).await.unwrap();
        seed(&repo).await;
        let thumb = thumbprint();
        let digest = [7u8; 32];
        // Fresh record accepts.
        assert!(
            repo.record_aauth_replay_signature("r", ISSUER, &thumb, &digest, 1060, 1000)
                .await
                .unwrap()
        );
        // Same tuple replays.
        assert!(
            !repo
                .record_aauth_replay_signature("r", ISSUER, &thumb, &digest, 1060, 1000)
                .await
                .unwrap()
        );
        // After expiry the same tuple records again (expired rows prune).
        assert!(
            repo.record_aauth_replay_signature("r", ISSUER, &thumb, &digest, 1121, 1061)
                .await
                .unwrap()
        );
        // Each scope is independent.
        assert!(
            repo.record_aauth_replay_signature("peer", ISSUER, &thumb, &digest, 1060, 1000)
                .await
                .unwrap()
        );
        assert!(
            repo.record_aauth_replay_signature(
                "r",
                "https://other.example.com",
                &thumb,
                &digest,
                1060,
                1000
            )
            .await
            .unwrap()
        );
        assert!(
            repo.record_aauth_replay_signature(
                "r",
                ISSUER,
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                &digest,
                1060,
                1000
            )
            .await
            .unwrap()
        );
        assert!(
            repo.record_aauth_replay_signature("r", ISSUER, &thumb, &[8u8; 32], 1060, 1000)
                .await
                .unwrap()
        );
        // Unrepresentable timestamps fail instead of recording.
        assert!(
            repo.record_aauth_replay_signature("r", ISSUER, &thumb, &digest, u64::MAX, 1000)
                .await
                .is_err()
        );
    }
}
