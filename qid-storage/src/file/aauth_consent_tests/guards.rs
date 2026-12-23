use super::super::*;
use super::*;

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
                        action: crate::domain::AAUTH_PERSON_TOKEN_CONSENT_REVOKED.into(),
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
