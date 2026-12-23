use super::super::*;
use super::*;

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
                action: crate::domain::AAUTH_ENROLLMENT_PUT.to_string(),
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
