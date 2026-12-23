use super::super::*;
use super::*;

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
