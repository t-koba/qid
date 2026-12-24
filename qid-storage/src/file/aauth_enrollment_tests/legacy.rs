use super::*;

#[tokio::test]
async fn file_enrollment_failing_current_validation_fails_closed_on_open() {
    // Fixture only: a persisted store holding one enrollment whose validity
    // window is empty, a shape current validation rejects while its public
    // key still thumbprints normally. Puts always validate, so such a row
    // can only come from an older writer; opening must refuse the store,
    // like the person-token interactions and grants, instead of preserving
    // the row unindexed.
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
        "fixture enrollment must fail current validate()"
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

    let reopened = AnyRepository::connect(&url).await;
    assert!(
        reopened.is_err(),
        "a store holding an enrollment that fails current validation must not open"
    );
}
