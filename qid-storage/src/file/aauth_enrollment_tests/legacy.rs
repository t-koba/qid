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

async fn store_with_invalid_enrollment() -> (tempfile::TempDir, std::path::PathBuf, Vec<u8>) {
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
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let repo = AnyRepository::connect(path.to_str().unwrap())
        .await
        .unwrap();
    seed(&repo).await;
    drop(repo);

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
    let bytes = serde_json::to_vec(&stored).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    (dir, path, bytes)
}

#[tokio::test]
async fn retire_invalid_aauth_enrollment_preserves_valid_and_input() {
    let (dir, input, original) = store_with_invalid_enrollment().await;
    let output = dir.path().join("recovered.json");
    let retired = crate::retire_invalid_aauth_enrollments(&input, &output).unwrap();
    assert_eq!(retired, 1);
    assert_eq!(
        std::fs::read(&input).unwrap(),
        original,
        "recovery must leave the input store unchanged"
    );

    let repo = AnyRepository::connect(output.to_str().unwrap())
        .await
        .expect("recovered store must pass current runtime parsing");
    let realm = RealmId::from("r");
    assert_eq!(
        repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:legacy-invalid@example.com")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        repo.aauth_agent_enrollment(&realm, ISSUER, "aauth:alice@example.com")
            .await
            .unwrap(),
        Some(enrollment())
    );
}

#[tokio::test]
async fn retire_invalid_aauth_enrollment_refuses_existing_output() {
    let (dir, input, original) = store_with_invalid_enrollment().await;
    let output = dir.path().join("existing.json");
    let sentinel = b"existing bytes must not be overwritten";
    std::fs::write(&output, sentinel).unwrap();
    let error = crate::retire_invalid_aauth_enrollments(&input, &output).unwrap_err();
    assert!(
        error.message().contains("already exists"),
        "{}",
        error.message()
    );
    assert_eq!(std::fs::read(&output).unwrap(), sentinel);
    assert_eq!(std::fs::read(&input).unwrap(), original);
}

#[tokio::test]
async fn retire_invalid_aauth_enrollment_rejects_other_noncanonical_data() {
    let (dir, input, _) = store_with_invalid_enrollment().await;
    let raw = std::fs::read_to_string(&input).unwrap();
    let mut stored: serde_json::Value = serde_json::from_str(&raw).unwrap();
    stored["store"]["dcr_iat_uses"] = serde_json::json!({});
    let bytes = serde_json::to_vec(&stored).unwrap();
    std::fs::write(&input, &bytes).unwrap();
    let output = dir.path().join("recovered.json");

    assert!(crate::retire_invalid_aauth_enrollments(&input, &output).is_err());
    assert!(!output.exists(), "failed recovery must not create output");
    assert_eq!(std::fs::read(&input).unwrap(), bytes);
}
