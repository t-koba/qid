use super::super::*;
use super::*;

#[tokio::test]
async fn file_invalid_stored_enrollment_is_rejected_at_open() {
    // A row the current rules reject (its validity window is empty) is not a
    // record the product can serve; the store must fail closed instead of
    // preserving it.
    let invalid_agent = "aauth:invalid@example.com";
    let invalid_value = serde_json::json!({
        "realm_id": "r",
        "person_server_issuer": ISSUER,
        "agent_id": invalid_agent,
        "user_id": "u",
        "public_key_jwk": {"kty": "OKP", "crv": "Ed25519", "x": "invalid-key"},
        "created_at_epoch_seconds": 10,
        "expires_at_epoch_seconds": 10,
        "revoked_at_epoch_seconds": null
    });
    let invalid: AgentEnrollment = serde_json::from_value(invalid_value.clone()).unwrap();
    assert!(
        invalid.validate().is_err(),
        "fixture enrollment must fail current validate()"
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let url = path.display().to_string();
    let repo = AnyRepository::connect(&url).await.unwrap();
    seed(&repo).await;
    drop(repo);

    let key = format!(
        "{}:{}:{}{}{}{}",
        "r".len(),
        ISSUER.len(),
        invalid_agent.len(),
        "r",
        ISSUER,
        invalid_agent
    );
    let raw = std::fs::read_to_string(&path).unwrap();
    let mut stored: serde_json::Value = serde_json::from_str(&raw).unwrap();
    stored["store"]["aauth_agent_enrollments"][&key] = invalid_value;
    std::fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();

    let error = match AnyRepository::connect(&url).await {
        Ok(_) => panic!("a store holding an invalid enrollment must not open"),
        Err(error) => error,
    };
    assert!(
        matches!(&error, QidError::Internal { message } if message.contains("aauth enrollment")),
        "unexpected error: {error:?}"
    );
}
