use super::super::management::*;
use super::*;

#[tokio::test]
async fn dcr_registration_access_token_honors_configured_ttl() {
    let path = std::env::temp_dir().join(format!("qid_dcr_rat_ttl_{}.json", ulid::Ulid::new()));
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    let mut config = qid_core::test_helpers::test_config();
    config.server.dcr_registration_access_token_ttl_seconds = 7200;
    let state = Arc::new(
        SharedState::new(
            config,
            repo,
            Arc::new(qid_crypto::LocalSigner::from_secret(
                "test",
                b"test-secret-for-tests",
            )),
            serde_json::json!({ "keys": [] }),
        )
        .unwrap(),
    );
    let rat = sign_dcr_registration_access_token(
        &state,
        "https://id.example.com",
        "ttl-client",
        "record-1",
        "https://id.example.com/oauth2/register/ttl-client",
    )
    .unwrap();
    let data = state.signer.decode_signature_only(&rat).unwrap();
    let exp = data.claims.exp.expect("RAT carries exp");
    let iat = data.claims.iat.expect("RAT carries iat");
    assert_eq!(exp - iat, 7200);
    let _ = std::fs::remove_file(&path);
}
