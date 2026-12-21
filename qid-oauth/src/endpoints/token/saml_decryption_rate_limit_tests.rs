use super::*;
use qid_core::config::SamlProtocolConfig;
use qid_core::state::SharedState;
use qid_crypto::LocalSigner;
use qid_storage::FileRepository;

const KEY_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test-sp.key");
const CERT_PEM: &str = include_str!("../../../tests/data/test-sp.crt");
const ASSERTION_XML: &str =
    include_str!("../../../../qid-saml/tests/fixtures/assertion-encryption-test.xml");

async fn state_for_realm(realm_id: &str, max: u32, window: u64) -> SharedState<FileRepository> {
    let mut config = qid_core::test_helpers::test_config();
    config.realms[0].id = realm_id.to_string();
    config.realms[0].protocols.saml = SamlProtocolConfig {
        idp_encryption_key_pem_path: Some(KEY_PATH.to_string()),
        decrypt_rate_limit_max_attempts: Some(max),
        decrypt_rate_limit_window_seconds: Some(window),
        ..SamlProtocolConfig::default()
    };
    let path = std::env::temp_dir()
        .join(format!("qid_saml_decrypt_limit_{}.json", ulid::Ulid::new()))
        .to_string_lossy()
        .to_string();
    let repo = Arc::new(FileRepository::new(&path).await.unwrap());
    repo.migrate().await.unwrap();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    SharedState::new(config, repo, signer, serde_json::json!({})).unwrap()
}

fn encrypted_assertion() -> String {
    let cert_body = CERT_PEM
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    qid_saml::encrypt_assertion_xml(ASSERTION_XML, &cert_body).unwrap()
}

#[tokio::test]
async fn decryption_budget_allows_configured_attempts_then_rejects() {
    let realm_id = format!("saml-decrypt-{}", ulid::Ulid::new());
    let state = state_for_realm(&realm_id, 2, 60).await;
    let xml = encrypted_assertion();

    for _ in 0..2 {
        let decrypted = decrypt_encrypted_saml_assertion(&state, &realm_id, &xml).unwrap();
        assert!(decrypted.contains("assert-1"), "assertion was decrypted");
    }
    let error = decrypt_encrypted_saml_assertion(&state, &realm_id, &xml).unwrap_err();
    assert_eq!(
        error.message(),
        "unauthorized: SAML assertion decryption failed"
    );
    let response = qid_http::error_response(error);
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response
        .headers()
        .get(axum::http::header::WWW_AUTHENTICATE)
        .expect("unauthorized responses carry a challenge")
        .to_str()
        .expect("challenge is ASCII");
    assert!(challenge.contains("invalid_token"));
}

#[tokio::test]
async fn unencrypted_or_malformed_plain_input_does_not_spend_the_decryption_budget() {
    let realm_id = format!("saml-decrypt-{}", ulid::Ulid::new());
    let state = state_for_realm(&realm_id, 1, 60).await;
    for xml in ["<saml:Assertion ID=\"plain\"/>", "<saml:Assertion"] {
        for _ in 0..3 {
            assert_eq!(
                decrypt_encrypted_saml_assertion(&state, &realm_id, xml).unwrap(),
                xml
            );
        }
    }
    let xml = encrypted_assertion();
    assert!(decrypt_encrypted_saml_assertion(&state, &realm_id, &xml).is_ok());
    assert!(decrypt_encrypted_saml_assertion(&state, &realm_id, &xml).is_err());
}

#[tokio::test]
async fn malformed_encrypted_input_spends_budget_before_xml_parsing() {
    let realm_id = format!("saml-decrypt-{}", ulid::Ulid::new());
    let state = state_for_realm(&realm_id, 1, 60).await;
    let xml = "<saml:EncryptedAssertion>";

    assert!(matches!(
        decrypt_encrypted_saml_assertion(&state, &realm_id, xml),
        Err(QidError::BadRequest { .. })
    ));
    let budget_rejection = decrypt_encrypted_saml_assertion(&state, &realm_id, xml).unwrap_err();
    assert!(matches!(budget_rejection, QidError::Unauthorized { .. }));
    assert_eq!(
        budget_rejection.message(),
        "unauthorized: SAML assertion decryption failed"
    );
}

// Window expiry is covered deterministically in saml_decrypt_limit.
