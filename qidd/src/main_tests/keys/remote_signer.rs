use super::*;

#[cfg(not(feature = "aws-kms-signer"))]
#[test]
fn remote_signer_configuration_requires_kms_feature_at_startup() {
    let mut config = minimal_config();
    config.crypto.keyrings = vec![KeyringConfig {
        name: "corp-main".to_string(),
        realm_id: Some("corp".to_string()),
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig {
            r#type: "kms".to_string(),
            uri: Some("kms://alias/qid-corp".to_string()),
            public_jwk: Some(serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "y": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "kid": "corp-main",
                "use": "sig",
                "alg": "ES256"
            })),
            timeout_ms: None,
        },
        rotation: RotationConfig::default(),
    }];
    let state_dir = test_state_dir("remote");

    let err = match initialize_signing_material(&config, state_dir.path()) {
        Ok(_) => panic!("remote signer configuration should fail closed"),
        Err(err) => err,
    };

    assert!(err.to_string().contains("aws-kms-signer feature"));
}

#[cfg(feature = "aws-kms-signer")]
#[test]
fn aws_kms_signer_rejects_non_aws_uri_before_sdk_initialization() {
    let mut config = minimal_config();
    config.crypto.keyrings = vec![KeyringConfig {
        name: "corp-main".to_string(),
        realm_id: Some("corp".to_string()),
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig {
            r#type: "kms".to_string(),
            uri: Some("kms://alias/qid-corp".to_string()),
            public_jwk: Some(serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "y": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "kid": "corp-main",
                "use": "sig",
                "alg": "ES256"
            })),
            timeout_ms: None,
        },
        rotation: RotationConfig::default(),
    }];
    let state_dir = test_state_dir("aws-kms-invalid-uri");

    let err = match initialize_signing_material(&config, state_dir.path()) {
        Ok(_) => panic!("non-AWS KMS URI must fail before SDK initialization"),
        Err(err) => err,
    };

    assert!(format!("{err:#}").contains("aws-kms://"));
    assert!(!format!("{err:#}").contains("AWS KMS region is not configured"));
}
