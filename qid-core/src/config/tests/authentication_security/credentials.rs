use super::*;

#[test]
fn crypto_config_rejects_unsafe_keyrings() {
    let mut config = minimal_config();
    config.crypto.default_alg = "HS256".to_string();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("crypto.default_alg"));

    config.crypto.default_alg = "EdDSA".to_string();
    config.crypto.keyrings = vec![KeyringConfig {
        name: "corp-main".to_string(),
        realm_id: Some("corp".to_string()),
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig {
            r#type: "kms".to_string(),
            uri: None,
            public_jwk: None,
            timeout_ms: None,
        },
        rotation: RotationConfig::default(),
    }];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("requires uri"));

    config.crypto.keyrings[0].signer.uri = Some("hsm://slot/1".to_string());
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("signer kms uri"));

    config.crypto.keyrings[0].signer.uri = Some("kms://alias/qid-corp".to_string());
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("requires public_jwk"));
    assert_eq!(
        config.crypto.keyrings[0].signer.effective_timeout_ms(),
        30_000
    );

    config.crypto.keyrings[0].signer.timeout_ms = Some(0);
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("timeout_ms must be greater than zero")
    );
    config.crypto.keyrings[0].signer.timeout_ms = None;

    let mut local_timeout = minimal_config();
    local_timeout.crypto.keyrings = vec![KeyringConfig {
        name: "local-main".to_string(),
        realm_id: None,
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig {
            r#type: "local".to_string(),
            uri: None,
            public_jwk: None,
            timeout_ms: Some(1000),
        },
        rotation: RotationConfig::default(),
    }];
    let err = local_timeout.validate().unwrap_err();
    assert!(
        err.message()
            .contains("local signer must not set timeout_ms")
    );

    let mut private_jwk = es256_public_jwk("corp-main");
    private_jwk["d"] = serde_json::json!("must-not-be-accepted");
    config.crypto.keyrings[0].signer.public_jwk = Some(private_jwk);
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("public_jwk must not contain private member d")
    );

    let mut encryption_jwk = es256_public_jwk("corp-main");
    encryption_jwk["use"] = serde_json::json!("enc");
    config.crypto.keyrings[0].signer.public_jwk = Some(encryption_jwk);
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("public_jwk.use must be sig"));

    config.crypto.keyrings[0].signer.public_jwk = Some(es256_public_jwk("corp-main"));
    config
        .crypto
        .keyrings
        .push(config.crypto.keyrings[0].clone());
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("duplicate crypto keyring"),
        "{}",
        err.message()
    );

    config.crypto.keyrings.truncate(1);
    config.crypto.keyrings[0].signer.uri = Some("aws-kms://alias/qid-corp".to_string());
    config.crypto.keyrings[0].rotation.overlap_days = 91;
    config.crypto.keyrings[0].rotation.max_age_days = 90;
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("rotation.overlap_days"));

    config.crypto.keyrings[0].rotation.overlap_days = 14;
    assert!(config.validate().is_ok());

    config.crypto.keyrings[0].purposes = vec!["pep_assertion".to_string()];
    assert!(config.validate().is_ok());

    config.crypto.keyrings[0].purposes =
        vec!["pep_assertion".to_string(), "pep_assertion".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("duplicate purpose"));

    config.crypto.keyrings[0].purposes = vec!["weak-purpose".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("unsupported purpose"));
}
#[test]
fn the_legacy_string_passkey_attestation_setting_is_rejected() {
    // Attestation is now a typed required-packed policy, never an unchecked
    // browser conveyance preference (including the old "enterprise" value).
    assert!(
        serde_json::from_str::<AuthenticationConfig>(
            r#"{"passkeys":{"enabled":true,"attestation":"enterprise"}}"#,
        )
        .is_err()
    );
    let defaults: PasskeyConfig = serde_json::from_str("{}").unwrap();
    assert!(defaults.attestation.is_none());
    assert!(PasskeyConfig::default().attestation.is_none());
}
#[test]
fn the_obsolete_password_pepper_reference_is_rejected() {
    // The obsolete unversioned reference is still unsupported.
    let err = serde_json::from_str::<PasswordConfig>(
        r#"{"pepper_ref":"secret://qid/retail/password-pepper"}"#,
    )
    .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("pepper_ref"),
        "the error names the removed key: {err}"
    );
}
#[test]
fn a_realm_password_hash_the_product_cannot_create_is_rejected() {
    // `hash` names the algorithm the product creates credentials with,
    // and the product creates Argon2id only. Any other value names a
    // capability the product does not have, so it is a configuration
    // error naming the key.
    let mut config = minimal_config();
    config.realms[0].authentication.password.hash = "bcrypt".to_string();
    let err = config
        .validate()
        .expect_err("the hash algorithm is rejected");
    let message = err.message();
    assert!(
        message.contains("hash"),
        "the error names the key: {message}"
    );
    assert!(
        message.contains("argon2id"),
        "the error names the accepted algorithm: {message}"
    );
}
#[test]
fn a_realm_password_lockout_limit_of_zero_is_rejected() {
    // A realm that locks the account after zero failed attempts would
    // lock every account on the first login, so the limit must be a
    // usable number.
    let mut config = minimal_config();
    config.realms[0].authentication.password.max_failed_attempts = 0;
    let err = config
        .validate()
        .expect_err("a zero failed-attempt limit is rejected");
    let message = err.message();
    assert!(
        message.contains("max_failed_attempts"),
        "the error names the key: {message}"
    );

    let mut config = minimal_config();
    config.realms[0]
        .authentication
        .password
        .lockout_duration_seconds = 0;
    let err = config
        .validate()
        .expect_err("a zero lockout duration is rejected");
    assert!(
        err.message().contains("lockout_duration_seconds"),
        "the error names the key: {}",
        err.message()
    );
}
#[test]
fn a_realm_password_budget_of_zero_is_rejected() {
    // A realm that accepts no failed login at all would refuse every
    // password login, so the budget must be a usable number.
    let mut config = minimal_config();
    config.realms[0]
        .authentication
        .password
        .max_failed_attempts_per_realm = 0;
    let err = config
        .validate()
        .expect_err("a zero realm failure budget is rejected");
    assert!(
        err.message().contains("max_failed_attempts_per_realm"),
        "the error names the key: {}",
        err.message()
    );
}
#[test]
fn a_realm_password_argon2id_cost_the_product_cannot_use_is_rejected() {
    // The cost is the calibration the product hashes with, so a cost the
    // Argon2id parameters cannot express must fail at load time rather
    // than at the first password the realm creates.
    let mut config = minimal_config();
    config.realms[0].authentication.password.argon2id.time_cost = 0;
    let err = config.validate().expect_err("a zero time cost is rejected");
    assert!(
        err.message().contains("time_cost"),
        "the error names the key: {}",
        err.message()
    );

    let mut config = minimal_config();
    config.realms[0]
        .authentication
        .password
        .argon2id
        .parallelism = 0;
    let err = config
        .validate()
        .expect_err("a zero parallelism is rejected");
    assert!(
        err.message().contains("parallelism"),
        "the error names the key: {}",
        err.message()
    );

    let mut config = minimal_config();
    config.realms[0].authentication.password.argon2id.memory_kib = 8;
    config.realms[0]
        .authentication
        .password
        .argon2id
        .parallelism = 2;
    let err = config
        .validate()
        .expect_err("a memory cost below 8 KiB per lane is rejected");
    assert!(
        err.message().contains("memory_kib"),
        "the error names the key: {}",
        err.message()
    );
}
#[test]
fn realm_password_pepper_sources_are_explicit_and_validated() {
    let config: PasswordConfig = Figment::new()
        .merge(Yaml::string(
            r#"
pepper:
  active: key2
  keys:
    key1: { env: QID_TEST_PASSWORD_KEY_ONE }
    key2: { file: ./test-pepper.key }
"#,
        ))
        .extract()
        .unwrap();
    config.validate("test").unwrap();
    for value in [
        serde_json::json!({"active":"unknown", "keys":{"key1":{"env":"TEST"}}}),
        serde_json::json!({"active":"123456789", "keys":{"123456789":{"env":"TEST"}}}),
        serde_json::json!({"active":"key1", "keys":{"key1":{"env":""}}}),
        serde_json::json!({"active":"key1", "keys":{"key1":{"file":""}}}),
    ] {
        let invalid: PasswordConfig =
            serde_json::from_value(serde_json::json!({"pepper":value})).unwrap();
        assert!(invalid.validate("test").is_err());
    }
    for source in [
        serde_json::json!("inline secret"),
        serde_json::json!({"env":"TEST", "file":"test"}),
        serde_json::json!({"value":"secret"}),
    ] {
        assert!(
            serde_json::from_value::<PasswordConfig>(
                serde_json::json!({"pepper":{"active":"key1", "keys":{"key1":source}}})
            )
            .is_err()
        );
    }
}
#[test]
fn password_screening_is_opt_in_and_validates_sources_and_bounds() {
    assert!(PasswordConfig::default().screening.is_none());
    let parse = |screening| {
        serde_json::from_value::<PasswordConfig>(serde_json::json!({"screening":screening}))
    };
    let valid = serde_json::json!({"sha256_hex":["aB".repeat(32)]});
    let config = parse(valid.clone()).unwrap();
    config.validate("test").unwrap();
    let screening = config.screening.unwrap();
    assert_eq!(screening.on_unavailable, ScreeningUnavailable::Deny);
    assert_eq!(screening.timeout_ms, 3000);
    assert_eq!(screening.max_retries, 0);
    assert_eq!(screening.retry_delay_ms, 250);
    assert_eq!(screening.max_response_bytes, 1024 * 1024);
    for invalid in [
        serde_json::json!({}),
        serde_json::json!({"sha256_hex":["a".repeat(63)]}),
        serde_json::json!({"sha256_hex":["g".repeat(64)]}),
        serde_json::json!({"sha256_hex":["é".repeat(32)]}),
        serde_json::json!({"range_url":"http://range.example/range"}),
        serde_json::json!({"range_url":"https://user@range.example/range"}),
        serde_json::json!({"range_url":"https://range.example/range?q=1"}),
        serde_json::json!({"range_url":"https://range.example/range#fragment"}),
        serde_json::json!({"range_url":"https:///"}),
        serde_json::json!({"range_url":"not a URL"}),
        serde_json::json!({"sha256_hex":["a".repeat(64)],"timeout_ms":0}),
        serde_json::json!({"sha256_hex":["a".repeat(64)],"max_response_bytes":0}),
    ] {
        assert!(parse(invalid).unwrap().validate("test").is_err());
    }
    assert!(
        parse(serde_json::json!({"sha256_hex":["a".repeat(64)],"on_unavailable":"ignore"}))
            .is_err()
    );
    let config = parse(
        serde_json::json!({"range_url":"https://range.example/range/", "on_unavailable":"allow",
            "max_retries":2, "retry_delay_ms":0}),
    )
    .unwrap();
    config.validate("test").unwrap();
    let screening = config.screening.unwrap();
    assert_eq!(screening.on_unavailable, ScreeningUnavailable::Allow);
    assert_eq!(screening.max_retries, 2);
    assert_eq!(screening.retry_delay_ms, 0);
}
