use super::*;

#[test]
fn passphrase_config_encrypts_and_migrates_local_signing_key() {
    for (name, existing_plaintext) in [("fresh", false), ("migrate", true)] {
        let mut config = minimal_config();
        let state_dir = test_state_dir(&format!("encrypted-{name}"));
        let passphrase_path = state_dir.path().join("passphrase.txt");
        std::fs::write(&passphrase_path, "test-passphrase\n").expect("passphrase");
        if existing_plaintext {
            let generated = generate_es256("default").expect("generated key");
            std::fs::write(
                state_dir.path().join("signing-key.pem"),
                &generated.private_pem,
            )
            .expect("plaintext key");
            std::fs::write(
                state_dir.path().join("signing-key.pub.pem"),
                &generated.public_pem,
            )
            .expect("public key");
        }
        config.crypto.key_passphrase_file = Some(passphrase_path.display().to_string());

        let material = initialize_signing_material(&config, state_dir.path())
            .expect("signing material failed");

        assert_eq!(material.signer.algorithm(), "ES256", "{name}");
        let encrypted_path = state_dir.path().join("signing-key.pem.enc");
        assert!(encrypted_path.exists(), "{name}");
        assert!(
            !state_dir.path().join("signing-key.pem").exists(),
            "plaintext key must not remain ({name})"
        );
        let encrypted = std::fs::read_to_string(encrypted_path).expect("encrypted key");
        assert!(!encrypted.contains("PRIVATE KEY"), "{name}");
        if existing_plaintext {
            assert!(
                state_dir.path().join("signing-key.pem.bak").exists(),
                "{name}"
            );
        } else {
            assert!(
                state_dir.path().join("signing-key.pub.pem").exists(),
                "{name}"
            );
        }
    }
}

#[test]
fn encrypted_successor_key_is_published_for_jwks_overlap() {
    let mut config = minimal_config();
    config.crypto.keyrings = vec![KeyringConfig {
        name: "corp-main".to_string(),
        realm_id: Some("corp".to_string()),
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig::default(),
        rotation: RotationConfig::default(),
    }];
    let state_dir = test_state_dir("encrypted-successor");
    let passphrase_path = state_dir.path().join("passphrase.txt");
    std::fs::write(&passphrase_path, "test-passphrase\n").expect("passphrase");
    config.crypto.key_passphrase_file = Some(passphrase_path.display().to_string());

    let protector = PassphraseProtector::new(b"test-passphrase".to_vec()).expect("protector");
    let successor = generate_es256("corp-main-next").expect("successor key");
    let encrypted = protector
        .seal(&successor.private_pem, &successor.kid, "ES256")
        .expect("encrypted successor");
    std::fs::write(
        state_dir
            .path()
            .join("signing-key-corp-main-ES256-corp-main-next.pem.enc"),
        serialize_encrypted_key(&encrypted).expect("successor serialization"),
    )
    .expect("successor key file");

    let material =
        initialize_signing_material(&config, state_dir.path()).expect("signing material failed");
    let kids = material.jwks["keys"]
        .as_array()
        .expect("jwks keys")
        .iter()
        .filter_map(|key| key.get("kid").and_then(serde_json::Value::as_str))
        .collect::<Vec<_>>();

    assert_eq!(material.signer.algorithm(), "ES256");
    assert!(kids.contains(&"corp-main"));
    assert!(kids.contains(&"corp-main-next"));
}
