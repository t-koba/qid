use super::*;

#[test]
fn local_keyring_selection_follows_configuration() {
    for (name, alg, keyrings, expected_kid, key_file) in [
        ("default", "ES256", Vec::new(), "default", "signing-key.pem"),
        (
            "eddsa",
            "EdDSA",
            vec![KeyringConfig {
                name: "corp-main".to_string(),
                realm_id: Some("corp".to_string()),
                purposes: vec!["oidc_token".to_string()],
                signer: SignerConfig::default(),
                rotation: RotationConfig::default(),
            }],
            "corp-main",
            "signing-key-corp-main-EdDSA.pem",
        ),
    ] {
        let mut config = minimal_config();
        config.crypto.default_alg = alg.to_string();
        config.crypto.keyrings = keyrings;
        let state_dir = test_state_dir(name);

        let material = initialize_signing_material(&config, state_dir.path())
            .expect("signing material failed");

        assert!(state_dir.path().join(key_file).exists(), "{name}");
        assert_eq!(material.signer.algorithm(), alg, "{name}");
        assert_eq!(material.jwks["keys"][0]["kid"], expected_kid, "{name}");
        assert_eq!(material.jwks["keys"][0]["alg"], alg, "{name}");
        assert!(material.pep_assertion_signers.is_empty(), "{name}");
    }
}

#[test]
fn audit_keyrings_never_supply_primary_tokens_or_jwks() {
    // A dedicated single-purpose audit ring never supplies server tokens or
    // JWKS; a mixed-purpose ring keeps its pre-existing token use. The worker
    // rejects the mixed ring for audit signing because audit requires a
    // dedicated key.
    fn audit_ring() -> KeyringConfig {
        let audit_jwk = generate_es256("ha-audit").unwrap().public_jwk;
        KeyringConfig {
            name: "ha-audit".into(),
            realm_id: Some("corp".into()),
            purposes: vec!["audit_log".into()],
            signer: SignerConfig {
                r#type: "kms".into(),
                // Cannot reach AWS even if a regression attempts to connect to this ring.
                uri: Some("aws-kms://invalid-test-key-id".into()),
                public_jwk: Some(serde_json::to_value(audit_jwk).unwrap()),
                ..Default::default()
            },
            rotation: Default::default(),
        }
    }
    fn token_ring(name: &str, purposes: &[&str]) -> KeyringConfig {
        KeyringConfig {
            name: name.into(),
            realm_id: Some("corp".into()),
            purposes: purposes.iter().map(|purpose| (*purpose).into()).collect(),
            signer: Default::default(),
            rotation: Default::default(),
        }
    }
    for (case, keyrings, expected_kid) in [
        (
            "audit-only-falls-back-to-default",
            vec![audit_ring()],
            "default",
        ),
        (
            "audit-then-token",
            vec![audit_ring(), token_ring("ha-oidc", &[])],
            "ha-oidc",
        ),
        (
            "dedicated-then-mixed",
            vec![
                audit_ring(),
                token_ring("ha-mixed", &["audit_log", "oidc_token"]),
            ],
            "ha-mixed",
        ),
        (
            "mixed-then-dedicated",
            vec![
                token_ring("ha-mixed", &["audit_log", "oidc_token"]),
                audit_ring(),
            ],
            "ha-mixed",
        ),
    ] {
        let mut config = minimal_config();
        config.crypto.keyrings = keyrings;
        let state_dir = test_state_dir(case);
        let material = initialize_signing_material(&config, state_dir.path()).unwrap();
        let keys = material.jwks["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1, "{case}");
        assert_eq!(keys[0]["kid"], expected_kid, "{case}");
        let claims =
            serde_json::from_value(json!({"exp": qid_core::util::now_seconds() + 600})).unwrap();
        let token = material.signer.sign(&claims).unwrap();
        let token_data = material.signer.decode_signature_only(&token).unwrap();
        assert_eq!(
            token_data.header.kid.as_deref(),
            Some(expected_kid),
            "{case}"
        );
    }
}

#[test]
fn vc_keys_are_realm_isolated_and_published_without_changing_primary() {
    let mut config = minimal_config();
    config.crypto.default_alg = "EdDSA".into();
    let mut second = config.realms[0].clone();
    second.id = "wallet".into();
    second.issuer = "https://id.example.com/realms/wallet".into();
    config.realms.push(second);
    for realm in &mut config.realms {
        let name = format!("{}-vc", realm.id);
        realm.protocols.vc.issuer_key_ref = Some(name.clone());
        config.crypto.keyrings.push(KeyringConfig {
            name,
            realm_id: Some(realm.id.clone()),
            purposes: vec!["other:vc_issuer".into()],
            signer: Default::default(),
            rotation: Default::default(),
        });
    }
    config.crypto.keyrings.push(KeyringConfig {
        name: "oidc-primary".into(),
        realm_id: None,
        purposes: vec!["oidc_token".into()],
        signer: Default::default(),
        rotation: Default::default(),
    });
    let state_dir = test_state_dir("vc-realms");
    let material = initialize_signing_material(&config, state_dir.path()).unwrap();
    let claims: qid_core::jwt::JwtClaims =
        serde_json::from_value(json!({"iss": "test", "exp": qid_core::util::now_seconds() + 600}))
            .unwrap();
    let primary_token = material.signer.sign(&claims).unwrap();
    assert_eq!(
        material
            .signer
            .decode_signature_only(&primary_token)
            .unwrap()
            .header
            .kid
            .as_deref(),
        Some("oidc-primary")
    );
    for realm in &config.realms {
        let signer = &material.vc_issuer_signers[&realm.id];
        assert!(signer.decode_signature_only(&primary_token).is_err());
        let token = signer.sign(&claims).unwrap();
        assert!(material.signer.decode_signature_only(&token).is_err());
        let key = material.jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["kid"] == format!("{}-vc", realm.id))
            .unwrap();
        let jwk = serde_json::from_value(key.clone()).unwrap();
        qid_crypto::jwt::verify_jwt_signature_with_jwk(&token, &jwk, "EdDSA").unwrap();
        for (other, signer) in &material.vc_issuer_signers {
            if other != &realm.id {
                assert!(signer.decode_signature_only(&token).is_err());
            }
        }
    }
    // Missing/ambiguous references fail before creating or loading any keys.
    config.realms[0].protocols.vc.issuer_key_ref = Some("missing".into());
    assert!(initialize_signing_material(&config, state_dir.path()).is_err());
    config.realms[0].protocols.vc.issuer_key_ref = Some("corp-vc".into());
    config.crypto.keyrings[1].name = "corp/vc".into();
    config.crypto.keyrings[0].name = "corp_vc".into();
    config.realms[0].protocols.vc.issuer_key_ref = Some("corp_vc".into());
    config.realms[1].protocols.vc.issuer_key_ref = Some("corp/vc".into());
    assert!(
        initialize_signing_material(&config, state_dir.path())
            .err()
            .unwrap()
            .to_string()
            .contains("same local key path")
    );
    config.crypto.keyrings[0].name = "Corp-vc".into();
    config.crypto.keyrings[1].name = "corp-vc".into();
    config.realms[0].protocols.vc.issuer_key_ref = Some("Corp-vc".into());
    config.realms[1].protocols.vc.issuer_key_ref = Some("corp-vc".into());
    assert!(
        initialize_signing_material(&config, state_dir.path())
            .err()
            .unwrap()
            .to_string()
            .contains("same local key path")
    );
}

#[test]
fn configured_pep_assertion_keyring_is_loaded_as_realm_signer_and_published() {
    let mut config = minimal_config();
    config.crypto.default_alg = "EdDSA".to_string();
    config.crypto.keyrings = vec![
        KeyringConfig {
            name: "corp-main".to_string(),
            realm_id: Some("corp".to_string()),
            purposes: vec!["oidc_token".to_string()],
            signer: SignerConfig::default(),
            rotation: RotationConfig::default(),
        },
        KeyringConfig {
            name: "corp-pep-assertion".to_string(),
            realm_id: Some("corp".to_string()),
            purposes: vec!["pep_assertion".to_string()],
            signer: SignerConfig::default(),
            rotation: RotationConfig::default(),
        },
    ];
    let state_dir = test_state_dir("pep-assertion");

    let material =
        initialize_signing_material(&config, state_dir.path()).expect("signing material failed");

    assert_eq!(material.signer.algorithm(), "EdDSA");
    assert!(material.pep_assertion_signers.contains_key("corp"));
    assert_eq!(
        material
            .pep_assertion_signers
            .get("corp")
            .expect("PEP signer")
            .algorithm(),
        "EdDSA"
    );
    let kids = material.jwks["keys"]
        .as_array()
        .expect("jwks keys")
        .iter()
        .filter_map(|key| key.get("kid").and_then(serde_json::Value::as_str))
        .collect::<Vec<_>>();
    assert!(kids.contains(&"corp-main"));
    assert!(kids.contains(&"corp-pep-assertion"));
}
