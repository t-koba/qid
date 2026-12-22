use super::*;

#[test]
fn oid4vp_verifier_leaf_binding_matches_active_key() {
    use base64::{Engine, engine::general_purpose::STANDARD};

    type Signers = BTreeMap<String, Arc<dyn Signer>>;
    type Jwks = BTreeMap<String, qid_crypto::jwk::Jwk>;

    // RS256 KMS-style signer: the binding path only inspects the algorithm.
    struct Rs256StubSigner;
    impl Signer for Rs256StubSigner {
        fn sign(&self, _: &qid_core::jwt::JwtClaims) -> anyhow::Result<String> {
            unreachable!("stub signer is only used for its algorithm")
        }
        fn sign_with_typ(&self, _: &qid_core::jwt::JwtClaims, _: &str) -> anyhow::Result<String> {
            unreachable!("stub signer is only used for its algorithm")
        }
        fn decode_signature_only(
            &self,
            _: &str,
        ) -> anyhow::Result<qid_core::jwt::TokenData<qid_core::jwt::JwtClaims>> {
            unreachable!("stub signer is only used for its algorithm")
        }
        fn decode_with_aud(
            &self,
            _: &str,
            _: &str,
        ) -> anyhow::Result<qid_core::jwt::TokenData<qid_core::jwt::JwtClaims>> {
            unreachable!("stub signer is only used for its algorithm")
        }
        fn algorithm(&self) -> &'static str {
            "RS256"
        }
    }

    // ES256: a matching leaf passes; each variant below must fail closed.
    let (cert_b64, request_pem, request_jwk) =
        es256_cert_and_jwk("verifier.example.com", "request");
    let request_signer: Arc<dyn Signer> =
        Arc::new(qid_crypto::LocalSigner::from_ec_pem("request", request_pem.as_bytes()).unwrap());
    let issuer_key = qid_crypto::jwk::generate_es256("issuer").unwrap();
    let issuer_signers = Signers::from([(
        "issuer".to_string(),
        Arc::new(
            qid_crypto::LocalSigner::from_ec_pem("issuer", issuer_key.private_pem.as_bytes())
                .unwrap(),
        ) as Arc<dyn Signer>,
    )]);
    let verifier_signers = Signers::from([("corp".to_string(), request_signer)]);
    let verifier_jwks = Jwks::from([("corp".to_string(), request_jwk.clone())]);
    let config = oid4vp_test_config_with_x5c(vec![cert_b64]);

    let unsupported: Arc<dyn Signer> = Arc::new(qid_crypto::LocalSigner::from_secret(
        "request",
        b"test secret",
    ));
    // An unsupported signer fails even when the JWK map still matches the leaf.
    let invalid_verifier = Signers::from([("corp".to_string(), unsupported.clone())]);
    let invalid_issuer = Signers::from([("issuer".to_string(), unsupported)]);
    let (_, _, other_jwk) = es256_cert_and_jwk("verifier.example.com", "other");
    let mismatched_jwks = Jwks::from([("corp".to_string(), other_jwk)]);
    let mut bad_metadata = config.clone();
    bad_metadata.realms[0].protocols.vc.verifier.client_metadata = Some(json!({
        "vp_formats_supported": {"dc+sd-jwt": {
            "sd-jwt_alg_values": ["EdDSA"],
            "kb-jwt_alg_values": ["ES256"]
        }}
    }));
    let mut malformed = config.clone();
    malformed.realms[0].protocols.vc.verifier.x5c = vec![STANDARD.encode(b"not a DER certificate")];

    // EdDSA: matching leaf passes, mismatched key fails.
    let (eddsa_cert_b64, eddsa_pem, eddsa_jwk) =
        eddsa_cert_and_jwk("verifier.example.com", "eddsa-request");
    let eddsa_config = oid4vp_test_config_with_x5c(vec![eddsa_cert_b64]);
    let eddsa_signers = Signers::from([(
        "corp".to_string(),
        Arc::new(
            qid_crypto::LocalSigner::from_eddsa_pem("eddsa-request", eddsa_pem.as_bytes()).unwrap(),
        ) as Arc<dyn Signer>,
    )]);
    let eddsa_jwks = Jwks::from([("corp".to_string(), eddsa_jwk)]);
    let (_, _, other_eddsa_jwk) = eddsa_cert_and_jwk("verifier.example.com", "other-eddsa");
    let mismatched_eddsa = Jwks::from([("corp".to_string(), other_eddsa_jwk)]);

    // RS256 (KMS-style public JWK): matching leaf passes, mismatched key fails.
    let rsa_cert_b64 = "MIIDQDCCAiigAwIBAgIUeQBE02ifYcLJl5nIFHWorLTB9RwwDQYJKoZIhvcNAQELBQAwHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wHhcNMjYxMjExMTczMTAxWhcNMzYxMjA4MTczMTAxWjAfMR0wGwYDVQQDDBR2ZXJpZmllci5leGFtcGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJEQPC0IV1rUL/L0us0Pomn4RgqjCVRkILn2KkpzVWHa7l2erd7QSfNY0+o5lLWVWYJQmBTGGyl/AFiGPNuZ5N4nIOuCBMungiGNWZmKYknLxqbR19BVv+u4U8TLTHJ0LAh0MJetvRqsKEkRWN/3UmygkHuQGsnbpzIaH8r125kg4G/pmXNzwcW58ysKLv3Ndc6xJR3j/Tli7iu0QoSPNrGSgyY1ZAovArtozHU15D35yTTQS21vSzVQSv8IgIZdNX3lNGxlhKj6F1O0gK4SheR1S0yHNdgLeyi3Ps88LBoqmDGpuM8n7gUkZFuBgMLg8O5YC2A3dFKmSgSRIn/4AI8CAwEAAaN0MHIwHQYDVR0OBBYEFArG1dMMOkdGinOU+UiEI0S87WfGMB8GA1UdIwQYMBaAFArG1dMMOkdGinOU+UiEI0S87WfGMA8GA1UdEwEB/wQFMAMBAf8wHwYDVR0RBBgwFoIUdmVyaWZpZXIuZXhhbXBsZS5jb20wDQYJKoZIhvcNAQELBQADggEBAE1uGFDZNwfEuIlDkC7ZxuH42m8R4xnDSzgpBHFkKAGvgCIEuP+gZ2JtCxS31KJKpW7qE7m+H4YN9/hu/Ie/Ni4sixVUKtXeA9oMmSFNVGQiXk0RNm9GyjUCQRcyLs16mQkv6FQm58LFBHyTGiLQDJgM+/85UEo5iSxi/at/lXD1Lp1LHIgXpx3HIkQasoE7bokIxREZ8n9IaqZGtMppEU2lcLKAC/u15uE7ydmeYkfh4fIwuJeuZz+cPenKH5BPe0bes/2IIQXqWApJgp2VeQT3P0rGlVHLqqV/bOS7SNhTwAuqJN8hHfPVhd2LDt3/CTggBQbJcsT7y+lUU/ZCJhg=";
    let rsa_n = "kRA8LQhXWtQv8vS6zQ-iafhGCqMJVGQgufYqSnNVYdruXZ6t3tBJ81jT6jmUtZVZglCYFMYbKX8AWIY825nk3icg64IEy6eCIY1ZmYpiScvGptHX0FW_67hTxMtMcnQsCHQwl629GqwoSRFY3_dSbKCQe5AaydunMhofyvXbmSDgb-mZc3PBxbnzKwou_c11zrElHeP9OWLuK7RChI82sZKDJjVkCi8Cu2jMdTXkPfnJNNBLbW9LNVBK_wiAhl01feU0bGWEqPoXU7SArhKF5HVLTIc12At7KLc-zzwsGiqYMam4zyfuBSRkW4GAwuDw7lgLYDd0UqZKBJEif_gAjw";
    let rsa_jwk = qid_crypto::jwk::Jwk {
        kty: "RSA".to_string(),
        crv: None,
        x: None,
        y: None,
        n: Some(rsa_n.to_string()),
        e: Some("AQAB".to_string()),
        kid: "rsa-request".to_string(),
        use_: Some("sig".to_string()),
        alg: Some("RS256".to_string()),
    };
    let rsa_config = oid4vp_test_config_with_x5c(vec![rsa_cert_b64.to_string()]);
    // KMS-style: the request signer exposes only the configured public JWK's
    // algorithm; key match is enforced through the JWK map.
    let rsa_signers = Signers::from([(
        "corp".to_string(),
        Arc::new(Rs256StubSigner) as Arc<dyn Signer>,
    )]);
    let rsa_jwks = Jwks::from([("corp".to_string(), rsa_jwk.clone())]);
    let mut wrong_rsa_jwk = rsa_jwk.clone();
    wrong_rsa_jwk.n = Some("AQAB".to_string());
    let wrong_rsa_jwks = Jwks::from([("corp".to_string(), wrong_rsa_jwk.clone())]);
    let rsa_mismatch_jwks = Jwks::from([("corp".to_string(), request_jwk)]);
    let rsa_der = STANDARD.decode(rsa_cert_b64).expect("rsa der");

    // Every case keeps the ES256 leaf unless it is itself the input under
    // test; an empty error fragment means "must fail" without pinning the
    // message.
    #[rustfmt::skip]
    let cases = [
        ("matching ES256 leaf", &config, &issuer_signers, &verifier_signers, &verifier_jwks, None),
        ("unsupported verifier signer", &config, &issuer_signers, &invalid_verifier, &verifier_jwks, Some("")),
        ("unsupported issuer signer", &config, &invalid_issuer, &verifier_signers, &verifier_jwks, Some("")),
        ("client metadata algorithm mismatch", &bad_metadata, &issuer_signers, &verifier_signers, &verifier_jwks, Some("")),
        ("active JWK mismatch", &config, &issuer_signers, &verifier_signers, &mismatched_jwks, Some("does not match")),
        ("malformed leaf certificate", &malformed, &issuer_signers, &verifier_signers, &verifier_jwks, Some("")),
        ("matching EdDSA leaf", &eddsa_config, &issuer_signers, &eddsa_signers, &eddsa_jwks, None),
        ("EdDSA JWK mismatch", &eddsa_config, &issuer_signers, &eddsa_signers, &mismatched_eddsa, Some("")),
        ("matching RSA leaf", &rsa_config, &issuer_signers, &rsa_signers, &rsa_jwks, None),
        ("RSA modulus mismatch", &rsa_config, &issuer_signers, &rsa_signers, &wrong_rsa_jwks, Some("")),
        ("RSA leaf with ES256 JWK", &rsa_config, &issuer_signers, &rsa_signers, &rsa_mismatch_jwks, Some("")),
    ];
    for (case, config, issuer, verifier, jwks, expected) in cases {
        let result = validate_vc_verifier_signing_material(config, issuer, verifier, jwks);
        assert_eq!(result.is_ok(), expected.is_none(), "{case}: {result:?}");
        if let (Err(error), Some(fragment)) = (result, expected) {
            assert!(
                fragment.is_empty() || error.to_string().contains(fragment),
                "{case} must be actionable, got: {error}"
            );
        }
    }
    assert!(verifier_leaf_key_matches_jwk(&rsa_der, &rsa_jwk));
    assert!(!verifier_leaf_key_matches_jwk(&rsa_der, &wrong_rsa_jwk));
}

#[test]
fn oid4vp_verifier_leaf_binding_accepts_compressed_p256_point() {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };

    // Self-signed P-256 x5c fixture with a compressed SPKI point and DNS SAN.
    const CERT: &str = "MIIBlTCCATygAwIBAgIUdcRSlmPandPGv7aIlBjTUj22l38wCgYIKoZIzj0EAwIwHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wIBcNMjYxMjExMTkzODMwWhgPMjEyNjExMTcxOTM4MzBaMB8xHTAbBgNVBAMMFHZlcmlmaWVyLmV4YW1wbGUuY29tMDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADz/tFsyCO0CiRmAZGnNp6d7lh6b36iMROIp0QfK5Un3WjdDByMB0GA1UdDgQWBBRmULJTzPA6M3Guo8JZGfi+8jqE9TAfBgNVHSMEGDAWgBRmULJTzPA6M3Guo8JZGfi+8jqE9TAPBgNVHRMBAf8EBTADAQH/MB8GA1UdEQQYMBaCFHZlcmlmaWVyLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0cAMEQCIEQDV/dsfptuPjpQZCNribyYY3S/OT8BJnfe0AnhBjovAiAOO8mvoxI/N/BoMq3V2zbOhMP4SbpGOiX64uHG8/psMA==";
    let certificate = STANDARD.decode(CERT).expect("certificate");
    let (remaining, parsed) =
        x509_parser::parse_x509_certificate(&certificate).expect("certificate parses");
    assert!(remaining.is_empty());
    let x509_parser::public_key::PublicKey::EC(point) = parsed.public_key().parsed().unwrap()
    else {
        panic!("fixture must have an EC public key");
    };
    let point = point.data();
    assert!(
        point.len() == 33 && matches!(point[0], 0x02 | 0x03),
        "fixture must hold a compressed P-256 point"
    );
    let normalized = p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
        .expect("valid P-256 point")
        .to_sec1_point(false);
    let (x, y) = (
        normalized.x().expect("P-256 x"),
        normalized.y().expect("P-256 y"),
    );
    let (_, _, other_jwk) = es256_cert_and_jwk("verifier.example.com", "other");
    // Reuse the ES256 JWK shape; only x/y identify the leaf for this check.
    let jwk = qid_crypto::jwk::Jwk {
        kid: "compressed-test".to_string(),
        x: Some(URL_SAFE_NO_PAD.encode(x)),
        y: Some(URL_SAFE_NO_PAD.encode(y)),
        use_: None,
        ..other_jwk.clone()
    };
    let p384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("P-384 key");
    let wrong_curve = STANDARD
        .decode(rcgen_self_signed_cert_b64(&p384, "verifier.example.com"))
        .expect("P-384 certificate");
    assert!(verifier_leaf_key_matches_jwk(&certificate, &jwk));
    assert!(!verifier_leaf_key_matches_jwk(&certificate, &other_jwk));
    assert!(!verifier_leaf_key_matches_jwk(&wrong_curve, &jwk));
}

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

#[test]
fn notification_transport_composes_https_and_rejects_bad_provider() {
    assert!(
        compose_notification_transport(&minimal_config())
            .expect("absent notification composes")
            .is_none()
    );
    let mut config = minimal_config();
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://hooks.example.com/notify".to_string(),
        timeout_seconds: 5,
        max_concurrent_deliveries: 16,
    });
    assert!(
        compose_notification_transport(&config)
            .expect("https notification composes")
            .is_some()
    );

    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://hooks.example.com/notify".to_string(),
        timeout_seconds: 0,
        max_concurrent_deliveries: 16,
    });
    assert!(compose_notification_transport(&config).is_err());

    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "http://hooks.example.com/notify".to_string(),
        timeout_seconds: 5,
        max_concurrent_deliveries: 16,
    });
    let err = match compose_notification_transport(&config) {
        Ok(_) => panic!("http must fail"),
        Err(err) => err,
    };
    assert!(!err.to_string().contains("secret"));

    for provider in [
        "https://hooks.example.com/notify?access_token=secret",
        "https://hooks.example.com/notify#fragment",
        " https://hooks.example.com/notify",
    ] {
        config.server.notification = Some(qid_core::config::ServerNotificationConfig {
            provider: provider.to_string(),
            timeout_seconds: 5,
            max_concurrent_deliveries: 16,
        });
        assert!(compose_notification_transport(&config).is_err());
    }
}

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

#[test]
fn optional_protocol_route_surfaces_follow_realm_capabilities() {
    let mut config = minimal_config();

    assert_eq!(
        optional_protocol_route_surfaces(&config),
        OptionalProtocolRouteSurfaces::default()
    );

    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].protocols.saml.enabled = true;
    config.realms[0].protocols.scim.enabled = true;
    config.realms[0].protocols.scim.cursor_secret =
        Some("0123456789abcdef0123456789abcdef".to_string());
    config.realms[0].protocols.fedcm.enabled = true;
    config.realms[0].protocols.federation.enabled = true;
    config.realms[0].protocols.oauth.par.enabled = true;

    assert_eq!(
        optional_protocol_route_surfaces(&config),
        OptionalProtocolRouteSurfaces {
            proxy: true,
            saml: true,
            scim: true,
            fedcm: true,
            federation: true,
            par: true,
            ssf: true,
        }
    );
}
