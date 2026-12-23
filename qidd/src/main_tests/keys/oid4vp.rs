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
