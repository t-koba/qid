use super::{
    generate_eddsa, generate_es256, validate_aauth_agent_public_jwk, verify_ed25519_signature,
    verify_es256_signature,
};

#[test]
fn http_signature_parser_rejects_private_and_unsupported_keys() {
    let mut jwk = serde_json::to_value(generate_eddsa("test").unwrap().public_jwk).unwrap();
    jwk["alg"] = serde_json::json!(false);
    assert!(super::parse_http_message_signature_public_key(&jwk).is_ok());
    jwk["d"] = serde_json::Value::Null;
    assert!(super::parse_http_message_signature_public_key(&jwk).is_err());
    jwk.as_object_mut().unwrap().remove("d");
    jwk["kty"] = serde_json::json!("RSA");
    assert!(super::parse_http_message_signature_public_key(&jwk).is_err());
}

#[test]
fn public_jwk_serialization_omits_unset_optional_members() {
    let generated = generate_es256("test").unwrap();
    let jwk = serde_json::to_value(generated.public_jwk).unwrap();
    for name in ["n", "e", "d"] {
        assert!(
            jwk.get(name).is_none(),
            "unset member {name} must be omitted"
        );
    }
    assert_eq!(jwk["kty"], "EC");
    assert_eq!(jwk["crv"], "P-256");
}

#[test]
fn raw_ed25519_signatures_verify_and_reject_tampering() {
    let generated = generate_eddsa("test-ed").unwrap();
    let public = serde_json::to_value(&generated.public_jwk).unwrap();
    use ed25519_dalek::pkcs8::DecodePrivateKey as _;
    let signing = ed25519_dalek::SigningKey::from_pkcs8_pem(&generated.private_pem).unwrap();
    use ed25519_dalek::Signer as _;
    let message = b"verify me";
    let signature = signing.sign(message);
    verify_ed25519_signature(&public, message, &signature.to_bytes()).unwrap();
    let mut tampered = message.to_vec();
    tampered[0] ^= 1;
    assert!(verify_ed25519_signature(&public, &tampered, &signature.to_bytes()).is_err());
    let mut bad = signature.to_bytes();
    bad[0] ^= 1;
    assert!(verify_ed25519_signature(&public, message, &bad).is_err());
    assert!(verify_ed25519_signature(&public, message, b"short").is_err());
}

#[test]
fn raw_es256_signatures_verify_and_reject_tampering() {
    let generated = generate_es256("test-ec").unwrap();
    let public = serde_json::to_value(&generated.public_jwk).unwrap();
    let signing = {
        use p256::pkcs8::DecodePrivateKey as _;
        p256::ecdsa::SigningKey::from_pkcs8_pem(&generated.private_pem).unwrap()
    };
    use p256::ecdsa::signature::Signer as _;
    let message = b"verify me";
    let signature: p256::ecdsa::Signature = signing.sign(message);
    verify_es256_signature(&public, message, &signature.to_bytes()).unwrap();
    let mut tampered = message.to_vec();
    tampered[0] ^= 1;
    assert!(verify_es256_signature(&public, &tampered, &signature.to_bytes()).is_err());
    assert!(verify_es256_signature(&public, message, b"short").is_err());
}
#[test]
fn aauth_agent_public_jwk_validation_matches_verifier_shapes() {
    // Real Ed25519 and P-256 keys validate and return the shared thumbprint.
    let ed = generate_eddsa("test-ed").unwrap();
    let ed_json = serde_json::to_value(&ed.public_jwk).unwrap();
    let thumbprint = validate_aauth_agent_public_jwk(&ed_json).unwrap();
    assert_eq!(
        thumbprint,
        qid_core::aauth::jwk_thumbprint(&ed_json).unwrap()
    );
    let ec = generate_es256("test-ec").unwrap();
    let ec_json = serde_json::to_value(&ec.public_jwk).unwrap();
    let ec_thumbprint = validate_aauth_agent_public_jwk(&ec_json).unwrap();
    assert_eq!(
        ec_thumbprint,
        qid_core::aauth::jwk_thumbprint(&ec_json).unwrap()
    );

    // RSA, unknown kty, and other curves never authenticate.
    for bad in [
        serde_json::json!({"kty": "RSA", "n": "test", "e": "AQAB"}),
        serde_json::json!({"kty": "oct", "k": "secret"}),
        serde_json::json!({"kty": "unknown", "x": "y"}),
        serde_json::json!({
            "kty": "EC", "crv": "P-384",
            "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
            "y": "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
        }),
        serde_json::json!({"kty": "OKP", "crv": "X25519", "x": "YWJj"}),
    ] {
        assert!(validate_aauth_agent_public_jwk(&bad).is_err(), "{bad}");
    }

    // Short coordinates, off-curve points, private members, and
    // mismatched `alg` are rejected without persisting anything.
    let mut off_curve = ec_json.clone();
    off_curve["y"] =
        serde_json::Value::String("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string());
    let mut short_y = ec_json.clone();
    short_y["y"] = serde_json::Value::String("YWJj".to_string());
    let mut private = ed_json.clone();
    private["d"] = serde_json::Value::String("secret".to_string());
    let mut wrong_alg = ed_json.clone();
    wrong_alg["alg"] = serde_json::Value::String("ES256".to_string());
    // A present `alg` must be a string equal to the key's algorithm:
    // non-string values are rejected like the verifier's `key_algorithm`
    // gate, and the correct string passes.
    let mut non_string_alg_number = ed_json.clone();
    non_string_alg_number["alg"] = serde_json::json!(42);
    let mut non_string_alg_bool = ed_json.clone();
    non_string_alg_bool["alg"] = serde_json::json!(true);
    let mut non_string_alg_null = ed_json.clone();
    non_string_alg_null["alg"] = serde_json::Value::Null;
    let mut non_string_alg_object = ed_json.clone();
    non_string_alg_object["alg"] = serde_json::json!({"alg": "EdDSA"});
    let mut correct_alg = ed_json.clone();
    correct_alg["alg"] = serde_json::Value::String("EdDSA".to_string());
    assert!(validate_aauth_agent_public_jwk(&correct_alg).is_ok());
    let mut ec_correct_alg = ec_json.clone();
    ec_correct_alg["alg"] = serde_json::Value::String("ES256".to_string());
    assert!(validate_aauth_agent_public_jwk(&ec_correct_alg).is_ok());
    for bad in [
        serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "YWJj"}),
        serde_json::json!({"kty": "OKP", "crv": "Ed25519"}),
        off_curve,
        short_y,
        private,
        wrong_alg,
        non_string_alg_number,
        non_string_alg_bool,
        non_string_alg_null,
        non_string_alg_object,
    ] {
        assert!(validate_aauth_agent_public_jwk(&bad).is_err(), "{bad}");
    }
}
