use super::*;

fn verifier_mismatched_leaf_b64() -> &'static str {
    // Valid DER whose SAN is `other.example.com`, for DNS-mismatch tests.
    "MIIBqzCCAVGgAwIBAgIUUvhuNddp5AH05yEUItUHo6ZlSQQwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRb3RoZXIuZXhhbXBsZS5jb20wHhcNMjYxMjExMTczMTAxWhcNMzYxMjA4MTczMTAxWjAcMRowGAYDVQQDDBFvdGhlci5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDC+R69CwsSeYyysG+AZx9WZsLUlOHirGt5Rn+sLk/Wfl5NH4AT9eA7inc0g8pcT1qEfIhCgFSNi5TDwWK5kp16jcTBvMB0GA1UdDgQWBBTCJzMzmDyquUtIEZ/vPZACBEq+uTAfBgNVHSMEGDAWgBTCJzMzmDyquUtIEZ/vPZACBEq+uTAPBgNVHRMBAf8EBTADAQH/MBwGA1UdEQQVMBOCEW90aGVyLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIQD/qQQNuaPXNn+dKyqqHEy0sv2TxiJZAgswECR2dGmcxgIgHwz0Tu6ihV6FEsp99q9LhyRIpwEzP62YLvTbBAnidlQ="
}

#[test]
fn vc_verifier_is_disabled_by_default() {
    let config = minimal_config();
    assert!(!config.realms[0].protocols.vc.verifier.enabled);
    config.validate().unwrap();
}

#[test]
fn vc_verifier_disabled_ignores_partial_settings() {
    let mut config = minimal_config();
    config.realms[0].protocols.vc.verifier.client_id = Some("not-a-client-id".to_string());
    config.validate().unwrap();
}

#[test]
fn vc_verifier_enabled_reference_is_exact_dedicated_and_realm_owned() {
    let config = verifier_enabled_config();
    config.validate().unwrap();

    // Missing issuer realm fails.
    let mut missing_realm = config.clone();
    missing_realm.realms[0]
        .protocols
        .vc
        .verifier
        .issuer_realm_id = Some("unknown".to_string());
    assert!(missing_realm.validate().is_err());

    // Non-HTTPS issuer realm fails.
    let mut bad_issuer = config.clone();
    bad_issuer.realms[1].issuer = "http://id.example.com/realms/issuer".to_string();
    assert!(bad_issuer.validate().is_err());

    // Missing or shared references fail.
    for reference in ["", "missing"] {
        let mut invalid = config.clone();
        invalid.realms[0].protocols.vc.verifier.verifier_key_ref = Some(reference.into());
        assert!(invalid.validate().is_err(), "{reference}");
    }

    // Wrong owner fails.
    let mut wrong_owner = config.clone();
    wrong_owner.crypto.keyrings[1].realm_id = Some("issuer".into());
    assert!(wrong_owner.validate().is_err());

    // Issuer-purpose keyring never qualifies as a verifier keyring.
    for purposes in [
        vec!["other:vc_issuer".into()],
        vec!["other:vc_verifier".into(), "oidc_token".into()],
        vec![],
    ] {
        let mut invalid = config.clone();
        invalid.crypto.keyrings[1].purposes = purposes;
        assert!(invalid.validate().is_err());
    }

    // Duplicate keyring names fail closed.
    let mut duplicate = config.clone();
    duplicate
        .crypto
        .keyrings
        .push(duplicate.crypto.keyrings[1].clone());
    assert!(duplicate.validate_vc_verifier_keys().is_err());

    // Orphan verifier keyrings fail closed.
    let mut orphan = config.clone();
    orphan.crypto.keyrings.push(KeyringConfig {
        name: "vc-verifier-orphan".into(),
        realm_id: Some("corp".into()),
        purposes: vec!["other:vc_verifier".into()],
        signer: Default::default(),
        rotation: Default::default(),
    });
    assert!(orphan.validate().is_err());

    // References cannot be shared across verifier realms.
    let mut shared = config.clone();
    shared.realms[1].id = "second".to_string();
    shared.realms[1].protocols.vc.verifier = shared.realms[0].protocols.vc.verifier.clone();
    assert!(shared.validate().is_err());
}

#[test]
fn vc_verifier_enabled_field_and_cross_field_validation() {
    let valid = verifier_enabled_config();

    // Disabling the verifier ignores its fields; drop its dedicated keyring
    // with it so the orphan check has nothing to reference.
    let mut missing_enabled = valid.clone();
    missing_enabled.realms[0].protocols.vc.verifier.enabled = false;
    missing_enabled
        .crypto
        .keyrings
        .retain(|key| key.name != "vc-verifier");
    missing_enabled.validate().unwrap();

    for mutate in [
        "client_id",
        "verifier_key_ref",
        "issuer_realm_id",
        "vct",
        "request_uri_base",
        "response_uri",
        "request_audience",
    ] {
        let mut invalid = valid.clone();
        let verifier = &mut invalid.realms[0].protocols.vc.verifier;
        match mutate {
            "client_id" => verifier.client_id = None,
            "verifier_key_ref" => verifier.verifier_key_ref = None,
            "issuer_realm_id" => verifier.issuer_realm_id = None,
            "vct" => verifier.vct = None,
            "request_uri_base" => verifier.request_uri_base = None,
            "response_uri" => verifier.response_uri = None,
            "request_audience" => verifier.request_audience = None,
            _ => unreachable!(),
        }
        assert!(invalid.validate().is_err(), "{mutate}");
    }

    // Malformed fixed values fail closed.
    for client_id in [
        "https://verifier.example.com",
        "x509_san_dns:",
        "x509_san_dns:bad host",
        "x509_san_dns:verifier.example.com:8443",
    ] {
        let mut invalid = valid.clone();
        invalid.realms[0].protocols.vc.verifier.client_id = Some(client_id.into());
        assert!(invalid.validate().is_err(), "{client_id}");
    }
    for response_uri in [
        "http://verifier.example.com/direct_post",
        "https://other.example.com/direct_post",
        "https://verifier.example.com/direct_post#frag",
    ] {
        let mut invalid = valid.clone();
        invalid.realms[0].protocols.vc.verifier.response_uri = Some(response_uri.into());
        assert!(invalid.validate().is_err(), "{response_uri}");
    }
    for claims in [
        vec![],
        vec!["age".to_string()],
        vec!["email".to_string(), "email".to_string()],
    ] {
        let mut invalid = valid.clone();
        invalid.realms[0].protocols.vc.verifier.requested_claims = claims;
        assert!(invalid.validate().is_err());
    }
    let mut invalid = valid.clone();
    invalid.realms[0].protocols.vc.verifier.x5c = Vec::new();
    assert!(invalid.validate().is_err());
    let mut invalid = valid.clone();
    invalid.realms[0].protocols.vc.verifier.x5c = vec!["!!!not-base64!!!".to_string()];
    assert!(invalid.validate().is_err());
    let mut invalid = valid.clone();
    invalid.realms[0].protocols.vc.verifier.client_metadata =
        Some(serde_json::json!({"vp_formats_supported": {}}));
    assert!(invalid.validate().is_err());
    for ttl in [None, Some(0)] {
        let mut invalid = valid.clone();
        invalid.realms[0].protocols.vc.verifier.session_ttl_seconds = ttl;
        assert!(invalid.validate().is_err());
    }
    for max in [None, Some(0)] {
        let mut invalid = valid.clone();
        invalid.realms[0]
            .protocols
            .vc
            .verifier
            .max_presentation_bytes = max;
        assert!(invalid.validate().is_err());
    }
    for field in ["key_binding_max_age_seconds", "clock_skew_seconds"] {
        let mut invalid = valid.clone();
        let verifier = &mut invalid.realms[0].protocols.vc.verifier;
        match field {
            "key_binding_max_age_seconds" => verifier.key_binding_max_age_seconds = None,
            "clock_skew_seconds" => verifier.clock_skew_seconds = None,
            _ => unreachable!(),
        }
        assert!(invalid.validate().is_err(), "{field}");
    }

    // Deployment-selected policy values have no arbitrary hard-coded ceiling.
    let mut large_policy = valid.clone();
    let verifier = &mut large_policy.realms[0].protocols.vc.verifier;
    verifier.session_ttl_seconds = Some(u64::MAX);
    verifier.max_presentation_bytes = Some(usize::MAX);
    verifier.key_binding_max_age_seconds = Some(u64::MAX);
    verifier.clock_skew_seconds = Some(u64::MAX);
    large_policy.validate().unwrap();

    // Client metadata may select only algorithm capabilities the verifier implements.
    let mut unsupported_alg = valid.clone();
    unsupported_alg.realms[0]
        .protocols
        .vc
        .verifier
        .client_metadata = Some(serde_json::json!({
        "vp_formats_supported": {"dc+sd-jwt": {
            "sd-jwt_alg_values": ["ES256"],
            "kb-jwt_alg_values": ["HS256"]
        }}
    }));
    assert!(unsupported_alg.validate().is_err());

    // The requested VCT must be qid's advertised Type Metadata URL.
    let mut wrong_vct = valid.clone();
    wrong_vct.realms[0].protocols.vc.verifier.vct =
        Some("https://other.example.com/types/credential".to_string());
    assert!(wrong_vct.validate().is_err());

    // The trusted issuer must actually have its dedicated VC issuer keyring.
    let mut no_issuer_key = valid.clone();
    no_issuer_key.realms[1].protocols.vc.issuer_key_ref = None;
    assert!(no_issuer_key.validate().is_err());

    // The request audience must be separate from issuance audiences.
    let mut colliding = valid.clone();
    colliding.realms[0].protocols.vc.credential_audience =
        Some("api://qid/vc-verifier-request".to_string());
    assert!(colliding.validate().is_err());

    // A verifier needs a deployment-level oidc_token keyring for bearer tokens.
    let mut no_primary = valid.clone();
    no_primary
        .crypto
        .keyrings
        .retain(|key| key.name != "oidc-primary");
    assert!(no_primary.validate().is_err());
}

#[test]
fn vc_verifier_x5c_requires_canonical_der_with_matching_san() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let valid = verifier_enabled_config();
    valid.validate().unwrap();

    // Canonical base64 that is not DER fails closed.
    let mut malformed_der = valid.clone();
    malformed_der.realms[0].protocols.vc.verifier.x5c =
        vec![STANDARD.encode(b"not a DER certificate")];
    assert!(malformed_der.validate().is_err());

    // DER with trailing bytes fails closed (exactly one certificate required).
    let mut trailing = valid.clone();
    let mut der = STANDARD
        .decode(verifier_test_leaf_b64())
        .expect("leaf decodes");
    der.push(0x00);
    trailing.realms[0].protocols.vc.verifier.x5c = vec![STANDARD.encode(&der)];
    assert!(trailing.validate().is_err());

    // Non-canonical base64 (whitespace, missing padding) fails closed.
    let mut non_canonical = valid.clone();
    non_canonical.realms[0].protocols.vc.verifier.x5c =
        vec![format!(" {} ", verifier_test_leaf_b64())];
    assert!(non_canonical.validate().is_err());
    let mut stripped = valid.clone();
    stripped.realms[0].protocols.vc.verifier.x5c =
        vec![verifier_test_leaf_b64().trim_end_matches('=').to_string()];
    assert!(stripped.validate().is_err());

    // Second chain entry must also be a complete DER certificate.
    let mut bad_chain = valid.clone();
    bad_chain.realms[0].protocols.vc.verifier.x5c = vec![
        verifier_test_leaf_b64().to_string(),
        STANDARD.encode(b"not a certificate"),
    ];
    assert!(bad_chain.validate().is_err());
}

#[test]
fn vc_verifier_x5c_leaf_san_must_match_client_id_domain() {
    let valid = verifier_enabled_config();
    valid.validate().unwrap();

    // Leaf SAN for another domain fails closed.
    let mut mismatch = valid.clone();
    mismatch.realms[0].protocols.vc.verifier.x5c = vec![
        verifier_mismatched_leaf_b64().to_string(),
        verifier_test_ca_b64().to_string(),
    ];
    let err = mismatch.validate().expect_err("DNS mismatch must fail");
    assert!(
        err.to_string().contains("does not match"),
        "mismatch must be actionable, got: {err}"
    );

    // Case-insensitive binding passes: upper-case client_id matches lower-case SAN.
    let mut upper = valid.clone();
    upper.realms[0].protocols.vc.verifier.client_id =
        Some("x509_san_dns:VERIFIER.EXAMPLE.COM".to_string());
    upper.realms[0].protocols.vc.verifier.response_uri =
        Some("https://VERIFIER.EXAMPLE.COM/direct_post".to_string());
    upper.validate().unwrap();
}
