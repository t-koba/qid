use super::super::*;
use super::minimal_config;

#[test]
fn vc_max_credential_lifetime_defaults_to_24h() {
    let vc = VcProtocolConfig::default();
    assert_eq!(vc.max_credential_lifetime_seconds, 86400);
    // Missing field in stored config keeps parsing and takes the default.
    let parsed: VcProtocolConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(parsed.max_credential_lifetime_seconds, 86400);
}

#[test]
fn vc_consumer_audiences_are_optional_exact_and_validated() {
    let mut config = minimal_config();
    let parsed: VcProtocolConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert!(parsed.credential_audience.is_none());
    assert!(parsed.status_audience.is_none());
    config.validate().unwrap();
    for name in ["credential_audience", "status_audience"] {
        for value in [
            "",
            " ",
            "\t",
            " api://qid/vc",
            "api://qid/vc ",
            "api://qid/v c",
        ] {
            config.realms[0].protocols.vc =
                serde_json::from_value(serde_json::json!({name: value})).unwrap();
            let error = config.validate().unwrap_err();
            assert!(error.message().contains(name), "{error}");
        }
    }
    config.realms[0].protocols.vc = serde_json::from_value(serde_json::json!({
        "credential_audience": "api://qid/vc",
        "status_audience": "api://qid/vc-status"
    }))
    .unwrap();
    config.validate().unwrap();
    let plan = crate::plan::RuntimePlan::from_config(&config).unwrap();
    let realm = plan.first_realm().unwrap();
    assert_eq!(
        realm.vc_credential_audience.as_deref(),
        Some("api://qid/vc")
    );
    assert_eq!(
        realm.vc_status_audience.as_deref(),
        Some("api://qid/vc-status")
    );
}

#[test]
fn vc_nonce_rate_limit_config_defaults_rejects_zero_and_unknown_fields() {
    use crate::config::protocol::{
        DEFAULT_VC_NONCE_RATE_LIMIT_MAX_ATTEMPTS, DEFAULT_VC_NONCE_RATE_LIMIT_WINDOW_SECONDS,
    };

    let defaults = VcProtocolConfig::default();
    assert_eq!(defaults.nonce_rate_limit_max_attempts, None);
    assert_eq!(defaults.nonce_rate_limit_window_seconds, None);
    assert_eq!(DEFAULT_VC_NONCE_RATE_LIMIT_MAX_ATTEMPTS, 5_000);
    assert_eq!(DEFAULT_VC_NONCE_RATE_LIMIT_WINDOW_SECONDS, 300);

    let configured: VcProtocolConfig = serde_json::from_str(
        r#"{"nonce_rate_limit_max_attempts":2,"nonce_rate_limit_window_seconds":1}"#,
    )
    .unwrap();
    assert_eq!(configured.nonce_rate_limit_max_attempts, Some(2));
    assert_eq!(configured.nonce_rate_limit_window_seconds, Some(1));
    assert!(serde_json::from_str::<VcProtocolConfig>(r#"{"nonce_rate_limit_unknown":1}"#).is_err());

    // Zero is not a usable budget: validation rejects it fail-closed.
    let mut config = minimal_config();
    config.realms[0].protocols.vc.nonce_rate_limit_max_attempts = Some(0);
    let error = config.validate().unwrap_err();
    assert!(
        error
            .message()
            .contains("protocols.vc.nonce_rate_limit_max_attempts"),
        "{error}"
    );
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .vc
        .nonce_rate_limit_window_seconds = Some(0);
    let error = config.validate().unwrap_err();
    assert!(
        error
            .message()
            .contains("protocols.vc.nonce_rate_limit_window_seconds"),
        "{error}"
    );

    // Positive values validate.
    let mut config = minimal_config();
    config.realms[0].protocols.vc.nonce_rate_limit_max_attempts = Some(2);
    config.realms[0]
        .protocols
        .vc
        .nonce_rate_limit_window_seconds = Some(1);
    config.validate().unwrap();
}

fn verifier_test_leaf_b64() -> &'static str {
    // Self-signed ES256 leaf with `SAN:DNS:verifier.example.com`.
    "MIIBszCCAVqgAwIBAgIUIm/owUhxriBTeLA3+V8nLArFH+wwCgYIKoZIzj0EAwIwHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wHhcNMjYxMjExMTczMTAwWhcNMzYxMjA4MTczMTAwWjAfMR0wGwYDVQQDDBR2ZXJpZmllci5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDC+R69CwsSeYyysG+AZx9WZsLUlOHirGt5Rn+sLk/Wfl5NH4AT9eA7inc0g8pcT1qEfIhCgFSNi5TDwWK5kp16jdDByMB0GA1UdDgQWBBTCJzMzmDyquUtIEZ/vPZACBEq+uTAfBgNVHSMEGDAWgBTCJzMzmDyquUtIEZ/vPZACBEq+uTAPBgNVHRMBAf8EBTADAQH/MB8GA1UdEQQYMBaCFHZlcmlmaWVyLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0cAMEQCIFrKqV+HCsl6A5RG4fLGQT8OmwW893AXBceg0+aySPpyAiAGO9R92XXLi+dBa07lRMQ0XaS7mlMsFe8FEoMeG0TIwA=="
}

fn verifier_test_ca_b64() -> &'static str {
    // Second chain entry: valid DER with matching SAN (only the leaf SAN is bound).
    "MIIBdDCCASagAwIBAgIUSvX7Tf61YFx62hN25n+6nd2jN5YwBQYDK2VwMB8xHTAbBgNVBAMMFHZlcmlmaWVyLmV4YW1wbGUuY29tMB4XDTI2MTIxMTE3MzEwMVoXDTM2MTIwODE3MzEwMVowHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wKjAFBgMrZXADIQD/+eSOmxZBfSzmrqpyCcqxtaBCV5Rz0svui5nBmxzTAKN0MHIwHQYDVR0OBBYEFO2JGWY8H2k6neYYK7y6FiuHw2gqMB8GA1UdIwQYMBaAFO2JGWY8H2k6neYYK7y6FiuHw2gqMA8GA1UdEwEB/wQFMAMBAf8wHwYDVR0RBBgwFoIUdmVyaWZpZXIuZXhhbXBsZS5jb20wBQYDK2VwA0EAxtwOfKAEF8yyeIMpkJBhbO7eRBF4/0fIPa+TYtAiGhe1nO3JJ6JwKcCdFO0axuKviSnWZuNEvr4wHgjYHm+yBA=="
}

fn verifier_mismatched_leaf_b64() -> &'static str {
    // Valid DER whose SAN is `other.example.com`, for DNS-mismatch tests.
    "MIIBqzCCAVGgAwIBAgIUUvhuNddp5AH05yEUItUHo6ZlSQQwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRb3RoZXIuZXhhbXBsZS5jb20wHhcNMjYxMjExMTczMTAxWhcNMzYxMjA4MTczMTAxWjAcMRowGAYDVQQDDBFvdGhlci5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDC+R69CwsSeYyysG+AZx9WZsLUlOHirGt5Rn+sLk/Wfl5NH4AT9eA7inc0g8pcT1qEfIhCgFSNi5TDwWK5kp16jcTBvMB0GA1UdDgQWBBTCJzMzmDyquUtIEZ/vPZACBEq+uTAfBgNVHSMEGDAWgBTCJzMzmDyquUtIEZ/vPZACBEq+uTAPBgNVHRMBAf8EBTADAQH/MBwGA1UdEQQVMBOCEW90aGVyLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIQD/qQQNuaPXNn+dKyqqHEy0sv2TxiJZAgswECR2dGmcxgIgHwz0Tu6ihV6FEsp99q9LhyRIpwEzP62YLvTbBAnidlQ="
}

fn verifier_test_x5c() -> Vec<String> {
    vec![
        verifier_test_leaf_b64().to_string(),
        verifier_test_ca_b64().to_string(),
    ]
}

fn verifier_enabled_config() -> QidConfig {
    use super::protocol::VcVerifierConfig;
    let mut config = minimal_config();
    config.realms.push(RealmConfig {
        client_callback_destinations: Default::default(),
        pairwise_subject_secret: None,
        pairwise_sector_memberships: Default::default(),
        id: "issuer".to_string(),
        issuer: "https://id.example.com/realms/issuer".to_string(),
        display_name: None,
        tenant_id: None,
        clients: Vec::new(),
        protocols: ProtocolConfig::default(),
        authentication: AuthenticationConfig::default(),
        sessions: SessionConfig::default(),
        pep_registrations: PepRegistrationsConfig::default(),
        policy: PolicyConfig::default(),
    });
    config.realms[1].protocols.vc.issuer_key_ref = Some("vc-issuer".to_string());
    config.realms[0].protocols.vc.verifier = VcVerifierConfig {
        enabled: true,
        client_id: Some("x509_san_dns:verifier.example.com".to_string()),
        verifier_key_ref: Some("vc-verifier".to_string()),
        x5c: verifier_test_x5c(),
        issuer_realm_id: Some("issuer".to_string()),
        vct: Some("https://id.example.com/vc/v1/types/qid_identity/v1".to_string()),
        requested_claims: vec!["email".to_string()],
        client_metadata: Some(serde_json::json!({
            "vp_formats_supported": {
                "dc+sd-jwt": {
                    "sd-jwt_alg_values": ["ES256"],
                    "kb-jwt_alg_values": ["ES256"],
                }
            }
        })),
        request_uri_base: Some("https://id.example.com/vc/v1/verifier/request".to_string()),
        response_uri: Some("https://verifier.example.com/direct_post".to_string()),
        session_ttl_seconds: Some(600),
        request_audience: Some("api://qid/vc-verifier-request".to_string()),
        max_presentation_bytes: Some(65_536),
        key_binding_max_age_seconds: Some(300),
        clock_skew_seconds: Some(60),
    };
    config.crypto.keyrings = vec![
        KeyringConfig {
            name: "oidc-primary".into(),
            realm_id: None,
            purposes: vec!["oidc_token".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
        KeyringConfig {
            name: "vc-verifier".into(),
            realm_id: Some("corp".into()),
            purposes: vec!["other:vc_verifier".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
        KeyringConfig {
            name: "vc-issuer".into(),
            realm_id: Some("issuer".into()),
            purposes: vec!["other:vc_issuer".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
    ];
    config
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

#[test]
fn http_public_base_preserves_vct_and_gates_verifier_and_keeps_vc_formats() {
    // VCT helper preserves scheme and port, trimming only trailing `/`.
    assert_eq!(
        super::protocol::oid4vci_dc_sd_jwt_vct("http://id.example.com:8080"),
        "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        super::protocol::oid4vci_dc_sd_jwt_vct("http://id.example.com:8080/"),
        "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        super::protocol::oid4vci_dc_sd_jwt_vct("https://id.example.com"),
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        super::protocol::oid4vci_dc_sd_jwt_vct("https://id.example.com/"),
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );
    assert!(super::protocol::oid4vci_dc_sd_jwt_base_is_https(
        "https://id.example.com"
    ));
    assert!(!super::protocol::oid4vci_dc_sd_jwt_base_is_https(
        "http://id.example.com:8080"
    ));

    // Plain configs without a verifier keep loading on an HTTP base: no
    // whole-config rejection and no loss of other VC behavior.
    let mut plain = minimal_config();
    plain.server.public_base_url = "http://id.example.com:8080".to_string();
    plain.validate().unwrap();

    // An enabled verifier requires an HTTPS public base before its VCT is
    // accepted, even when the VCT matches the HTTP-derived value.
    let mut verifier = verifier_enabled_config();
    verifier.server.public_base_url = "http://id.example.com:8080".to_string();
    verifier.realms[0].protocols.vc.verifier.vct = Some(super::protocol::oid4vci_dc_sd_jwt_vct(
        "http://id.example.com:8080",
    ));
    let err = verifier
        .validate()
        .expect_err("http base must fail verifier");
    assert!(
        err.to_string().contains("server.public_base_url"),
        "verifier failure must name public_base_url, got: {err}"
    );

    // HTTPS behavior is unchanged.
    let valid = verifier_enabled_config();
    valid.validate().unwrap();
}

#[test]
fn ciam_attestation_policy_is_exact_and_default_closed() {
    let mut config = minimal_config();
    assert_eq!(
        config.realms[0].protocols.ciam.attestation,
        AttestationPolicy::default()
    );
    for (field, names) in [
        ("trusted_admin_ids", vec!["admin", "admin"]),
        ("release_client_ids", vec!["client", "client"]),
        ("allowed_frameworks", vec![" "]),
        ("allowed_claims", vec!["time"]),
        ("allowed_claims", vec!["name "]),
    ] {
        config.realms[0].protocols.ciam.attestation =
            serde_json::from_value(serde_json::json!({(field): names})).unwrap();
        assert!(config.validate().unwrap_err().to_string().contains(field));
    }
}

#[test]
fn aauth_person_server_issuer_is_opt_in_and_origin_only() {
    let mut config = minimal_config();
    // Default absent disables the Person Server surface.
    assert!(
        config.realms[0]
            .protocols
            .aauth
            .person_server_issuer
            .is_none()
    );
    config.validate().unwrap();

    config.realms[0].protocols.aauth.person_server_issuer =
        Some("https://ps.example.com".to_string());
    config.validate().unwrap();

    for invalid in [
        "http://ps.example.com",
        "https://ps.example.com/realms/ps",
        "https://ps.example.com?query=1",
        "https://ps.example.com#frag",
        "https://user@ps.example.com",
        "https://ps.example.com:abc",
        "https://PS.example.com",
        "https://ps.example.com:443",
        "https://ps.example.com:8443",
        "https://ps.example.com/",
        "not-a-url",
        "https://",
    ] {
        config.realms[0].protocols.aauth.person_server_issuer = Some(invalid.to_string());
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("protocols.aauth.person_server_issuer"),
            "expected aauth origin error for {invalid}, got: {err}"
        );
    }
}

#[test]
fn aauth_person_server_issuer_rejects_duplicates() {
    let mut config = minimal_config();
    config.realms.push({
        let mut realm = config.realms[0].clone();
        realm.id = "second".to_string();
        realm.issuer = "https://id.example.com/realms/second".to_string();
        realm
    });
    // Single-realm issuer-route rule requires realm-scoped issuers; keep both
    // matching so the duplicate-PS-issuer check is the one under test.
    config.realms[0].protocols.aauth.person_server_issuer =
        Some("https://ps.example.com".to_string());
    config.realms[1].protocols.aauth.person_server_issuer =
        Some("https://ps.example.com".to_string());
    let err = config.validate().unwrap_err().to_string();
    assert!(
        err.contains("duplicate protocols.aauth.person_server_issuer"),
        "duplicate PS issuer must fail, got: {err}"
    );

    // The dedicated Person Server host must differ from the main public
    // host (server.public_base_url in minimal_config is id.example.com).
    config.realms[1].protocols.aauth.person_server_issuer =
        Some("https://id.example.com".to_string());
    let err = config.validate().unwrap_err().to_string();
    assert!(
        err.contains("server.public_base_url"),
        "PS issuer on the public host must fail, got: {err}"
    );

    // A different host is a different Person Server issuer.
    config.realms[1].protocols.aauth.person_server_issuer =
        Some("https://ps-second.example.com".to_string());
    config.validate().unwrap();
}

#[test]
fn aauth_subject_secret_file_defaults_absent_and_deserializes() {
    let config = minimal_config();
    assert!(
        config.realms[0]
            .protocols
            .aauth
            .subject_secret_file
            .is_none()
    );
    config.validate().unwrap();

    let parsed: ProtocolConfig = serde_json::from_value(serde_json::json!({
        "aauth": {
            "person_server_issuer": "https://ps.example.com",
            "subject_secret_file": "secrets/ps-subject.bin"
        }
    }))
    .unwrap();
    assert_eq!(
        parsed.aauth.subject_secret_file.as_deref(),
        Some("secrets/ps-subject.bin")
    );

    let bare: ProtocolConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert!(bare.aauth.subject_secret_file.is_none());
    assert!(bare.aauth.person_server_issuer.is_none());
}

#[test]
fn aauth_subject_secret_file_rejects_blank_and_issuerless_association() {
    let mut config = minimal_config();
    config.realms[0].protocols.aauth.person_server_issuer =
        Some("https://ps.example.com".to_string());
    config.realms[0].protocols.aauth.subject_secret_file = Some("   ".to_string());
    let err = config.validate().unwrap_err().to_string();
    assert!(
        err.contains("protocols.aauth.subject_secret_file"),
        "blank path must fail, got: {err}"
    );

    let mut config = minimal_config();
    config.realms[0].protocols.aauth.subject_secret_file =
        Some("secrets/ps-subject.bin".to_string());
    let err = config.validate().unwrap_err().to_string();
    assert!(
        err.contains("protocols.aauth.subject_secret_file") && err.contains("person_server_issuer"),
        "issuerless secret file must fail, got: {err}"
    );
}

#[test]
fn aauth_subject_secret_file_accepts_relative_parent_paths_without_reading() {
    let mut config = minimal_config();
    config.realms[0].protocols.aauth.person_server_issuer =
        Some("https://ps.example.com".to_string());
    config.realms[0].protocols.aauth.subject_secret_file =
        Some("../secrets/ps-subject.bin".to_string());
    // Validation never touches the filesystem: a missing file still passes.
    config.validate().unwrap();
    assert!(
        !std::path::Path::new("../secrets/ps-subject.bin").exists() || config.validate().is_ok()
    );
}
