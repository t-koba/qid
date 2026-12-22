use super::super::*;

#[test]
fn config_rejects_multiple_enforcing_policy_bundles() {
    let mut config = minimal_config();
    config.realms[0].policy.bundles = vec![
        PolicyBundleConfig {
            name: "enforced".into(),
            source: "file://policies/enforced.json".into(),
            mode: "enforce".into(),
        },
        PolicyBundleConfig {
            name: "observed".into(),
            source: "file://policies/observed.json".into(),
            mode: "monitor".into(),
        },
    ];
    config
        .validate()
        .expect("one enforcing bundle and a non-enforcing bundle are unambiguous");

    config.realms[0].policy.bundles[1].mode = "enforce".into();
    assert!(matches!(
        config.validate(),
        Err(QidError::Config { message })
            if message.contains("corp") && message.contains("multiple enforcing policy bundles")
    ));
}

#[test]
fn workload_lifetime_defaults_and_partial_overrides() {
    let defaults = WorkloadProtocolConfig::default();
    assert_eq!(
        serde_json::from_str::<WorkloadProtocolConfig>("{}").unwrap(),
        defaults
    );
    assert_eq!(
        (
            defaults.jwt_svid_default_ttl_seconds,
            defaults.jwt_svid_min_ttl_seconds,
            defaults.jwt_svid_max_ttl_seconds
        ),
        (3600, 0, 86_400)
    );
    assert_eq!(
        (
            defaults.x509_default_ttl_seconds,
            defaults.x509_min_ttl_seconds,
            defaults.x509_max_ttl_seconds
        ),
        (3600, 60, 3600)
    );
    for (field, value) in [
        ("jwt_svid_default_ttl_seconds", 7200),
        ("jwt_svid_min_ttl_seconds", 1),
        ("jwt_svid_max_ttl_seconds", u64::MAX),
        ("x509_default_ttl_seconds", 120),
        ("x509_min_ttl_seconds", 1),
        ("x509_max_ttl_seconds", 86_401),
    ] {
        let mut config = minimal_config();
        let policy: WorkloadProtocolConfig =
            serde_json::from_value(serde_json::json!({field: value})).unwrap();
        let mut expected = defaults.clone();
        match field {
            "jwt_svid_default_ttl_seconds" => expected.jwt_svid_default_ttl_seconds = value,
            "jwt_svid_min_ttl_seconds" => expected.jwt_svid_min_ttl_seconds = value,
            "jwt_svid_max_ttl_seconds" => expected.jwt_svid_max_ttl_seconds = value,
            "x509_default_ttl_seconds" => expected.x509_default_ttl_seconds = value,
            "x509_min_ttl_seconds" => expected.x509_min_ttl_seconds = value,
            _ => expected.x509_max_ttl_seconds = value,
        }
        assert_eq!(policy, expected);
        config.realms[0].protocols.workload = policy;
        config.validate().unwrap();
    }
}

#[test]
fn workload_lifetime_invalid_bounds_rejected_at_config_validation() {
    for kind in ["jwt_svid", "x509"] {
        for (default, min, max) in [(0, 0, 1), (10, 11, 20), (10, 1, 9), (10, 20, 1), (1, 0, 0)] {
            let mut config = minimal_config();
            config.realms[0].protocols.workload = serde_json::from_value(serde_json::json!({
                format!("{kind}_default_ttl_seconds"): default,
                format!("{kind}_min_ttl_seconds"): min,
                format!("{kind}_max_ttl_seconds"): max,
            }))
            .unwrap();
            assert!(
                matches!(config.validate(), Err(QidError::Config { message }) if message.contains(kind) && message.contains("corp"))
            );
        }
    }
    let mut config = minimal_config();
    config.realms[0].protocols.workload.x509_min_ttl_seconds = 0;
    assert!(config.validate().is_err());
    config.realms[0].protocols.workload.x509_min_ttl_seconds = 60;
    config.realms[0].protocols.workload.x509_max_ttl_seconds = 86_401;
    config.validate().unwrap();
    config.realms[0].protocols.workload.x509_max_ttl_seconds = 86_400;
    config.validate().unwrap();
    config.realms[0].protocols.workload.x509_min_ttl_seconds = 3600;
    config.realms[0].protocols.workload.jwt_svid_min_ttl_seconds = 3600;
    config.realms[0].protocols.workload.jwt_svid_max_ttl_seconds = 3600;
    config.validate().unwrap();
}

#[test]
fn workload_est_is_opt_in_and_requires_existing_capabilities() {
    let defaults: WorkloadProtocolConfig = serde_json::from_str("{}").unwrap();
    assert!(!defaults.est);
    assert!(!ProtocolConfig::default().workload.est);
    let enabled: WorkloadProtocolConfig = serde_json::from_value(serde_json::json!({
        "est": true, "jwt_svid": true, "x509_svid": true, "workload_ca_key_ref": "ca"
    }))
    .unwrap();
    assert!(enabled.est);
    enabled.validate("test").unwrap();
    for missing in ["jwt", "x509", "ca", "blank"] {
        let mut invalid = enabled.clone();
        match missing {
            "jwt" => invalid.jwt_svid = false,
            "x509" => invalid.x509_svid = false,
            "ca" => invalid.workload_ca_key_ref = None,
            _ => invalid.workload_ca_key_ref = Some(" ".into()),
        }
        assert!(invalid.validate("test").is_err());
    }
    assert!(serde_json::from_str::<WorkloadProtocolConfig>(r#"{"est":"true"}"#).is_err());
}

#[test]
fn callback_destinations_are_validated_when_loading_config() {
    let path = temp_config_path("callbacks.yaml");
    let base = "server:\n  listen: '127.0.0.1:8443'\n  public_base_url: 'https://id.example.com'\nrealms:\n  - id: corp\n    issuer: 'https://id.example.com'\n";
    std::fs::write(&path, base).unwrap();
    let config = QidConfig::from_file(path.to_str().unwrap()).unwrap();
    assert!(
        config.realms[0]
            .client_callback_destinations
            .backchannel_logout
            .authorize("https://id.example.com")
            .is_err()
    );
    for policy in [
        "      unknown: {}\n",
        "      backchannel_logout:\n        unknown: []\n",
        "      backchannel_logout:\n        allowed_origins: ['https://example.com/path']\n",
        "      ciba_notification:\n        allowed_origins: ['https://*.example.com']\n",
    ] {
        std::fs::write(
            &path,
            format!("{base}    client_callback_destinations:\n{policy}"),
        )
        .unwrap();
        assert!(matches!(
            QidConfig::from_file(path.to_str().unwrap()),
            Err(QidError::Config { .. })
        ));
    }
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn pep_registration_auth_and_assertion_ttls_must_be_positive() {
    fn registration() -> PepRegistrationConfig {
        PepRegistrationConfig {
            name: "egress-main".to_string(),
            audience: Some("urn:qid:pep:qpx:corp/egress-main".to_string()),
            capabilities: Vec::new(),
            assertion: ProxyAssertionConfig::default(),
            decision: PepDecisionConfig::default(),
            auth: PepRegistrationAuthConfig::default(),
        }
    }
    let mut config = minimal_config();
    config.realms[0].pep_registrations.registrations = vec![registration()];
    config.validate().expect("defaults are valid");
    // Zero clock skew stays allowed: it means strict, no future tolerance.
    config.realms[0].pep_registrations.registrations[0]
        .auth
        .clock_skew_seconds = 0;
    config
        .validate()
        .expect("zero clock skew is strict, not an error");

    let mut config = minimal_config();
    config.realms[0].pep_registrations.registrations = vec![registration()];
    config.realms[0].pep_registrations.registrations[0]
        .auth
        .token_max_age_seconds = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("auth.token_max_age_seconds"),
        "{}",
        err.message()
    );

    let mut config = minimal_config();
    config.realms[0].pep_registrations.registrations = vec![registration()];
    config.realms[0].pep_registrations.registrations[0]
        .assertion
        .ttl_seconds = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("assertion ttl_seconds"),
        "{}",
        err.message()
    );

    // Above any former ceiling is operator policy, not a product limit.
    let mut config = minimal_config();
    config.realms[0].pep_registrations.registrations = vec![registration()];
    config.realms[0].pep_registrations.registrations[0]
        .assertion
        .ttl_seconds = 301;
    config
        .validate()
        .expect("ttl above the former ceiling is valid");
}
