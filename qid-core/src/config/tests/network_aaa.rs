use super::super::*;
use super::minimal_config;

fn eap_tls_network_config() -> serde_json::Value {
    serde_json::json!({
        "eap_tls": true,
        "eap_tls_certificate_path": "eap.pem",
        "eap_tls_private_key_path": "eap-key.pem",
        "eap_tls_client_ca_path": "eap-ca.pem",
        "eap_tls_client_crl_paths": ["eap.crl"],
        "eap_tls_server_ocsp_response_path": "eap.ocsp",
    })
}

#[test]
fn eap_tls_requires_its_own_material_in_any_profile() {
    let mut config = minimal_config();
    let mut material = eap_tls_network_config();
    material["radius_tls_certificate_path"] = "radsec.pem".into();
    material["radius_tls_private_key_path"] = "radsec-key.pem".into();
    material["radius_tls_client_ca_path"] = "radsec-ca.pem".into();
    config.realms[0].protocols.network_aaa =
        serde_json::from_value(material.clone()).expect("EAP-TLS configuration parses");
    config.validate().expect("all paths supplied");

    for (field, invalid) in [
        ("eap_tls_certificate_path", serde_json::Value::Null),
        ("eap_tls_private_key_path", serde_json::json!(" ")),
        ("eap_tls_client_ca_path", serde_json::Value::Null),
        ("eap_tls_client_crl_paths", serde_json::json!([])),
        (
            "eap_tls_client_crl_paths",
            serde_json::json!(["crl.der", "  "]),
        ),
        ("eap_tls_server_ocsp_response_path", serde_json::Value::Null),
    ] {
        let mut incomplete = material.clone();
        incomplete[field] = invalid;
        config.realms[0].protocols.network_aaa =
            serde_json::from_value(incomplete).expect("EAP-TLS configuration parses");
        let error = config.validate().expect_err("invalid path must fail");
        assert!(
            error
                .message()
                .contains(&format!("realm corp protocols.network_aaa.{field}")),
            "{error}"
        );
    }
}

#[test]
fn coa_tls_requires_radius_tls_but_not_udp_coa() {
    let mut config = minimal_config();
    let mut material = eap_tls_network_config();
    material["radius_tls_certificate_path"] = "radsec.pem".into();
    material["radius_tls_private_key_path"] = "radsec-key.pem".into();
    material["radius_tls_client_ca_path"] = "radsec-ca.pem".into();
    material["coa_tls"] = true.into();
    material["radius_tls"] = true.into();
    material["radius_tls_bind"] = "127.0.0.1:2083".into();
    material["radius_tls_client_fingerprints"] =
        serde_json::json!(["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]);
    material["coa"] = false.into();
    material["coa_bind"] = serde_json::Value::Null;
    config.realms[0].protocols.network_aaa =
        serde_json::from_value(material.clone()).expect("network_aaa parses");
    config
        .validate()
        .expect("coa_tls with radius_tls needs no UDP CoA bind");

    material["radius_tls"] = false.into();
    config.realms[0].protocols.network_aaa =
        serde_json::from_value(material).expect("network_aaa parses");
    let error = config
        .validate()
        .expect_err("coa_tls without radius_tls must fail");
    assert!(
        error
            .message()
            .contains("protocols.network_aaa.coa_tls requires radius_tls"),
        "{error}"
    );
}

#[test]
fn eap_tls_session_limits_default_when_omitted_or_partial() {
    let defaults = EapTlsSessionLimitsConfig {
        max_sessions: 256,
        session_ttl_seconds: 60,
        max_tls_input_bytes: 262_144,
        max_tls_output_bytes: 262_144,
    };
    let omitted: NetworkAaaProtocolConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(omitted.eap_tls_session_limits, defaults);

    let partial: NetworkAaaProtocolConfig =
        serde_json::from_str(r#"{"eap_tls_session_limits":{"max_sessions":23}}"#).unwrap();
    assert_eq!(
        partial.eap_tls_session_limits,
        EapTlsSessionLimitsConfig {
            max_sessions: 23,
            ..defaults
        }
    );
}

#[test]
fn eap_tls_session_limits_accept_valid_overrides() {
    let mut config = minimal_config();
    let mut network_aaa = eap_tls_network_config();
    network_aaa["eap_tls_session_limits"] = serde_json::json!({
        "max_sessions": 12,
        "session_ttl_seconds": 25,
        "max_tls_input_bytes": 65_536,
        "max_tls_output_bytes": 131_072,
    });
    config.realms[0].protocols.network_aaa = serde_json::from_value(network_aaa).unwrap();
    config.validate().expect("valid session limit overrides");
    assert_eq!(
        config.realms[0]
            .protocols
            .network_aaa
            .eap_tls_session_limits,
        EapTlsSessionLimitsConfig {
            max_sessions: 12,
            session_ttl_seconds: 25,
            max_tls_input_bytes: 65_536,
            max_tls_output_bytes: 131_072,
        }
    );
}

#[test]
fn enabled_eap_tls_rejects_zero_and_unrepresentable_session_limits() {
    let mut config = minimal_config();
    for (field, value) in [
        ("max_sessions", 0),
        ("session_ttl_seconds", 0),
        ("max_tls_input_bytes", 0),
        ("max_tls_output_bytes", 0),
        ("session_ttl_seconds", u64::MAX),
        ("max_tls_input_bytes", usize::MAX as u64),
        ("max_tls_output_bytes", usize::MAX as u64),
    ] {
        let mut network_aaa = eap_tls_network_config();
        network_aaa["eap_tls_session_limits"] = serde_json::json!({field: value});
        config.realms[0].protocols.network_aaa = serde_json::from_value(network_aaa).unwrap();
        let error = config
            .validate()
            .expect_err("invalid EAP-TLS session limit");
        assert!(
            error.message().contains(&format!(
                "realm corp protocols.network_aaa.eap_tls_session_limits.{field}"
            )),
            "{error}"
        );
    }
}

#[test]
fn eap_tls_session_limits_reject_unknown_fields() {
    let error = serde_json::from_str::<NetworkAaaProtocolConfig>(
        r#"{"eap_tls_session_limits":{"max_eap_frame_size":1200}}"#,
    )
    .expect_err("the RADIUS frame limit is not configurable");
    assert!(
        error
            .to_string()
            .contains("unknown field `max_eap_frame_size`")
    );
}

#[test]
fn capport_can_be_enabled_without_radius_or_eap_tls_in_oidc_profile() {
    let mut config = minimal_config();
    let network_aaa = &mut config.realms[0].protocols.network_aaa;
    network_aaa.capport = true;
    assert!(!network_aaa.radius);
    assert!(!network_aaa.radius_tls);
    assert!(!network_aaa.eap);
    assert!(!network_aaa.eap_tls);
    config
        .validate()
        .expect("CAPPORT HTTP routes do not require RADIUS or EAP-TLS material");

    config.realms[0].protocols.network_aaa = serde_json::from_value(serde_json::json!({
        "capport": true,
        "eap_tls_session_limits": {
            "max_sessions": 0,
            "session_ttl_seconds": u64::MAX,
            "max_tls_input_bytes": 0,
            "max_tls_output_bytes": 0,
        },
    }))
    .expect("disabled EAP-TLS limits parse");
    config
        .validate()
        .expect("CAPPORT in an OIDC realm does not validate disabled EAP-TLS limits");
}

#[test]
fn accounting_sink_defaults_when_omitted() {
    let parsed: Result<NetworkAaaProtocolConfig, _> = serde_json::from_str("{}");
    assert!(parsed.is_ok(), "{parsed:?}");
    if let Ok(omitted) = parsed {
        assert_eq!(omitted.accounting_sink_queue_capacity, 1024);
        assert_eq!(omitted.accounting_sink_record_timeout_seconds, 5);
        assert_eq!(
            NetworkAaaProtocolConfig::default().accounting_sink_queue_capacity,
            1024
        );
        assert_eq!(
            NetworkAaaProtocolConfig::default().accounting_sink_record_timeout_seconds,
            5
        );
    }
}

#[test]
fn accounting_sink_accepts_positive_overrides() {
    let parsed: Result<NetworkAaaProtocolConfig, _> = serde_json::from_str(
        r#"{"accounting_sink_queue_capacity":2048,"accounting_sink_record_timeout_seconds":10}"#,
    );
    assert!(parsed.is_ok(), "{parsed:?}");
    if let Ok(configured) = parsed {
        assert_eq!(configured.accounting_sink_queue_capacity, 2048);
        assert_eq!(configured.accounting_sink_record_timeout_seconds, 10);
    }
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .network_aaa
        .accounting_sink_queue_capacity = 2048;
    config.realms[0]
        .protocols
        .network_aaa
        .accounting_sink_record_timeout_seconds = 10;
    assert!(config.validate().is_ok(), "{:?}", config.validate().err());
}

#[test]
fn accounting_sink_queue_capacity_is_positive_only() {
    let mut config = minimal_config();
    // Any positive value is deployment policy: the queue allocates only
    // for jobs actually enqueued, so the largest representable capacity
    // is accepted exactly (no channel-construction ceiling).
    config.realms[0]
        .protocols
        .network_aaa
        .accounting_sink_queue_capacity = usize::MAX as u64;
    assert!(config.validate().is_ok());

    config.realms[0]
        .protocols
        .network_aaa
        .accounting_sink_queue_capacity = 0;
    let result = config.validate();
    assert!(result.is_err(), "zero queue capacity must fail validation");
    if let Err(error) = result {
        assert!(
            error.message().contains("accounting_sink_queue_capacity"),
            "{error}"
        );
    }
}

#[test]
fn tacacs_single_connect_idle_timeout_is_positive_only() {
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .network_aaa
        .tacacs_plus_single_connect_idle_timeout_seconds = 86401;
    assert!(config.validate().is_ok());

    config.realms[0]
        .protocols
        .network_aaa
        .tacacs_plus_single_connect_idle_timeout_seconds = 0;
    let result = config.validate();
    assert!(result.is_err(), "zero idle timeout must fail validation");
    if let Err(error) = result {
        assert!(
            error
                .message()
                .contains("tacacs_plus_single_connect_idle_timeout_seconds"),
            "{error}"
        );
    }
}

#[test]
fn accounting_sink_rejects_zero_queue_capacity() {
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .network_aaa
        .accounting_sink_queue_capacity = 0;
    let result = config.validate();
    assert!(result.is_err(), "zero queue capacity must fail validation");
    if let Err(error) = result {
        assert!(
            error.message().contains("accounting_sink_queue_capacity"),
            "{error}"
        );
    }
}

#[test]
fn accounting_sink_rejects_zero_record_timeout() {
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .network_aaa
        .accounting_sink_record_timeout_seconds = 0;
    let result = config.validate();
    assert!(result.is_err(), "zero record timeout must fail validation");
    if let Err(error) = result {
        assert!(
            error
                .message()
                .contains("accounting_sink_record_timeout_seconds"),
            "{error}"
        );
    }
}

#[test]
fn radius_udp_duplicate_cache_defaults_when_omitted_or_partial() {
    for (settings, max_entries) in [
        ("{}", 256),
        (r#"{"radius_udp_duplicate_cache":{"max_entries":12}}"#, 12),
    ] {
        let aaa: NetworkAaaProtocolConfig = serde_json::from_str(settings).unwrap();
        assert_eq!(
            aaa.radius_udp_duplicate_cache,
            RadiusUdpDuplicateCacheConfig {
                max_entries,
                ttl_seconds: 5
            }
        );
    }
}

#[test]
fn radius_udp_duplicate_cache_validates_only_when_udp_is_enabled() {
    let mut config = minimal_config();
    for (field, value) in [
        ("max_entries", 0),
        ("ttl_seconds", 0),
        ("ttl_seconds", u64::MAX),
    ] {
        config.realms[0].protocols.network_aaa = serde_json::from_value(serde_json::json!({
            "radius_tls": true,
            "radius_tls_client_fingerprints": ["ab".repeat(32)],
            "radius_udp_duplicate_cache": {field: value},
        }))
        .unwrap();
        config.validate().unwrap();
        config.realms[0].protocols.network_aaa.radius = true;
        let error = config.validate().unwrap_err().message();
        assert!(
            error.contains(&format!(
                "realm corp protocols.network_aaa.radius_udp_duplicate_cache.{field}"
            )),
            "{error}"
        );
    }
}

#[test]
fn network_aaa_profile_requires_only_enabled_authentication_transports() {
    let both: QidConfig = Figment::from(Yaml::string(include_str!(
        "../../../../config/usecases/09-network-access/radius-eap-tls.yaml"
    )))
    .extract()
    .unwrap();
    both.validate().unwrap();

    let mut radsec_only = both.clone();
    let aaa = &mut radsec_only.realms[0].protocols.network_aaa;
    aaa.radius = false;
    aaa.radius_authentication_bind = None;
    radsec_only.validate().unwrap();
    radsec_only.realms[0].protocols.network_aaa.radius_tls_bind = None;
    assert!(
        radsec_only
            .validate()
            .unwrap_err()
            .message()
            .contains("radius_tls_bind")
    );

    let mut coa_opt_in = both.clone();
    let aaa = &mut coa_opt_in.realms[0].protocols.network_aaa;
    aaa.coa = true;
    aaa.coa_bind = None;
    assert!(
        coa_opt_in
            .validate()
            .unwrap_err()
            .message()
            .contains("coa_bind")
    );

    let mut udp_only = both;
    let aaa = &mut udp_only.realms[0].protocols.network_aaa;
    aaa.radius_tls = false;
    aaa.radius_tls_bind = None;
    aaa.radius_tls_certificate_path = None;
    aaa.radius_tls_private_key_path = None;
    aaa.radius_tls_client_ca_path = None;
    aaa.radius_tls_client_fingerprints.clear();
    udp_only.validate().unwrap();
    udp_only.realms[0]
        .protocols
        .network_aaa
        .radius_authentication_bind = None;
    assert!(
        udp_only
            .validate()
            .unwrap_err()
            .message()
            .contains("radius_authentication_bind")
    );
    udp_only.realms[0].protocols.network_aaa.radius = false;
    assert!(
        udp_only
            .validate()
            .unwrap_err()
            .message()
            .contains("requires at least one RADIUS authentication transport")
    );
}

#[test]
fn network_aaa_profile_still_requires_eap_tls() {
    let mut config = minimal_config();
    config.profile = DeploymentProfile::NetworkAaa;
    let network_aaa = &mut config.realms[0].protocols.network_aaa;
    network_aaa.radius_tls = true;
    network_aaa.radius_tls_client_fingerprints = vec!["ab".repeat(32)];
    network_aaa.eap = true;
    network_aaa.capport = true;
    let error = config
        .validate()
        .expect_err("network-aaa must still require its EAP-TLS capability");
    assert!(
        error
            .message()
            .contains("profile network-aaa requires EAP-TLS"),
        "{error}"
    );
}

#[test]
fn eap_tls_allows_only_explicitly_relaxed_revocation_and_stapling_modes() {
    let mut config = minimal_config();
    config.realms[0].protocols.network_aaa = serde_json::from_value(serde_json::json!({
        "eap_tls": true,
        "eap_tls_certificate_path": "eap.pem",
        "eap_tls_private_key_path": "eap-key.pem",
        "eap_tls_client_ca_path": "eap-ca.pem",
        "eap_tls_client_revocation_mode": "disabled",
        "eap_tls_server_ocsp_mode": "optional"
    }))
    .expect("explicit relaxed policy parses");
    config
        .validate()
        .expect("explicit policy permits omitting CRL and OCSP paths");
    let material = config.realms[0]
        .protocols
        .network_aaa
        .eap_tls_material("corp")
        .expect("policy validates")
        .expect("EAP-TLS material is enabled");
    assert_eq!(
        material.client_revocation_mode,
        EapTlsClientRevocationMode::Disabled
    );
    assert!(material.client_crls.is_empty());
    assert_eq!(material.server_ocsp_response, None);

    let strict = NetworkAaaProtocolConfig::default();
    assert_eq!(
        strict.eap_tls_client_revocation_mode,
        EapTlsClientRevocationMode::RequireCrl
    );
    assert_eq!(
        strict.eap_tls_server_ocsp_mode,
        EapTlsServerOcspMode::Required
    );

    config.realms[0]
        .protocols
        .network_aaa
        .eap_tls_client_crl_paths = vec!["unused.crl".into()];
    assert!(
        config
            .validate()
            .expect_err("disabled revocation must not silently ignore CRLs")
            .message()
            .contains("must be empty when client revocation mode is disabled")
    );
}

#[test]
fn radsec_client_fingerprints_validate_per_realm() {
    let mut config = minimal_config();
    let field = "radius_tls_client_fingerprints";
    let fingerprint = "ab".repeat(32);
    for (pins, reason) in [
        (serde_json::Value::Null, "must not be empty"),
        (serde_json::json!([]), "must not be empty"),
        (serde_json::json!(["ab"]), "exactly 64 hex digits"),
        (
            serde_json::json!(["G0".repeat(32)]),
            "exactly 64 hex digits",
        ),
        (
            serde_json::json!([fingerprint, fingerprint.to_ascii_uppercase()]),
            "duplicate fingerprint",
        ),
    ] {
        let mut aaa = serde_json::json!({"radius_tls": true});
        if !pins.is_null() {
            aaa[field] = pins;
        }
        config.realms[0].protocols.network_aaa = serde_json::from_value(aaa).unwrap();
        let error = config.validate().unwrap_err().message();
        assert!(error.contains(field) && error.contains(reason), "{error}");
    }
    config.realms[0]
        .protocols
        .network_aaa
        .radius_tls_client_fingerprints = vec![fingerprint.to_ascii_uppercase()];
    config.validate().unwrap();
    assert_eq!(
        config.realms[0]
            .protocols
            .network_aaa
            .radius_tls_client_pins("corp")
            .unwrap(),
        [fingerprint].into(),
    );
}

#[test]
fn radsec_tls_profile_defaults_to_rfc6614_and_requires_tls_for_opt_in() {
    let mut config = minimal_config();
    for (aaa, profile) in [
        (serde_json::json!({}), RadiusTlsProfile::Rfc6614),
        (
            serde_json::json!({"radius_tls_profile": "rfc6614"}),
            RadiusTlsProfile::Rfc6614,
        ),
        (
            serde_json::json!({
                "radius_tls": true,
                "radius_tls_client_fingerprints": ["ab".repeat(32)],
                "radius_tls_profile": "radius_v11",
            }),
            RadiusTlsProfile::RadiusV11,
        ),
    ] {
        config.realms[0].protocols.network_aaa = serde_json::from_value(aaa).unwrap();
        assert_eq!(
            config.realms[0].protocols.network_aaa.radius_tls_profile,
            profile
        );
        config.validate().unwrap();
    }
    config.realms[0].protocols.network_aaa =
        serde_json::from_value(serde_json::json!({"radius_tls_profile": "radius_v11"})).unwrap();
    let error = config.validate().unwrap_err().message();
    assert!(
        error.contains("realm corp protocols.network_aaa.radius_tls_profile requires radius_tls"),
        "{error}"
    );
    assert!(
        serde_json::from_value::<NetworkAaaProtocolConfig>(serde_json::json!({
            "radius_tls_profile": "unknown"
        }))
        .is_err()
    );
}

#[test]
fn radsec_connection_limits_validate_when_enabled() {
    let mut config = minimal_config();
    let aaa = serde_json::json!({
        "radius_tls": true,
        "radius_tls_client_fingerprints": ["ab".repeat(32)],
        "radius_tls_connection_limits": {},
    });
    config.realms[0].protocols.network_aaa = serde_json::from_value(aaa.clone()).unwrap();
    config.validate().unwrap();
    assert_eq!(
        config.realms[0]
            .protocols
            .network_aaa
            .radius_tls_connection_limits,
        RadiusTlsConnectionLimitsConfig {
            max_connections: 128,
            handshake_timeout_seconds: 10,
            idle_timeout_seconds: 300,
            frame_timeout_seconds: 30,
            write_timeout_seconds: 30,
        },
    );

    for (field, values) in [
        ("max_connections", &[0][..]),
        ("handshake_timeout_seconds", &[0, u64::MAX][..]),
        ("idle_timeout_seconds", &[0, u64::MAX][..]),
        ("frame_timeout_seconds", &[0, u64::MAX][..]),
        ("write_timeout_seconds", &[0, u64::MAX][..]),
    ] {
        for &value in values {
            let mut aaa = aaa.clone();
            aaa["radius_tls_connection_limits"][field] = serde_json::json!(value);
            config.realms[0].protocols.network_aaa = serde_json::from_value(aaa).unwrap();
            let error = config.validate().unwrap_err().message();
            assert!(
                error.contains(&format!("radius_tls_connection_limits.{field}")),
                "{error}"
            );
        }
    }
}

#[test]
fn eap_tls_user_mappings_validate_per_realm() {
    let mut config = minimal_config();
    let fingerprint = "ab".repeat(32);
    let mapping = EapTlsUserMappingConfig {
        sha256_fingerprint: fingerprint.clone(),
        user_id: "existing-user-id".into(),
    };
    config.realms[0].protocols.network_aaa = serde_json::from_value(serde_json::json!({
        "eap_tls_user_mappings": [{"sha256_fingerprint": fingerprint, "user_id": mapping.user_id}]
    }))
    .expect("mapping configuration parses");

    // Uniqueness is local to the realm, not deployment-wide.
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://id.example.com/realms/other".into();
    config.realms.push(other);
    config.validate().expect("valid per-realm mappings");

    for (candidate, user_id, reason) in [
        ("a".repeat(63), "id", "exactly 64 hex digits"),
        ("g".repeat(64), "id", "exactly 64 hex digits"),
        (format!(" {fingerprint}"), "id", "exactly 64 hex digits"),
        ("ab:".repeat(32), "id", "exactly 64 hex digits"),
        ("cd".repeat(32), " ", "user_id must not be blank"),
        (
            fingerprint.clone(),
            "different-id",
            "duplicate sha256_fingerprint",
        ),
        (
            fingerprint.to_ascii_uppercase(),
            "different-id",
            "duplicate sha256_fingerprint",
        ),
    ] {
        config.realms[0].protocols.network_aaa.eap_tls_user_mappings = vec![
            mapping.clone(),
            EapTlsUserMappingConfig {
                sha256_fingerprint: candidate,
                user_id: user_id.into(),
            },
        ];
        let error = config
            .validate()
            .expect_err("invalid mapping must be rejected");
        assert!(
            error
                .message()
                .contains("realm corp protocols.network_aaa.eap_tls_user_mappings[1]")
        );
        assert!(error.message().contains(reason), "{error}");
    }
}
