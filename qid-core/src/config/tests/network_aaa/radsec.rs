use super::*;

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
