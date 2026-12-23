use super::*;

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
