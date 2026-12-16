use super::super::*;
use super::federation_inbound::config_with_provider_kind;
use super::{minimal_config, temp_config_path, test_server_config};

#[test]
fn config_loader_merges_includes_before_parent_and_later_config_overrides() {
    let base = temp_config_path("base.yaml");
    let overlay = base.with_file_name("overlay.yaml");
    let second = base.with_file_name("second.yaml");
    std::fs::write(
        &base,
        r#"
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
"#,
    )
    .expect("write base config");
    std::fs::write(
        &overlay,
        r#"
include:
  - base.yaml
server:
  listen: "127.0.0.1:9443"
"#,
    )
    .expect("write overlay config");
    std::fs::write(
        &second,
        r#"
server:
  listen: "127.0.0.1:10443"
"#,
    )
    .expect("write second config");

    let config = QidConfig::from_files([overlay, second]).expect("merged config");

    assert_eq!(config.server.listen, "127.0.0.1:10443");
    assert_eq!(config.realms[0].id, "corp");
}

#[test]
fn config_loader_rejects_include_cycles() {
    let first = temp_config_path("first.yaml");
    let second = first.with_file_name("second.yaml");
    std::fs::write(
        &first,
        r#"
include:
  - second.yaml
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
"#,
    )
    .expect("write first config");
    std::fs::write(
        &second,
        r#"
include:
  - first.yaml
"#,
    )
    .expect("write second config");

    let err = QidConfig::from_file(first.to_str().expect("temp path utf-8")).unwrap_err();

    assert!(err.message().contains("include cycle"));
}

#[test]
fn test_minimal_config_validation() {
    let config = QidConfig {
        include: Vec::new(),
        profile: DeploymentProfile::Oidc,
        server: test_server_config(),
        admin: AdminConfig::default(),
        storage: StorageConfig::default(),
        crypto: CryptoConfig::default(),
        realms: vec![RealmConfig {
            client_callback_destinations: Default::default(),
            pairwise_subject_secret: None,
            pairwise_sector_memberships: Default::default(),

            id: "corp".to_string(),
            issuer: "https://id.example.com/realms/corp".to_string(),
            display_name: None,
            tenant_id: None,
            clients: Vec::new(),
            protocols: ProtocolConfig::default(),
            authentication: AuthenticationConfig::default(),
            sessions: SessionConfig::default(),
            pep_registrations: PepRegistrationsConfig::default(),
            policy: PolicyConfig::default(),
        }],
        observability: ObservabilityConfig::default(),
        iga: Default::default(),
        ops: OpsConfig::default(),
    };
    assert!(config.validate().is_ok());
}

#[test]
fn server_cors_rejects_wildcard_credentials_and_non_origins() {
    let mut config = minimal_config();
    config.server.cors.allowed_origins = vec!["*".to_string()];
    config.server.cors.allow_credentials = true;
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("wildcard origin"));

    let mut config = minimal_config();
    config.server.cors.allowed_origins = vec!["https://app.example.com/callback".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("path"));
}

#[test]
fn server_max_dcr_request_bytes_defaults_and_rejects_zero() {
    assert_eq!(DEFAULT_MAX_DCR_REQUEST_BYTES, 2 * 1024 * 1024);
    let config = minimal_config();
    assert_eq!(
        config.server.max_dcr_request_bytes,
        DEFAULT_MAX_DCR_REQUEST_BYTES
    );
    assert!(config.validate().is_ok());

    let mut config = minimal_config();
    config.server.max_dcr_request_bytes = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("server.max_dcr_request_bytes must be positive"),
        "{err}"
    );
}

#[test]
fn server_dcr_registration_access_token_ttl_defaults_and_rejects_zero() {
    assert_eq!(DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS, 3600);
    let config = minimal_config();
    assert_eq!(
        config.server.dcr_registration_access_token_ttl_seconds,
        DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS
    );
    assert!(config.validate().is_ok());

    let mut config = minimal_config();
    config.server.dcr_registration_access_token_ttl_seconds = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("server.dcr_registration_access_token_ttl_seconds must be positive"),
        "{err}"
    );

    let mut config = minimal_config();
    config.server.dcr_registration_access_token_ttl_seconds = usize::MAX as u64;
    assert!(config.validate().is_ok());

    if (usize::MAX as u64) < u64::MAX {
        let mut config = minimal_config();
        config.server.dcr_registration_access_token_ttl_seconds =
            (usize::MAX as u64).saturating_add(1);
        let err = config.validate().unwrap_err();
        assert!(
            err.message().contains(
                "server.dcr_registration_access_token_ttl_seconds must fit the expiry claim representation (usize)"
            ),
            "{err}"
        );
    }
}

#[test]
fn http_message_signature_keys_require_one_supported_key() {
    let secret = "s".repeat(32);
    let ed = r#"{"kty":"OKP","crv":"Ed25519","x":"coordinate"}"#;
    for (fields, valid) in [
        (String::new(), false),
        (format!("shared_secret: {secret}"), true),
        ("shared_secret: short".into(), false),
        (format!("public_key_jwk: '{ed}'"), true),
        (
            format!("shared_secret: {secret}\n    public_key_jwk: '{ed}'"),
            false,
        ),
        (
            r#"public_key_jwk: '{"kty":"RSA","crv":"Ed25519","x":"x"}'"#.into(),
            false,
        ),
        (
            r#"public_key_jwk: '{"kty":"OKP","crv":"Ed25519"}'"#.into(),
            false,
        ),
        (
            r#"public_key_jwk: '{"kty":"EC","crv":"P-256","x":"x"}'"#.into(),
            false,
        ),
        (
            r#"public_key_jwk: '{"kty":"EC","crv":"P-256","x":"x","y":"y"}'"#.into(),
            true,
        ),
    ] {
        let yaml = format!("enabled: true\nkeys:\n  - key_id: signer\n    {fields}");
        let config: HttpMessageSignaturesConfig =
            Figment::new().merge(Yaml::string(&yaml)).extract().unwrap();
        if valid {
            config.validate().unwrap();
        } else {
            assert!(
                config
                    .validate()
                    .unwrap_err()
                    .message()
                    .contains("server.http_message_signatures.keys")
            );
        }
    }
}

#[test]
fn server_max_dcr_limit_above_content_digest_cap_rejected_with_digest() {
    assert_eq!(CONTENT_DIGEST_MAX_BODY_BYTES, 16 * 1024 * 1024);
    let mut config = minimal_config();
    config.server.http_message_signatures.enabled = true;
    config.server.http_message_signatures.shared_secret =
        Some("01234567890123456789012345678901".to_string());
    config.server.http_message_signatures.require_content_digest = true;
    config.server.max_dcr_request_bytes = CONTENT_DIGEST_MAX_BODY_BYTES;
    assert!(config.validate().is_ok(), "{:?}", config.validate().err());

    config.server.max_dcr_request_bytes = CONTENT_DIGEST_MAX_BODY_BYTES + 1;
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("content-digest buffering limit"),
        "{err}"
    );

    // Without digest verification the configured limit stands on its own.
    config.server.http_message_signatures.require_content_digest = false;
    assert!(config.validate().is_ok(), "{:?}", config.validate().err());

    // With signatures disabled the digest verifier never buffers a body, so
    // the flag alone must not reject the configuration.
    config.server.http_message_signatures.enabled = false;
    config.server.http_message_signatures.require_content_digest = true;
    assert!(config.validate().is_ok(), "{:?}", config.validate().err());
}

#[test]
fn rust_defaults_match_serde_defaults_for_nested_config() {
    assert_eq!(
        serde_json::from_value::<CorsConfig>(serde_json::json!({})).unwrap(),
        CorsConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<PrimaryStorageConfig>(serde_json::json!({})).unwrap(),
        PrimaryStorageConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<FileStorageConfig>(serde_json::json!({})).unwrap(),
        FileStorageConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<ScimProtocolConfig>(serde_json::json!({})).unwrap(),
        ScimProtocolConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<PasskeyConfig>(serde_json::json!({})).unwrap(),
        PasskeyConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<PasswordConfig>(serde_json::json!({})).unwrap(),
        PasswordConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<TotpConfig>(serde_json::json!({})).unwrap(),
        TotpConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<BrowserSessionConfig>(serde_json::json!({})).unwrap(),
        BrowserSessionConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<RefreshTokenConfig>(serde_json::json!({})).unwrap(),
        RefreshTokenConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<ProxyAssertionConfig>(serde_json::json!({})).unwrap(),
        ProxyAssertionConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<PepDecisionConfig>(serde_json::json!({})).unwrap(),
        PepDecisionConfig::default()
    );
    let decision: PepDecisionConfig =
        serde_json::from_value(serde_json::json!({ "fail_policy": "deny" })).unwrap();
    assert_eq!(decision.fail_policy, "deny");
    let decision: PepDecisionConfig =
        serde_json::from_value(serde_json::json!({ "fail_policy": "allow" })).unwrap();
    assert_eq!(decision.fail_policy, "allow");
    assert_eq!(
        serde_json::from_value::<PepDecisionCacheConfig>(serde_json::json!({})).unwrap(),
        PepDecisionCacheConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<PolicyConfig>(serde_json::json!({})).unwrap(),
        PolicyConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<LogConfig>(serde_json::json!({})).unwrap(),
        LogConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<MetricsConfig>(serde_json::json!({})).unwrap(),
        MetricsConfig::default()
    );
    assert_eq!(PrimaryStorageConfig::default().r#type, "sqlite");
    assert_eq!(ScimProtocolConfig::default().base_path, "/scim/v2");
    assert!(
        ScimProtocolConfig::default()
            .event_callback_allowed_hosts
            .is_empty()
    );
    assert_eq!(MetricsConfig::default().listen, "127.0.0.1:9464");
}

#[test]
fn file_storage_flush_mode_is_validated() {
    let mut config = minimal_config();
    config.storage.file.flush_mode = "interval_ms(250)".to_string();
    config.validate().unwrap();
    assert_eq!(config.storage.file.flush_interval_ms().unwrap(), Some(250));

    config.storage.file.flush_mode = "interval_ms(0)".to_string();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("greater than zero"));
}

#[test]
fn test_duplicate_realm_rejected() {
    let config = QidConfig {
        include: Vec::new(),
        profile: DeploymentProfile::Oidc,
        server: test_server_config(),
        admin: AdminConfig::default(),
        storage: StorageConfig::default(),
        crypto: CryptoConfig::default(),
        realms: vec![
            RealmConfig {
                client_callback_destinations: Default::default(),
                pairwise_subject_secret: None,
                pairwise_sector_memberships: Default::default(),

                id: "corp".to_string(),
                issuer: "https://id.example.com/realms/corp".to_string(),
                display_name: None,
                tenant_id: None,
                clients: Vec::new(),
                protocols: ProtocolConfig::default(),
                authentication: AuthenticationConfig::default(),
                sessions: SessionConfig::default(),
                pep_registrations: PepRegistrationsConfig::default(),
                policy: PolicyConfig::default(),
            },
            RealmConfig {
                client_callback_destinations: Default::default(),
                pairwise_subject_secret: None,
                pairwise_sector_memberships: Default::default(),

                id: "corp".to_string(),
                issuer: "https://id.example.com/realms/corp".to_string(),
                display_name: None,
                tenant_id: None,
                clients: Vec::new(),
                protocols: ProtocolConfig::default(),
                authentication: AuthenticationConfig::default(),
                sessions: SessionConfig::default(),
                pep_registrations: PepRegistrationsConfig::default(),
                policy: PolicyConfig::default(),
            },
        ],
        observability: ObservabilityConfig::default(),
        iga: Default::default(),
        ops: OpsConfig::default(),
    };
    assert!(config.validate().is_err());
}

#[test]
fn test_config_validation_no_realms() {
    let config = QidConfig {
        include: Vec::new(),
        profile: DeploymentProfile::Oidc,
        server: test_server_config(),
        admin: AdminConfig::default(),
        storage: StorageConfig::default(),
        crypto: CryptoConfig::default(),
        realms: vec![],
        observability: ObservabilityConfig::default(),
        iga: Default::default(),
        ops: OpsConfig::default(),
    };
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("at least one realm"));
}

#[test]
fn test_issuer_url_validation() {
    let config = QidConfig {
        include: Vec::new(),
        profile: DeploymentProfile::Oidc,
        server: test_server_config(),
        admin: AdminConfig::default(),
        storage: StorageConfig::default(),
        crypto: CryptoConfig::default(),
        realms: vec![RealmConfig {
            client_callback_destinations: Default::default(),
            pairwise_subject_secret: None,
            pairwise_sector_memberships: Default::default(),

            id: "test".to_string(),
            issuer: "not-a-valid-url".to_string(),
            display_name: None,
            tenant_id: None,
            clients: Vec::new(),
            protocols: ProtocolConfig::default(),
            authentication: AuthenticationConfig::default(),
            sessions: SessionConfig::default(),
            pep_registrations: PepRegistrationsConfig::default(),
            policy: PolicyConfig::default(),
        }],
        observability: ObservabilityConfig::default(),
        iga: Default::default(),
        ops: OpsConfig::default(),
    };
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("issuer"));
}

#[test]
fn realm_id_must_be_url_path_segment_safe() {
    let mut config = minimal_config();
    config.realms[0].id = "tenant/corp".to_string();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("URL path segment"));
}

#[test]
fn dot_segment_realm_ids_are_rejected_for_every_realm() {
    for id in [".", ".."] {
        let mut plain = minimal_config();
        plain.realms[0].id = id.into();
        let message = plain.validate().unwrap_err().message().to_string();
        assert!(
            message.contains(&format!(
                "realm {id} id must be a non-dot-segment URL path segment"
            )),
            "realm id {id:?} must be rejected: {message}"
        );

        let mut federated = config_with_provider_kind("social");
        federated.realms[0].protocols.federation.enabled = true;
        let provider = &mut federated.realms[0].protocols.federation.inbound_providers[0];
        provider.enabled = true;
        provider.social_provider = Some("google".into());
        federated.realms[0].id = id.into();
        let message = federated.validate().unwrap_err().message().to_string();
        assert!(
            message.contains(&format!(
                "realm {id} id must be a non-dot-segment URL path segment"
            )),
            "federated realm id {id:?} must be rejected: {message}"
        );
    }

    let mut valid = minimal_config();
    valid.realms[0].id = "corp.v2".into();
    valid.validate().unwrap();
}

#[test]
fn multi_realm_issuer_must_match_realm_scoped_discovery_route() {
    let mut config = minimal_config();
    config.realms.push(RealmConfig {
        client_callback_destinations: Default::default(),
        pairwise_subject_secret: None,
        pairwise_sector_memberships: Default::default(),

        id: "retail".to_string(),
        issuer: "https://retail.example.com".to_string(),
        display_name: None,
        tenant_id: None,
        clients: Vec::new(),
        protocols: ProtocolConfig::default(),
        authentication: AuthenticationConfig::default(),
        sessions: SessionConfig::default(),
        pep_registrations: PepRegistrationsConfig::default(),
        policy: PolicyConfig::default(),
    });
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("multi-realm issuer"));

    config.realms[1].issuer = "https://id.example.com/realms/retail".to_string();
    assert!(config.validate().is_ok());
}

#[test]
fn ops_config_rejects_incomplete_cache_and_multi_region() {
    let mut config = QidConfig {
        include: Vec::new(),
        profile: DeploymentProfile::Oidc,
        server: test_server_config(),
        admin: AdminConfig::default(),
        storage: StorageConfig::default(),
        crypto: CryptoConfig::default(),
        realms: vec![RealmConfig {
            client_callback_destinations: Default::default(),
            pairwise_subject_secret: None,
            pairwise_sector_memberships: Default::default(),

            id: "corp".to_string(),
            issuer: "https://id.example.com/realms/corp".to_string(),
            display_name: None,
            tenant_id: None,
            clients: Vec::new(),
            protocols: ProtocolConfig::default(),
            authentication: AuthenticationConfig::default(),
            sessions: SessionConfig::default(),
            pep_registrations: PepRegistrationsConfig::default(),
            policy: PolicyConfig::default(),
        }],
        observability: ObservabilityConfig::default(),
        iga: Default::default(),
        ops: OpsConfig::default(),
    };

    config.ops.cache.kind = "redis".to_string();
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("ops.cache.kind=redis requires endpoints")
    );

    config.ops.cache.endpoints = vec!["redis://127.0.0.1:6379".to_string()];
    config.ops.cluster.multi_region_active_active = true;
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("ops.cluster.cluster_id"));

    config.ops.cluster.cluster_id = Some("cluster-a".to_string());
    config.ops.cluster.region = Some("us-east-1".to_string());
    config.ops.cluster.node_id = Some("node-a".to_string());
    assert!(config.validate().is_ok());
}

#[test]
fn ops_cache_rejects_blank_endpoints_and_accepts_valid_ones() {
    let mut ops = OpsConfig::default();
    ops.cache.kind = "valkey".to_string();
    ops.cache.endpoints = vec![" valkey://cache:6379 ".to_string()];
    assert!(ops.validate().is_ok());

    ops.cache.endpoints = vec!["valkey://cache:6379".to_string(), " \t ".to_string()];
    let err = ops.validate().unwrap_err();
    assert!(matches!(err, QidError::Config { .. }));
    assert!(err.message().contains("ops.cache.endpoints"));
    assert!(err.message().contains("blank"));
}

#[test]
fn server_quic_defaults_to_disabled() {
    let quic = QuicConfig::default();
    assert!(!quic.enabled);
    assert_eq!(quic.bind, "[::]:4433");
    assert!(quic.certificate_path.is_none());
    assert!(quic.private_key_path.is_none());
    assert_eq!(quic.max_bidi_streams, 100);

    let config = minimal_config();
    assert!(!config.server.quic.enabled);
    assert!(config.validate().is_ok());
}

#[test]
fn server_quic_enabled_config_validates_fail_closed() {
    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.certificate_path = Some("/etc/qid/quic-cert.pem".to_string());
    config.server.quic.private_key_path = Some("/etc/qid/quic-key.pem".to_string());
    assert!(config.validate().is_ok());

    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.certificate_path = Some("/etc/qid/quic-cert.pem".to_string());
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("private_key_path"));

    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.private_key_path = Some("/etc/qid/quic-key.pem".to_string());
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("certificate_path"));

    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.certificate_path = Some("  ".to_string());
    config.server.quic.private_key_path = Some("/etc/qid/quic-key.pem".to_string());
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("certificate_path"));

    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.bind = "not-a-socket-address".to_string();
    config.server.quic.certificate_path = Some("/etc/qid/quic-cert.pem".to_string());
    config.server.quic.private_key_path = Some("/etc/qid/quic-key.pem".to_string());
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("server.quic.bind"));

    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.certificate_path = Some("/etc/qid/quic-cert.pem".to_string());
    config.server.quic.private_key_path = Some("/etc/qid/quic-key.pem".to_string());
    config.server.quic.max_bidi_streams = 0;
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("max_bidi_streams"));
}

#[test]
fn the_log_format_selects_the_daemon_log_shape() {
    // The daemon writes the logs the configuration asks for: `json` writes
    // structured logs, `text` writes plain ones, and any other value is a
    // load-time error naming the key.
    let mut config = minimal_config();
    config.observability.logs.format = "text".to_string();
    config.validate().expect("the text format is accepted");
    assert!(!config.observability.logs.json());

    config.observability.logs.format = "json".to_string();
    config.validate().expect("the json format is accepted");
    assert!(config.observability.logs.json());

    config.observability.logs.format = "xml".to_string();
    let err = config
        .validate()
        .expect_err("an unsupported log format is rejected");
    assert!(
        err.message().contains("observability.logs.format"),
        "the error names the key: {err}"
    );
}

#[test]
fn the_removed_observability_keys_are_rejected() {
    // `redact_pii` named a redaction the product never performed, the old OTLP
    // endpoint key named an environment variable nothing read, and the audit sink
    // named a file the product never wrote. A configuration that still sets
    // them is a configuration error, not a silently ignored key.
    let err = serde_json::from_str::<ObservabilityConfig>(r#"{"logs":{"redact_pii":true}}"#)
        .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("redact_pii"),
        "the error names the removed key: {err}"
    );

    let err = serde_json::from_str::<ObservabilityConfig>(
        r#"{"tracing":{"otlp_endpoint_env":"QID_OTLP_ENDPOINT"}}"#,
    )
    .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("otlp_endpoint_env"),
        "the error names the removed key: {err}"
    );

    let err = serde_json::from_str::<ObservabilityConfig>(
        r#"{"audit":{"sink":{"type":"file","path":"/var/log/qid/audit.jsonl"}}}"#,
    )
    .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("audit"),
        "the error names the removed key: {err}"
    );
}

#[test]
fn tracing_config_is_explicit_and_validated() {
    let mut config = minimal_config();
    assert_eq!(config.observability.tracing.endpoint, None);
    let defaults: TracingConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(defaults, TracingConfig::default());
    for endpoint in ["http://127.0.0.1:4317", "https://collector.example.com"] {
        config.observability.tracing.endpoint = Some(endpoint.into());
        config.validate().unwrap();
    }
    for endpoint in [
        "",
        "secret",
        "ftp://secret",
        "http://user:secret@localhost",
        "http://localhost?secret",
        "http://localhost#secret",
    ] {
        config.observability.tracing.endpoint = Some(endpoint.into());
        let message = config.validate().unwrap_err().to_string();
        assert!(message.contains("observability.tracing"));
        assert!(!message.contains("secret"));
    }
    let mut tracing = defaults;
    tracing.max_export_batch_size = tracing.max_queue_size + 1;
    assert!(tracing.validate().is_err());
    tracing.max_export_batch_size = 0;
    assert!(tracing.validate().is_err());
    tracing.max_export_batch_size = 1;
    tracing.max_queue_size = 0;
    assert!(tracing.validate().is_err());
    tracing.max_queue_size = 1;
    tracing.export_timeout_ms = 0;
    assert!(tracing.validate().is_err());
    tracing.export_timeout_ms = 1;
    tracing.scheduled_delay_ms = 0;
    assert!(tracing.validate().is_err());
    tracing.scheduled_delay_ms = 1;
    tracing.service_name.clear();
    assert!(tracing.validate().is_err());
}

#[test]
fn server_notification_is_absent_by_default() {
    let config = minimal_config();
    assert!(config.server.notification.is_none());
    config.validate().expect("minimal config validates");
}

#[test]
fn server_notification_accepts_supported_providers() {
    for provider in [
        "https://hooks.example.com/notify",
        "smtp://mail.example.com",
        "smtps://mail.example.com:465",
    ] {
        let mut config = minimal_config();
        config.server.notification = Some(ServerNotificationConfig {
            provider: provider.to_string(),
            timeout_seconds: 10,
            max_concurrent_deliveries: 16,
        });
        config.validate().expect("supported provider validates");
    }
}

#[test]
fn server_notification_rejects_invalid_provider_and_timeout() {
    for provider in [
        "",
        "not-a-url",
        "http://hooks.example.com/notify",
        "ftp://hooks.example.com/notify",
        "https://user:secret@hooks.example.com/notify",
        "https://hooks.example.com/notify?access_token=secret",
        "https://hooks.example.com/notify#fragment",
        " https://hooks.example.com/notify",
        "smtp://user:secret@mail.example.com",
        "smtp://mail.example.com?tls=required",
        "smtp://mail.example.com#fragment",
        "smtp://mail.example.com/ehlo",
        "smtp://",
    ] {
        let mut config = minimal_config();
        config.server.notification = Some(ServerNotificationConfig {
            provider: provider.to_string(),
            timeout_seconds: 10,
            max_concurrent_deliveries: 16,
        });
        let message = config
            .validate()
            .expect_err("invalid provider must fail")
            .to_string();
        assert!(
            message.contains("server.notification.provider"),
            "unexpected message for {provider:?}: {message}"
        );
        assert!(
            !message.contains("secret"),
            "notification error must not echo credentials: {message}"
        );
    }
    let mut config = minimal_config();
    config.server.notification = Some(ServerNotificationConfig {
        provider: "https://hooks.example.com/notify".to_string(),
        timeout_seconds: 0,
        max_concurrent_deliveries: 16,
    });
    let message = config
        .validate()
        .expect_err("zero timeout must fail")
        .to_string();
    assert!(message.contains("server.notification.timeout_seconds"));
}

#[test]
fn server_notification_debug_redacts_provider_url() {
    let notification = ServerNotificationConfig {
        provider: "https://hooks.example.com/path-secret".to_string(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 16,
    };
    let debug = format!("{notification:?}");
    assert!(!debug.contains("path-secret"));
    assert!(debug.contains("<redacted>"));
}

#[test]
fn yaml_provider_preserves_serde_yaml_scalar_semantics() {
    // The YAML provider replaces serde_yaml 0.9. Operator configs must keep the
    // same accepted semantics; pin the scalar forms that differ between YAML
    // 1.1 defaults and serde_yaml's YAML 1.2-style inference.
    let value: serde_json::Value = Figment::from(Yaml::string(
        "word: yes\nneg: no\non: on\noff: off\nleading: 012\nunder: 1_000\nnan: .nan\ninf: .inf\ndup: 1\ndup: 2\n",
    ))
    .extract()
    .expect("extract untyped yaml");
    assert_eq!(value["word"], serde_json::json!("yes"));
    assert_eq!(value["neg"], serde_json::json!("no"));
    assert_eq!(value["on"], serde_json::json!("on"));
    assert_eq!(value["off"], serde_json::json!("off"));
    assert_eq!(value["leading"], serde_json::json!("012"));
    assert_eq!(value["under"], serde_json::json!("1_000"));
    assert_eq!(value["nan"], serde_json::Value::Null);
    assert_eq!(value["inf"], serde_json::Value::Null);
    assert_eq!(value["dup"], serde_json::json!(2));
}

#[test]
fn public_url_scheme_falls_back_to_https() {
    assert_eq!(public_url_scheme("http://localhost:8080"), "http");
    for url in [
        "https://id.example.com",
        "ftp://id.example.com",
        "not a url",
        "",
    ] {
        assert_eq!(public_url_scheme(url), "https", "url {url}");
    }
}

#[test]
fn hsts_allows_zero_max_age_as_removal_signal() {
    let mut config = minimal_config();
    config.validate().expect("defaults are valid");
    // RFC 6797 section 6.1.1: enabled with `max-age=0` removes the stored
    // policy, so it is valid configuration.
    config.server.hsts.max_age_seconds = 0;
    config
        .validate()
        .expect("enabled HSTS with max_age_seconds=0 is the removal signal");
    let mut config = minimal_config();
    config.server.hsts.enabled = false;
    config.server.hsts.max_age_seconds = 0;
    config
        .validate()
        .expect("disabled HSTS emits nothing, so its bound is unused");
}

#[test]
fn storage_cache_requires_bounds_when_enabled() {
    let mut config = minimal_config();
    config.validate().expect("disabled cache is valid");
    config.storage.cache.kind = "redis".to_string();
    config.storage.cache.endpoints = Vec::new();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("storage.cache"), "{}", err.message());
    let mut config = minimal_config();
    config.storage.cache.kind = "redis".to_string();
    config.storage.cache.endpoints = vec!["redis://127.0.0.1:6379".to_string()];
    config.storage.cache.ttl_seconds = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("storage.cache.ttl_seconds"),
        "{}",
        err.message()
    );
    let mut config = minimal_config();
    config.storage.cache.kind = "redis".to_string();
    config.storage.cache.endpoints = vec!["redis://127.0.0.1:6379".to_string()];
    config
        .validate()
        .expect("enabled cache with endpoints and positive ttl is valid");
    let mut config = minimal_config();
    config.storage.cache.kind = "memcached".to_string();
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("unsupported storage.cache.kind"),
        "{}",
        err.message()
    );
}
