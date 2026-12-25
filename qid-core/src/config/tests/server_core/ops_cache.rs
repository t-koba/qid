use super::*;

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

#[test]
fn file_protocol_cleanup_defaults_and_bounds_are_enforced() {
    let mut ops = OpsConfig::default();
    assert_eq!(ops.cleanup.file_protocol_state_interval_seconds, 60);
    assert_eq!(ops.cleanup.file_protocol_state_batch_limit, 100);
    assert!(ops.validate().is_ok());

    for invalid_interval in [0, 86_401] {
        ops.cleanup.file_protocol_state_interval_seconds = invalid_interval;
        let err = ops.validate().unwrap_err();
        assert!(
            err.message()
                .contains("ops.cleanup.file_protocol_state_interval_seconds")
        );
    }

    ops.cleanup.file_protocol_state_interval_seconds = 60;
    ops.cleanup.file_protocol_state_batch_limit = 1001;
    let err = ops.validate().unwrap_err();
    assert!(
        err.message()
            .contains("ops.cleanup.file_protocol_state_batch_limit")
    );
}
