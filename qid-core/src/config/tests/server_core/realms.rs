use super::*;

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
