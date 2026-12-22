use super::super::super::*;
use super::super::{minimal_config, test_server_config};

#[test]
fn saml_enabled_requires_session_index_binding_key_without_signing() {
    let mut config = minimal_config();
    config.realms[0].protocols.saml = SamlProtocolConfig {
        enabled: true,
        sign_assertions: false,
        sign_metadata: false,
        service_providers: vec![SamlServiceProviderConfig {
            entity_id: "https://sp.example.com/metadata".to_string(),
            acs_url: "https://sp.example.com/acs".to_string(),
            slo_url: None,
            name_id_formats: vec![],
            attribute_release_policy: vec![],
            signing_certificates: vec!["MIIBsigning".to_string()],
            encryption_certificates: vec![],
            want_assertions_signed: false,
        }],
        ..SamlProtocolConfig::default()
    };

    for key_path in [None, Some(" \t\n".to_string())] {
        config.realms[0].protocols.saml.idp_signing_key_pem_path = key_path;
        let err = config.validate().unwrap_err();
        assert!(matches!(err, QidError::Config { .. }));
        assert_eq!(
            err.message(),
            "config error: realm corp SAML SSO/SLO SessionIndex binding requires idp_signing_key_pem_path"
        );
    }

    config.realms[0].protocols.saml.idp_signing_key_pem_path =
        Some("saml/idp-signing.key".to_string());
    config.validate().unwrap();
}

#[test]
fn saml_decrypt_rate_limit_config_defaults_and_rejects_unknown_fields() {
    let defaults: SamlProtocolConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(defaults.decrypt_rate_limit_max_attempts, None);
    assert_eq!(defaults.decrypt_rate_limit_window_seconds, None);
    assert_eq!(DEFAULT_SAML_DECRYPT_RATE_LIMIT_MAX_ATTEMPTS, 60);
    assert_eq!(DEFAULT_SAML_DECRYPT_RATE_LIMIT_WINDOW_SECONDS, 60);

    let configured: SamlProtocolConfig = serde_json::from_str(
        r#"{"decrypt_rate_limit_max_attempts":2,"decrypt_rate_limit_window_seconds":1}"#,
    )
    .unwrap();
    assert_eq!(configured.decrypt_rate_limit_max_attempts, Some(2));
    assert_eq!(configured.decrypt_rate_limit_window_seconds, Some(1));
    assert!(
        serde_json::from_str::<SamlProtocolConfig>(r#"{"decrypt_rate_limit_unknown":1}"#).is_err()
    );
}

#[test]
fn saml_service_provider_config_validates_trust_material() {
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
            protocols: ProtocolConfig {
                saml: SamlProtocolConfig {
                    enabled: true,
                    sign_assertions: true,
                    encrypt_assertions: Some("required".to_string()),
                    max_clock_skew_seconds: 60,
                    sign_metadata: false,
                    idp_signing_key_pem_path: Some("/etc/qid/saml/idp-signing.key".to_string()),
                    idp_encryption_key_pem_path: None,
                    decrypt_rate_limit_max_attempts: None,
                    decrypt_rate_limit_window_seconds: None,
                    service_providers: vec![SamlServiceProviderConfig {
                        entity_id: "https://sp.example.com/metadata".to_string(),
                        acs_url: "https://sp.example.com/acs".to_string(),
                        slo_url: Some("https://sp.example.com/slo".to_string()),
                        name_id_formats: vec![
                            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_string(),
                        ],
                        attribute_release_policy: Vec::new(),
                        signing_certificates: vec!["MIIBsigning".to_string()],
                        encryption_certificates: vec!["MIIBencryption".to_string()],
                        want_assertions_signed: true,
                    }],
                },
                ..ProtocolConfig::default()
            },
            authentication: AuthenticationConfig::default(),
            sessions: SessionConfig::default(),
            pep_registrations: PepRegistrationsConfig::default(),
            policy: PolicyConfig::default(),
        }],
        observability: ObservabilityConfig::default(),
        iga: Default::default(),
        ops: OpsConfig::default(),
    };
    config.validate().unwrap();

    config.realms[0].protocols.saml.service_providers[0]
        .signing_certificates
        .clear();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("signing_certificates"));
}

#[test]
fn saml_service_provider_config_rejects_duplicates_and_missing_encryption() {
    let sp = SamlServiceProviderConfig {
        entity_id: "https://sp.example.com/metadata".to_string(),
        acs_url: "https://sp.example.com/acs".to_string(),
        slo_url: None,
        name_id_formats: vec![],
        attribute_release_policy: Vec::new(),
        signing_certificates: vec!["MIIBsigning".to_string()],
        encryption_certificates: vec!["MIIBencryption".to_string()],
        want_assertions_signed: false,
    };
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
            protocols: ProtocolConfig {
                saml: SamlProtocolConfig {
                    enabled: true,
                    sign_assertions: true,
                    encrypt_assertions: Some("required".to_string()),
                    max_clock_skew_seconds: 60,
                    sign_metadata: false,
                    idp_signing_key_pem_path: Some("/etc/qid/saml/idp-signing.key".to_string()),
                    idp_encryption_key_pem_path: None,
                    decrypt_rate_limit_max_attempts: None,
                    decrypt_rate_limit_window_seconds: None,
                    service_providers: vec![sp.clone(), sp],
                },
                ..ProtocolConfig::default()
            },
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
    assert!(err.message().contains("duplicate SAML SP entity_id"));

    let mut missing_encryption = config;
    missing_encryption.realms[0]
        .protocols
        .saml
        .service_providers
        .truncate(1);
    missing_encryption.realms[0]
        .protocols
        .saml
        .service_providers[0]
        .encryption_certificates
        .clear();
    let err = missing_encryption.validate().unwrap_err();
    assert!(err.message().contains("encryption_certificates"));
}

#[test]
fn saml_decrypt_rate_limits_reject_zero_when_set() {
    let mut config = minimal_config();
    config.validate().expect("defaults are valid");
    config.realms[0]
        .protocols
        .saml
        .decrypt_rate_limit_max_attempts = Some(0);
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("decrypt_rate_limit_max_attempts"),
        "{}",
        err.message()
    );
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .saml
        .decrypt_rate_limit_window_seconds = Some(0);
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("decrypt_rate_limit_window_seconds"),
        "{}",
        err.message()
    );
}
