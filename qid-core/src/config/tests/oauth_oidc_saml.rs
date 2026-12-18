use super::super::*;
use super::{minimal_config, test_server_config};

#[test]
fn static_client_config_rejects_weak_or_ambiguous_redirects() {
    let mut config = minimal_config();
    config.realms[0].clients = vec![StaticClientConfig {
        client_id: "web".to_string(),
        id: None,
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".to_string(),
        client_secret: None,
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: crate::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
    }];
    assert!(config.validate().is_ok());

    config.realms[0].clients[0].redirect_uris = vec!["https://*.example.com/callback".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("wildcards"));

    config.realms[0].clients[0].redirect_uris = vec!["http://app.example.com/callback".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("https"));

    config.realms[0].clients[0].redirect_uris =
        vec!["https://app.example.com/callback".to_string()];
    config.realms[0].clients[0].grant_types = vec!["password".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("forbidden weak grant"));

    config.realms[0].clients[0].grant_types = vec!["client_credentials".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("public static client"));
}

#[test]
fn static_client_registration_ids_must_be_unique_per_realm() {
    fn client(client_id: &str, id: Option<&str>) -> StaticClientConfig {
        StaticClientConfig {
            client_id: client_id.to_string(),
            id: id.map(str::to_string),
            client_type: ClientType::Public,
            token_endpoint_auth_method: "none".to_string(),
            client_secret: None,
            client_secret_hash: None,
            mtls_certificate_thumbprints: Vec::new(),
            jwks: crate::models::default_client_jwks(),
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            grant_types: vec!["authorization_code".to_string()],
        }
    }

    let mut config = minimal_config();
    // Two clients sharing one explicit registration id.
    config.realms[0].clients = vec![client("web", Some("shared")), client("api", Some("shared"))];
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("duplicate static client registration id: shared"),
        "{}",
        err.message()
    );

    // An explicit id colliding with another client's defaulted id.
    config.realms[0].clients = vec![client("web", Some("corp:api")), client("api", None)];
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("duplicate static client registration id: corp:api"),
        "{}",
        err.message()
    );

    // An empty explicit id is rejected outright.
    config.realms[0].clients = vec![client("web", Some("  "))];
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("must not declare an empty id"),
        "{}",
        err.message()
    );

    // Distinct ids (including defaulted ones) still validate.
    config.realms[0].clients = vec![client("web", None), client("api", Some("custom"))];
    assert!(config.validate().is_ok());
}

#[test]
fn static_client_config_validates_grant_types_against_implemented_set() {
    let mut config = minimal_config();
    config.realms[0].clients = vec![StaticClientConfig {
        client_id: "web".to_string(),
        id: None,
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".to_string(),
        client_secret: None,
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: crate::models::default_client_jwks(),
        redirect_uris: Vec::new(),
        grant_types: vec!["urn:ietf:params:oauth:grant-type:jwt-bearer".to_string()],
    }];
    assert!(config.validate().is_ok());

    config.realms[0].clients[0].grant_types = vec!["authorization_codee".to_string()];
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains(
            "realm corp static client web has unsupported grant_type: authorization_codee"
        ),
        "{}",
        err.message()
    );
}

#[test]
fn token_ttl_default_values() {
    let ttl = TokenTtlConfig::default();
    assert_eq!(ttl.access_token_ttl_seconds, 3600);
    assert_eq!(ttl.refresh_token_ttl_seconds, 86400);
    assert_eq!(ttl.id_token_ttl_seconds, 3600);
    assert_eq!(ttl.auth_code_ttl_seconds, 300);
    assert_eq!(ttl.par_request_ttl_seconds, 300);
    assert_eq!(ttl.device_code_ttl_seconds, 1800);
    assert_eq!(ttl.access_token_format, TokenFormat::Jwt);
}

#[test]
fn token_ttl_defaults_validate() {
    TokenTtlConfig::default().validate("corp").unwrap();
    minimal_config().validate().unwrap();
}

#[test]
fn token_ttl_zero_rejected() {
    fn with_zero(field: &str) -> TokenTtlConfig {
        let mut ttl = TokenTtlConfig::default();
        match field {
            "access_token_ttl_seconds" => ttl.access_token_ttl_seconds = 0,
            "refresh_token_ttl_seconds" => ttl.refresh_token_ttl_seconds = 0,
            "id_token_ttl_seconds" => ttl.id_token_ttl_seconds = 0,
            "auth_code_ttl_seconds" => ttl.auth_code_ttl_seconds = 0,
            "par_request_ttl_seconds" => ttl.par_request_ttl_seconds = 0,
            "device_code_ttl_seconds" => ttl.device_code_ttl_seconds = 0,
            other => panic!("unknown token TTL field {other}"),
        }
        ttl
    }
    for field in [
        "access_token_ttl_seconds",
        "refresh_token_ttl_seconds",
        "id_token_ttl_seconds",
        "auth_code_ttl_seconds",
        "par_request_ttl_seconds",
        "device_code_ttl_seconds",
    ] {
        let err = with_zero(field)
            .validate("corp")
            .expect_err(&format!("{field} zero"));
        assert!(
            err.message().contains("protocols.oauth.tokens") && err.message().contains("positive"),
            "{field}: {err}"
        );
        let mut config = minimal_config();
        let tokens = &mut config.realms[0].protocols.oauth.tokens;
        match field {
            "access_token_ttl_seconds" => tokens.access_token_ttl_seconds = 0,
            "refresh_token_ttl_seconds" => tokens.refresh_token_ttl_seconds = 0,
            "id_token_ttl_seconds" => tokens.id_token_ttl_seconds = 0,
            "auth_code_ttl_seconds" => tokens.auth_code_ttl_seconds = 0,
            "par_request_ttl_seconds" => tokens.par_request_ttl_seconds = 0,
            "device_code_ttl_seconds" => tokens.device_code_ttl_seconds = 0,
            _ => unreachable!(),
        }
        let err = config.validate().unwrap_err();
        assert!(
            err.message().contains("protocols.oauth.tokens"),
            "{field}: {err}"
        );
    }
}

#[test]
fn token_ttl_expiry_representational_bound() {
    // Ten years in seconds stays representable, as does i64::MAX itself.
    for ttl_seconds in [315_360_000u64, i64::MAX as u64] {
        let ttl = TokenTtlConfig {
            access_token_ttl_seconds: ttl_seconds,
            refresh_token_ttl_seconds: ttl_seconds,
            id_token_ttl_seconds: ttl_seconds,
            auth_code_ttl_seconds: ttl_seconds,
            par_request_ttl_seconds: ttl_seconds,
            device_code_ttl_seconds: ttl_seconds,
            ..TokenTtlConfig::default()
        };
        ttl.validate("corp")
            .unwrap_or_else(|err| panic!("token TTL {ttl_seconds} must validate: {err}"));
    }
    // Anything above i64::MAX is rejected, including the boundary neighbour.
    for ttl_seconds in [(i64::MAX as u64) + 1, u64::MAX] {
        for field in [
            "access_token_ttl_seconds",
            "refresh_token_ttl_seconds",
            "id_token_ttl_seconds",
            "auth_code_ttl_seconds",
            "par_request_ttl_seconds",
            "device_code_ttl_seconds",
        ] {
            let mut ttl = TokenTtlConfig::default();
            match field {
                "access_token_ttl_seconds" => ttl.access_token_ttl_seconds = ttl_seconds,
                "refresh_token_ttl_seconds" => ttl.refresh_token_ttl_seconds = ttl_seconds,
                "id_token_ttl_seconds" => ttl.id_token_ttl_seconds = ttl_seconds,
                "auth_code_ttl_seconds" => ttl.auth_code_ttl_seconds = ttl_seconds,
                "par_request_ttl_seconds" => ttl.par_request_ttl_seconds = ttl_seconds,
                "device_code_ttl_seconds" => ttl.device_code_ttl_seconds = ttl_seconds,
                _ => unreachable!(),
            }
            let err = ttl
                .validate("corp")
                .expect_err(&format!("{field} {ttl_seconds}"));
            assert!(
                err.message().contains(field) && err.message().contains("representable"),
                "{field} {ttl_seconds}: {err}"
            );
        }
    }
}

#[test]
fn oidc_protocol_defaults() {
    let oidc = OidcProtocolConfig::default();
    assert!(oidc.enabled);
    assert!(oidc.authorization_code.enabled);
    assert!(oidc.authorization_code.pkce_required);
    assert!(!oidc.implicit.enabled);
    assert!(!oidc.ropc.enabled);
    assert!(oidc.discovery);
    assert!(oidc.userinfo);
    assert!(oidc.logout.backchannel);
    assert!(oidc.logout.frontchannel);
    assert_eq!(oidc.default_scope, "openid");
}

#[test]
fn oidc_protocol_accepts_canonical_structured_yaml() {
    let yaml = r#"
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
    protocols:
      oidc:
        enabled: true
        authorization_code:
          enabled: true
          pkce_required: true
        implicit:
          enabled: false
        ropc:
          enabled: false
        discovery: true
        userinfo: true
        logout:
          backchannel: true
          frontchannel: true
"#;
    let config: QidConfig = Figment::new().merge(Yaml::string(yaml)).extract().unwrap();
    config.validate().unwrap();
    let oidc = &config.realms[0].protocols.oidc;
    assert!(oidc.authorization_code.enabled);
    assert!(oidc.authorization_code.pkce_required);
    assert!(!oidc.implicit.enabled);
    assert!(!oidc.ropc.enabled);
    assert!(oidc.logout.backchannel);
    assert!(oidc.logout.frontchannel);
    assert_eq!(oidc.logout.max_pending_deliveries, 4096);
}

#[test]
fn oauth_resource_server_config_rejects_duplicates() {
    let mut config = minimal_config();
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://payments".to_string(),
            resources: vec!["https://api.example.com/payments".to_string()],
            scopes: vec!["payments".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: true,
            high_risk: true,
        },
        OAuthResourceServerConfig {
            audience: "api://payments".to_string(),
            resources: vec!["https://api.example.com/refunds".to_string()],
            scopes: vec!["refunds".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("duplicate OAuth resource server audience")
    );

    config.realms[0].protocols.oauth.resource_servers[1].audience = "api://refunds".to_string();
    config.realms[0].protocols.oauth.resource_servers[1].resources =
        vec!["https://api.example.com/payments".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("duplicate OAuth resource indicator"));

    config.realms[0].protocols.oauth.resource_servers[1].resources =
        vec!["https://api.example.com/refunds".to_string()];
    config.realms[0].protocols.oauth.resource_servers[0].resources =
        vec!["api://refunds".to_string()];
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("duplicate OAuth resource"),
        "resource colliding with another server's audience must be rejected: {}",
        err.message()
    );

    config.realms[0].protocols.oauth.resource_servers[0].resources =
        vec!["https://api.example.com/payments".to_string()];
    config.realms[0].protocols.oauth.resource_servers[0].introspection_client_ids =
        vec!["gateway".to_string(), "gateway".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("duplicate introspection client id"));
}

#[test]
fn oauth_resource_server_requester_allowlist_defaults_to_empty() {
    let yaml = r#"
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
    protocols:
      oauth:
        resource_servers:
          - audience: "api://payments"
"#;
    let config: QidConfig = Figment::new().merge(Yaml::string(yaml)).extract().unwrap();
    config.validate().unwrap();
    assert!(
        config.realms[0].protocols.oauth.resource_servers[0]
            .token_exchange_requester_client_ids
            .is_empty()
    );
}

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
fn introspection_signing_policy_accepts_only_public_algorithms() {
    let default: IntrospectionConfig = serde_json::from_str("true").unwrap();
    assert_eq!(
        default.signed_response_alg,
        IntrospectionSigningAlgorithm::Rs256
    );
    let explicit: IntrospectionConfig =
        serde_json::from_str(r#"{"signed_response_alg":"ES256"}"#).unwrap();
    assert_eq!(
        explicit.signed_response_alg,
        IntrospectionSigningAlgorithm::Es256
    );
    for alg in ["HS256", "none"] {
        assert!(
            serde_json::from_value::<IntrospectionConfig>(
                serde_json::json!({"signed_response_alg": alg})
            )
            .is_err()
        );
    }
}

#[test]
fn oauth_protocol_defaults() {
    let oauth = OAuthProtocolConfig::default();
    assert!(oauth.introspection.enabled);
    assert!(!oauth.introspection.jwt_response);
    assert!(oauth.revocation.enabled);
    assert!(!oauth.par.enabled);
    assert!(!oauth.rar.enabled);
    assert!(!oauth.dpop.enabled);
    assert!(oauth.dpop.replay_cache);
    assert!(!oauth.mtls.enabled);
    assert!(!oauth.device_authorization.enabled);
    assert!(!oauth.ciba.enabled);
    assert!(!oauth.dynamic_client_registration.enabled);
    assert!(!oauth.dynamic_client_registration.allow_open_registration);
    assert_eq!(
        oauth
            .dynamic_client_registration
            .initial_access_token_max_registrations,
        None
    );
    assert_eq!(
        oauth
            .dynamic_client_registration
            .open_registration_max_clients,
        None
    );
    assert!(!oauth.private_key_jwt.enabled);
    assert_eq!(oauth.default_scope, "api");
}

#[test]
fn dcr_initial_access_token_limit_is_positive_and_dcr_only() {
    for yaml in [
        "true",
        "{enabled: true}",
        "{enabled: true, allow_open_registration: true}",
    ] {
        let dcr: DynamicClientRegistrationConfig = Yaml::from_str(yaml).unwrap();
        assert!(dcr.enabled);
        assert_eq!(
            dcr.allow_open_registration,
            yaml.contains("allow_open_registration: true")
        );
        assert_eq!(dcr.initial_access_token_max_registrations, None);
        assert_eq!(dcr.open_registration_max_clients, None);
    }
    for limit in [1, u32::MAX] {
        let oauth: OAuthProtocolConfig = Yaml::from_str(&format!(
            "dynamic_client_registration: {{enabled: true, initial_access_token_max_registrations: {limit}}}"
        )).unwrap();
        assert_eq!(
            oauth
                .dynamic_client_registration
                .initial_access_token_max_registrations
                .map(|v| v.get()),
            Some(limit)
        );
    }
    for invalid in ["0", "-1", "4294967296", "1.5", "true", "'1'"] {
        let yaml = format!(
            "dynamic_client_registration: {{enabled: true, initial_access_token_max_registrations: {invalid}}}"
        );
        assert!(
            Figment::new()
                .merge(Yaml::string(&yaml))
                .extract::<OAuthProtocolConfig>()
                .is_err(),
            "accepted {invalid}"
        );
    }
    for field in [
        "initial_access_token_max_registrations: 1",
        "allow_open_registration: true",
        "open_registration_max_clients: 2",
    ] {
        assert!(
            Yaml::from_str::<ProtocolFeatureConfig>(&format!("enabled: true\n{field}")).is_err(),
            "DCR field leaked into generic protocol config: {field}"
        );
    }
}

#[test]
fn dcr_open_registration_max_clients_defaults_to_unlimited_and_parses_positive() {
    let dcr = DynamicClientRegistrationConfig::default();
    assert_eq!(dcr.open_registration_max_clients, None);

    let oauth: OAuthProtocolConfig = Yaml::from_str(
        "dynamic_client_registration: {enabled: true, allow_open_registration: true, open_registration_max_clients: 2}",
    )
    .unwrap();
    assert_eq!(
        oauth
            .dynamic_client_registration
            .open_registration_max_clients
            .map(|v| v.get()),
        Some(2)
    );

    for invalid in ["0", "-1", "1.5", "true", "'2'"] {
        let yaml = format!(
            "dynamic_client_registration: {{enabled: true, open_registration_max_clients: {invalid}}}"
        );
        assert!(
            Figment::new()
                .merge(Yaml::string(&yaml))
                .extract::<OAuthProtocolConfig>()
                .is_err(),
            "accepted {invalid}"
        );
    }
}

#[test]
fn protocol_features_accept_a_bare_boolean_or_an_object() {
    // A bare boolean takes the configuration's own defaults.
    let bare: OAuthProtocolConfig = serde_json::from_str(r#"{"dpop":true}"#).unwrap();
    assert!(bare.dpop.enabled);
    assert!(bare.dpop.replay_cache);
    assert!(!bare.dpop.nonce);
    // An object carries the settings, and a missing one keeps its default.
    let object: OAuthProtocolConfig =
        serde_json::from_str(r#"{"dpop":{"enabled":true,"nonce":true}}"#).unwrap();
    assert!(object.dpop.enabled);
    assert!(object.dpop.replay_cache);
    assert!(object.dpop.nonce);
    let partial: OAuthProtocolConfig = serde_json::from_str(r#"{"dpop":{"nonce":true}}"#).unwrap();
    assert!(!partial.dpop.enabled);
    assert!(partial.dpop.replay_cache);
    assert!(partial.dpop.nonce);
    // The same shape serves the other feature configurations.
    let oidc: OidcProtocolConfig =
        serde_json::from_str(r#"{"implicit":{"enabled":true}}"#).unwrap();
    assert!(oidc.implicit.enabled);
    let ciba: OAuthProtocolConfig = serde_json::from_str(r#"{"ciba":true}"#).unwrap();
    assert!(ciba.ciba.enabled);
    assert_eq!(ciba.ciba.mode, CibaMode::Poll);
    let par: OAuthProtocolConfig = serde_json::from_str(r#"{"par":{"enabled":true}}"#).unwrap();
    assert!(par.par.enabled);
    let introspection: OAuthProtocolConfig =
        serde_json::from_str(r#"{"introspection":{"jwt_response":true}}"#).unwrap();
    assert!(introspection.introspection.jwt_response);
}

#[test]
fn boolean_or_object_settings_reject_an_unknown_key() {
    // The object form of every configuration in that family rejects an unknown
    // key, like every other configuration.
    for json in [
        r#"{"oidc":{"implicit":{"typo":true}}}"#,
        r#"{"oauth":{"introspection":{"typo":true}}}"#,
        r#"{"oauth":{"dpop":{"typo":true}}}"#,
        r#"{"oauth":{"ciba":{"typo":true}}}"#,
        r#"{"oauth":{"par":{"typo":true}}}"#,
        r#"{"oauth":{"revocation":{"typo":true}}}"#,
    ] {
        assert!(
            serde_json::from_str::<ProtocolConfig>(json).is_err(),
            "an unknown key must be rejected: {json}"
        );
    }
}

#[test]
fn revocation_settings_keep_their_own_defaults() {
    // The bare boolean form carries the enabled flag, and the object form
    // keeps the same default of true.
    let bare: OAuthProtocolConfig = serde_json::from_str(r#"{"revocation":false}"#).unwrap();
    assert!(!bare.revocation.enabled);
    let bare: OAuthProtocolConfig = serde_json::from_str(r#"{"revocation":true}"#).unwrap();
    assert!(bare.revocation.enabled);
    let object: OAuthProtocolConfig =
        serde_json::from_str(r#"{"revocation":{"enabled":false}}"#).unwrap();
    assert!(!object.revocation.enabled);
    let object: OAuthProtocolConfig = serde_json::from_str(r#"{"revocation":{}}"#).unwrap();
    assert!(
        object.revocation.enabled,
        "a missing enabled keeps the default"
    );
}

#[test]
fn introspection_object_form_keeps_the_endpoint_enabled() {
    // The object form must not contradict the configuration's own default.
    let config: OAuthProtocolConfig = serde_json::from_str(r#"{"introspection":{}}"#).unwrap();
    assert!(config.introspection.enabled);
    let config: OAuthProtocolConfig =
        serde_json::from_str(r#"{"introspection":{"jwt_response":true}}"#).unwrap();
    assert!(config.introspection.enabled);
    assert!(config.introspection.jwt_response);
}

#[test]
fn the_refresh_token_settings_must_name_the_enforced_behaviour() {
    // The refresh path always rotates the token on every use and always
    // revokes the family of a superseded or concurrently redeemed token, so a
    // configured setting may only state that behaviour.
    let mut config = minimal_config();
    config.realms[0].sessions.refresh_tokens.reuse_detection =
        Some(REFRESH_REUSE_DETECTION_REVOKE_FAMILY.to_string());
    config.validate().expect("the enforced mode is accepted");

    let mut config = minimal_config();
    config.realms[0].sessions.refresh_tokens.reuse_detection = Some("none".to_string());
    let err = config
        .validate()
        .expect_err("an unsupported mode is rejected");
    assert!(
        err.message().contains("reuse_detection"),
        "the error names the key: {err}"
    );

    // Rotation is not a setting: the product has no mode without it, so a
    // configuration that turns it off is rejected on the key that contradicts
    // the product, not on the reuse-detection mode the product still enforces.
    let mut config = minimal_config();
    config.realms[0].sessions.refresh_tokens.rotation = false;
    let err = config.validate().expect_err("rotation cannot be disabled");
    assert!(
        err.message().contains("rotation"),
        "the error names the key: {err}"
    );

    let mut config = minimal_config();
    config.realms[0].sessions.refresh_tokens.reuse_detection =
        Some(REFRESH_REUSE_DETECTION_REVOKE_FAMILY.to_string());
    config.realms[0].sessions.refresh_tokens.rotation = false;
    let err = config.validate().expect_err("rotation cannot be disabled");
    assert!(
        err.message().contains("rotation"),
        "the error names the key: {err}"
    );
}

#[test]
fn auth_ttl_expiry_representational_bound() {
    // Time-independent bound: stored expiries are i64 epoch seconds and
    // issuance times are non-negative, so a TTL above i64::MAX can never
    // yield a representable expiry. The bound below is deterministic and
    // clock-independent.
    for ttl in [315_360_000u64, i64::MAX as u64] {
        assert!(
            EmailMagicLinkConfig {
                ttl_seconds: ttl,
                ..EmailMagicLinkConfig::default()
            }
            .validate()
            .is_ok(),
            "email_magic_link {ttl}"
        );
        assert!(
            PasswordResetConfig {
                ttl_seconds: ttl,
                ..PasswordResetConfig::default()
            }
            .validate()
            .is_ok(),
            "password_reset {ttl}"
        );
        assert!(
            EmailVerificationConfig {
                ttl_seconds: ttl,
                ..EmailVerificationConfig::default()
            }
            .validate()
            .is_ok(),
            "email_verification {ttl}"
        );
        assert!(
            PushConfig {
                ttl_seconds: ttl,
                ..PushConfig::default()
            }
            .validate()
            .is_ok(),
            "push {ttl}"
        );
        assert!(
            SmsRecoveryConfig {
                ttl_seconds: ttl,
                ..SmsRecoveryConfig::default()
            }
            .validate()
            .is_ok(),
            "sms_recovery {ttl}"
        );
    }
    // Anything above i64::MAX is rejected, including the boundary neighbour.
    for ttl in [(i64::MAX as u64) + 1, u64::MAX] {
        let err = EmailMagicLinkConfig {
            ttl_seconds: ttl,
            ..EmailMagicLinkConfig::default()
        }
        .validate()
        .expect_err(&format!("email_magic_link {ttl}"));
        assert!(err.to_string().contains("representable"), "{err}");
        let err = PasswordResetConfig {
            ttl_seconds: ttl,
            ..PasswordResetConfig::default()
        }
        .validate()
        .expect_err(&format!("password_reset {ttl}"));
        assert!(err.to_string().contains("representable"), "{err}");
        let err = EmailVerificationConfig {
            ttl_seconds: ttl,
            ..EmailVerificationConfig::default()
        }
        .validate()
        .expect_err(&format!("email_verification {ttl}"));
        assert!(err.to_string().contains("representable"), "{err}");
        let err = PushConfig {
            ttl_seconds: ttl,
            ..PushConfig::default()
        }
        .validate()
        .expect_err(&format!("push {ttl}"));
        assert!(err.to_string().contains("representable"), "{err}");
        let err = SmsRecoveryConfig {
            ttl_seconds: ttl,
            ..SmsRecoveryConfig::default()
        }
        .validate()
        .expect_err(&format!("sms_recovery {ttl}"));
        assert!(err.to_string().contains("representable"), "{err}");
    }
    // Zero stays rejected with the positive-only message, and defaults load.
    assert!(
        EmailMagicLinkConfig {
            ttl_seconds: 0,
            ..EmailMagicLinkConfig::default()
        }
        .validate()
        .expect_err("email_magic_link zero")
        .to_string()
        .contains("positive")
    );
    assert!(
        PasswordResetConfig {
            ttl_seconds: 0,
            ..PasswordResetConfig::default()
        }
        .validate()
        .expect_err("password_reset zero")
        .to_string()
        .contains("positive")
    );
    assert!(
        EmailVerificationConfig {
            ttl_seconds: 0,
            ..EmailVerificationConfig::default()
        }
        .validate()
        .expect_err("email_verification zero")
        .to_string()
        .contains("positive")
    );
    assert!(
        PushConfig {
            ttl_seconds: 0,
            ..PushConfig::default()
        }
        .validate()
        .expect_err("push zero")
        .to_string()
        .contains("positive")
    );
    assert!(
        SmsRecoveryConfig {
            ttl_seconds: 0,
            ..SmsRecoveryConfig::default()
        }
        .validate()
        .expect_err("sms_recovery zero")
        .to_string()
        .contains("positive")
    );
    assert!(EmailMagicLinkConfig::default().validate().is_ok());
    assert!(PasswordResetConfig::default().validate().is_ok());
    assert!(EmailVerificationConfig::default().validate().is_ok());
    assert!(PushConfig::default().validate().is_ok());
    assert!(SmsRecoveryConfig::default().validate().is_ok());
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

#[test]
fn vc_max_credential_lifetime_must_be_positive() {
    let mut config = minimal_config();
    config.validate().expect("defaults are valid");
    config.realms[0]
        .protocols
        .vc
        .max_credential_lifetime_seconds = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("max_credential_lifetime_seconds"),
        "{}",
        err.message()
    );
}

#[test]
fn oidc_logout_queue_limit_must_be_positive() {
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .oidc
        .logout
        .max_pending_deliveries = 0;
    let error = config.validate().unwrap_err();
    assert!(
        error
            .message()
            .contains("protocols.oidc.logout.max_pending_deliveries must be positive")
    );
}
