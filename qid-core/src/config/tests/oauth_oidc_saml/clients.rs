use super::super::super::*;
use super::super::minimal_config;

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
