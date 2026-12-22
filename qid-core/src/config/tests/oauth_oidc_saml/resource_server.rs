use super::super::super::*;
use super::super::minimal_config;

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
