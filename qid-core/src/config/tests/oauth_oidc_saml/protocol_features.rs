use super::super::super::*;
use super::super::minimal_config;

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
