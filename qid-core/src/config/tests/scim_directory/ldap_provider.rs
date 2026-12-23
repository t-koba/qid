use super::super::*;

#[test]
fn a_directory_provider_needs_usable_bind_credentials() {
    let mut config = minimal_config();
    config.realms[0].protocols.directory.providers = vec![DirectoryProviderConfig {
        webhook: None,
        id: "ldap-main".to_string(),
        provider_type: "ldap".to_string(),
        enabled: true,
        connection: DirectoryConnectionConfig {
            url: "ldaps://dir.example.com".to_string(),
            bind_dn: Some("CN=svc".to_string()),
            ..DirectoryConnectionConfig::default()
        },
        sync: DirectorySyncConfig::default(),
        attribute_mapping: DirectoryAttributeMapping::default(),
    }];
    // The provider must fail when the configuration loads, not at the first
    // sync: a bind DN without a password is an unauthenticated bind.
    let err = config
        .validate()
        .expect_err("a bind DN without a password is a configuration fault");
    assert!(err.message().contains("bind password"), "{}", err.message());
    // The fault names the provider and the realm, like every other
    // directory provider configuration error.
    assert!(err.message().contains("ldap-main"), "{}", err.message());
    assert!(err.message().contains("corp"), "{}", err.message());
}

#[test]
fn a_directory_provider_must_be_one_the_sync_can_connect() {
    let mut config = minimal_config();
    config.realms[0].protocols.directory.providers = vec![DirectoryProviderConfig {
        webhook: None,
        id: "ldap-main".to_string(),
        provider_type: "scim".to_string(),
        enabled: true,
        connection: DirectoryConnectionConfig {
            url: "https://dir.example.com".to_string(),
            ..DirectoryConnectionConfig::default()
        },
        sync: DirectorySyncConfig::default(),
        attribute_mapping: DirectoryAttributeMapping::default(),
    }];
    // The sync connects only LDAP and Active Directory providers, so an
    // unsupported type is found when the configuration loads.
    let err = config
        .validate()
        .expect_err("an unsupported provider type is a configuration fault");
    assert!(
        err.message().contains("unsupported type"),
        "{}",
        err.message()
    );

    config.realms[0].protocols.directory.providers[0].provider_type = "ldap".to_string();
    config.realms[0].protocols.directory.providers[0]
        .connection
        .url = "ldap:/dir.example.com".to_string();
    let err = config
        .validate()
        .expect_err("a mistyped URL scheme is a configuration fault");
    assert!(err.message().contains("ldaps://"), "{}", err.message());
}

#[test]
fn the_boolean_or_object_form_names_the_offending_field() {
    // The object form reports an unknown key by name and a wrong type as
    // itself, like every other configuration.
    let err = serde_json::from_value::<OAuthProtocolConfig>(serde_json::json!({
        "dpop": {"unknown_key": true}
    }))
    .expect_err("an unknown key is rejected");
    assert!(err.to_string().contains("unknown_key"), "{err}");
    let err = serde_json::from_value::<OAuthProtocolConfig>(serde_json::json!({
        "dpop": 5
    }))
    .expect_err("a wrong type is rejected");
    assert!(err.to_string().contains("boolean"), "{err}");
    // The boolean form still works.
    let config: OAuthProtocolConfig =
        serde_json::from_value(serde_json::json!({"dpop": true})).expect("the boolean form");
    assert!(config.dpop.enabled);
}

#[test]
fn a_directory_entry_ceiling_must_be_positive() {
    let mut config = minimal_config();
    config.realms[0].protocols.directory.providers = vec![DirectoryProviderConfig {
        webhook: None,
        id: "ldap-main".to_string(),
        provider_type: "ldap".to_string(),
        enabled: true,
        connection: DirectoryConnectionConfig {
            url: "ldaps://dir.example.com".to_string(),
            max_entries: Some(0),
            ..DirectoryConnectionConfig::default()
        },
        sync: DirectorySyncConfig::default(),
        attribute_mapping: DirectoryAttributeMapping::default(),
    }];
    // The ceiling is checked when the configuration loads, so an operator
    // learns about a wrong value before the first sync.
    let err = config
        .validate()
        .expect_err("a ceiling of zero is a configuration fault");
    assert!(err.message().contains("max_entries"), "{}", err.message());
    config.realms[0].protocols.directory.providers[0]
        .connection
        .max_entries = Some(10_000_001);
    config
        .validate()
        .expect("a ceiling above the old limit is accepted");
    config.realms[0].protocols.directory.providers[0]
        .connection
        .max_entries = Some(2_000_000);
    config
        .validate()
        .expect("a ceiling within the range is accepted");
}

#[test]
fn a_directory_page_size_must_be_positive() {
    let mut config = minimal_config();
    config.realms[0].protocols.directory.providers = vec![DirectoryProviderConfig {
        webhook: None,
        id: "ldap-main".to_string(),
        provider_type: "ldap".to_string(),
        enabled: true,
        connection: DirectoryConnectionConfig {
            url: "ldaps://dir.example.com".to_string(),
            page_size: Some(0),
            ..DirectoryConnectionConfig::default()
        },
        sync: DirectorySyncConfig::default(),
        attribute_mapping: DirectoryAttributeMapping::default(),
    }];
    // A page size is checked when the configuration loads, so an operator
    // learns about a wrong value before the first sync.
    let err = config
        .validate()
        .expect_err("a page size of zero is a configuration fault");
    assert!(err.message().contains("page_size"), "{}", err.message());
    config.realms[0].protocols.directory.providers[0]
        .connection
        .page_size = Some(1001);
    config
        .validate()
        .expect("a page size above the old bound is accepted");
    config.realms[0].protocols.directory.providers[0]
        .connection
        .page_size = Some(500);
    config
        .validate()
        .expect("a page size within the range is accepted");
    // The paged-results size is an LDAP INTEGER: i32::MAX is representable,
    // i32::MAX + 1 would encode negative on the wire and is rejected.
    config.realms[0].protocols.directory.providers[0]
        .connection
        .page_size = Some(i32::MAX as u32);
    config
        .validate()
        .expect("the largest representable page size is accepted");
    config.realms[0].protocols.directory.providers[0]
        .connection
        .page_size = Some(i32::MAX as u32 + 1);
    let err = config
        .validate()
        .expect_err("a page size above i32::MAX is not representable");
    assert!(err.message().contains("page_size"), "{}", err.message());
}

#[test]
fn ldap_connect_timeout_must_be_positive_when_set() {
    let mut config = minimal_config();
    config.realms[0].protocols.directory.providers = vec![DirectoryProviderConfig {
        webhook: None,
        id: "ldap-main".to_string(),
        provider_type: "ldap".to_string(),
        enabled: true,
        connection: DirectoryConnectionConfig {
            url: "ldaps://dir.example.com".to_string(),
            ..DirectoryConnectionConfig::default()
        },
        sync: DirectorySyncConfig::default(),
        attribute_mapping: DirectoryAttributeMapping::default(),
    }];
    config.validate().expect("default connect timeout is valid");
    config.realms[0].protocols.directory.providers[0]
        .connection
        .connect_timeout_seconds = Some(0);
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("connect_timeout_seconds"),
        "{}",
        err.message()
    );
    config.realms[0].protocols.directory.providers[0]
        .connection
        .connect_timeout_seconds = None;
    config
        .validate()
        .expect("unset connect timeout falls back to the default");
}
