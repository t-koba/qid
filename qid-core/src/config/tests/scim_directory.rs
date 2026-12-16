use super::super::*;
use super::minimal_config;

#[test]
fn scim_bulk_limits_must_be_positive() {
    for key in ["max_bulk_operations", "max_bulk_payload_size_bytes"] {
        let settings = |value| serde_json::json!({ (key): value });
        assert!(serde_json::from_value::<ScimProtocolConfig>(settings(-1)).is_err());

        let mut config = minimal_config();
        config.realms[0].protocols.scim = serde_json::from_value(settings(1)).unwrap();
        config.validate().unwrap();
        config.realms[0].protocols.scim = serde_json::from_value(settings(0)).unwrap();
        let err = config.validate().unwrap_err();
        assert!(err.message().contains(key), "{err}");
        assert!(err.message().contains("greater than zero"), "{err}");
    }
}

#[test]
fn scim_event_callback_allowlist_rejects_unsafe_hosts() {
    let mut config = minimal_config();
    config.realms[0].protocols.scim.enabled = true;
    config.realms[0].protocols.scim.cursor_secret =
        Some("01234567890123456789012345678901".to_string());
    config.realms[0].protocols.scim.event_callback_allowed_hosts =
        vec!["events.example.com".to_string()];
    config.validate().unwrap();

    config.realms[0].protocols.scim.event_callback_allowed_hosts = vec!["localhost".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("event_callback_allowed_hosts"));
}

#[test]
fn the_removed_directory_default_provider_key_is_rejected() {
    // `default_provider_id` named a provider the sync never consulted: every
    // call path requires an explicit provider id. A configuration that still
    // sets it is a configuration error, not a silently ignored key.
    let err = serde_json::from_str::<ProtocolConfig>(
        r#"{"directory":{"default_provider_id":"corp-ldap"}}"#,
    )
    .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("default_provider_id"),
        "the error names the removed key: {err}"
    );
}

#[test]
fn the_removed_directory_sync_keys_are_rejected() {
    // `group_search_filter` and `full_sync_on_start` named behaviour the
    // product never had: there is no group search, and a sync always runs
    // its full pass. A configuration that still sets them is a configuration
    // error, not a silently ignored key.
    for (key, value) in [
        ("group_search_filter", "\"(objectClass=group)\""),
        ("full_sync_on_start", "true"),
    ] {
        let err = serde_json::from_str::<ProtocolConfig>(&format!(
            r#"{{"directory":{{"providers":[{{"id":"corp-ldap","type":"ldap","sync":{{"{key}":{value}}}}}]}}}}"#
        ))
        .expect_err("the removed key is rejected");
        assert!(
            err.to_string().contains(key),
            "the error names the removed key: {err}"
        );
    }
}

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
fn directory_sync_rejects_the_removed_interval_setting() {
    let error = serde_json::from_str::<DirectorySyncConfig>(r#"{"sync_interval_minutes":60}"#)
        .expect_err("unsupported settings must not be silently ignored");
    assert!(error.to_string().contains("unknown field"));
}

fn csv_provider(url: &str) -> DirectoryProviderConfig {
    DirectoryProviderConfig {
        webhook: None,
        id: "hr-csv".to_string(),
        provider_type: "csv".to_string(),
        enabled: true,
        connection: DirectoryConnectionConfig {
            url: url.to_string(),
            ..DirectoryConnectionConfig::default()
        },
        sync: DirectorySyncConfig::default(),
        attribute_mapping: DirectoryAttributeMapping::default(),
    }
}

#[test]
fn a_csv_directory_provider_reads_a_local_file() {
    let mut config = minimal_config();
    config.realms[0].protocols.directory.providers =
        vec![csv_provider("/var/lib/qid/hr/workforce.csv")];
    config
        .validate()
        .expect("a csv provider with defaults is accepted");
}

#[test]
fn a_csv_directory_provider_rejects_unusable_paths() {
    for url in [
        "",
        "   ",
        "ldap://dir.example.com",
        "https://hr.example.com/qid/events",
    ] {
        let mut config = minimal_config();
        config.realms[0].protocols.directory.providers = vec![csv_provider(url)];
        let err = config
            .validate()
            .expect_err("an unusable csv path is a configuration fault");
        assert!(
            err.message().contains("connection.url"),
            "the error names connection.url: {}",
            err.message()
        );
    }
}

#[test]
fn a_csv_directory_provider_rejects_ldap_only_settings() {
    let mut ldap_only = csv_provider("/var/lib/qid/hr/workforce.csv");
    ldap_only.connection.bind_dn = Some("CN=svc".to_string());
    ldap_only.connection.bind_password = Some("secret".to_string());
    ldap_only.connection.base_dn = Some("dc=example,dc=com".to_string());
    ldap_only.connection.page_size = Some(100);
    ldap_only.connection.tls_insecure_skip_verify = true;
    ldap_only.sync.user_search_filter = Some("(objectClass=group)".to_string());
    ldap_only.attribute_mapping.uid = None;
    let mut config = minimal_config();
    config.realms[0].protocols.directory.providers = vec![ldap_only];
    let err = config
        .validate()
        .expect_err("ldap-only settings are a configuration fault for csv");
    // The first rejected key fails the load; each run names the key it hit.
    assert!(
        [
            "bind_dn",
            "base_dn",
            "page_size",
            "tls_insecure_skip_verify",
            "user_search_filter",
            "attribute_mapping"
        ]
        .iter()
        .any(|key| err.message().contains(key)),
        "the error names the ignored key: {}",
        err.message()
    );

    // Each LDAP-only connection key is rejected on its own as well.
    for mutate in [
        "bind_dn",
        "bind_password",
        "base_dn",
        "page_size",
        "connect_timeout_seconds",
        "tls_insecure_skip_verify",
    ] {
        let mut provider = csv_provider("/var/lib/qid/hr/workforce.csv");
        match mutate {
            "bind_dn" => provider.connection.bind_dn = Some("CN=svc".to_string()),
            "bind_password" => provider.connection.bind_password = Some("secret".to_string()),
            "base_dn" => provider.connection.base_dn = Some("dc=example,dc=com".to_string()),
            "page_size" => provider.connection.page_size = Some(100),
            "connect_timeout_seconds" => provider.connection.connect_timeout_seconds = Some(20),
            _ => provider.connection.tls_insecure_skip_verify = true,
        }
        let mut config = minimal_config();
        config.realms[0].protocols.directory.providers = vec![provider];
        let err = config
            .validate()
            .expect_err("an ldap-only connection key is rejected for csv");
        assert!(
            err.message().contains(mutate),
            "the error names {mutate}: {}",
            err.message()
        );
    }
}

#[test]
fn a_csv_directory_provider_rejects_snapshot_deactivation() {
    for deactivate_missing in [None, Some(false)] {
        let mut provider = csv_provider("/var/lib/qid/hr/workforce.csv");
        provider.sync.deactivate_missing = deactivate_missing;
        let mut config = minimal_config();
        config.realms[0].protocols.directory.providers = vec![provider];
        config
            .validate()
            .expect("CSV event batches accept unset or false snapshot deactivation");
    }

    let mut provider = csv_provider("/var/lib/qid/hr/workforce.csv");
    provider.sync.deactivate_missing = Some(true);
    let mut config = minimal_config();
    config.realms[0].protocols.directory.providers = vec![provider];
    let err = config
        .validate()
        .expect_err("CSV must reject an ignored snapshot-deactivation request");
    assert!(
        err.message().contains("sync.deactivate_missing"),
        "{}",
        err.message()
    );
}

#[test]
fn csv_file_byte_limit_defaults_to_eight_mib_and_accepts_positive_u64() {
    let connection: DirectoryConnectionConfig =
        serde_json::from_str(r#"{"url":"hr.csv"}"#).unwrap();
    assert_eq!(connection.max_file_bytes, 8 * 1024 * 1024);
    assert_eq!(
        connection.max_file_bytes,
        DirectoryConnectionConfig::default().max_file_bytes
    );
    let mut config = minimal_config();
    let mut provider = csv_provider("hr.csv");
    provider.connection.max_file_bytes = u64::MAX;
    config.realms[0].protocols.directory.providers = vec![provider];
    config.validate().unwrap();
    config.realms[0].protocols.directory.providers[0]
        .connection
        .max_file_bytes = 0;
    assert!(
        config
            .validate()
            .unwrap_err()
            .message()
            .contains("max_file_bytes")
    );
}

#[test]
fn a_csv_directory_provider_keeps_a_settable_record_ceiling() {
    let mut config = minimal_config();
    let mut provider = csv_provider("/var/lib/qid/hr/workforce.csv");
    provider.connection.max_entries = Some(10);
    config.realms[0].protocols.directory.providers = vec![provider];
    config.validate().expect("a csv record ceiling is accepted");

    let mut config = minimal_config();
    let mut provider = csv_provider("/var/lib/qid/hr/workforce.csv");
    provider.connection.max_entries = Some(0);
    config.realms[0].protocols.directory.providers = vec![provider];
    let err = config
        .validate()
        .expect_err("an unusable csv record ceiling is rejected");
    assert!(err.message().contains("max_entries"), "{}", err.message());
}

#[test]
fn a_csv_directory_provider_accepts_only_default_or_unset_connect_timeout() {
    for timeout in [None, Some(10), Some(0), Some(1), Some(20)] {
        let mut provider = csv_provider("  /var/lib/qid/hr/workforce.csv  ");
        provider.connection.connect_timeout_seconds = timeout;
        let mut config = minimal_config();
        config.realms[0].protocols.directory.providers = vec![provider];
        let result = config.validate();
        if matches!(timeout, None | Some(10)) {
            result.expect("default or unset timeout and trimmed local path accepted");
        } else {
            let err = result.expect_err("custom LDAP timeout rejected for CSV");
            assert!(err.message().contains("connect_timeout_seconds"));
        }
    }
}

#[test]
fn webhook_configuration_requires_positive_limits_disabled_by_default_and_type_specific() {
    use super::protocol::*;
    let mut provider = csv_provider("unused");
    provider.provider_type = "webhook".into();
    provider.connection = Default::default();
    provider.sync = Default::default();
    provider.enabled = false;
    assert!(validate_webhook_provider(&provider).is_ok());
    let limits = DirectoryWebhookConfig::default();
    assert_eq!(limits.max_request_bytes, DEFAULT_HR_MAX_REQUEST_BYTES);
    assert_eq!(limits.max_records, MAX_DIRECTORY_SEARCH_ENTRIES);
    provider.webhook = Some(DirectoryWebhookConfig {
        max_request_bytes: 0,
        ..Default::default()
    });
    assert!(validate_webhook_provider(&provider).is_err());
    provider.webhook = Some(DirectoryWebhookConfig {
        max_request_bytes: DEFAULT_HR_MAX_REQUEST_BYTES + 1,
        ..Default::default()
    });
    assert!(validate_webhook_provider(&provider).is_ok());
    provider.webhook = Some(DirectoryWebhookConfig {
        max_records: 0,
        ..Default::default()
    });
    assert!(validate_webhook_provider(&provider).is_err());
    provider.webhook = Some(DirectoryWebhookConfig {
        max_records: 10_000_001,
        ..Default::default()
    });
    assert!(validate_webhook_provider(&provider).is_ok());
    provider.webhook = Some(DirectoryWebhookConfig {
        max_request_bytes: 1,
        max_records: 1,
    });
    assert!(validate_webhook_provider(&provider).is_ok());
    provider.webhook = Some(DirectoryWebhookConfig {
        max_request_bytes: DEFAULT_HR_MAX_REQUEST_BYTES,
        max_records: 10_000_001,
    });
    assert!(validate_webhook_provider(&provider).is_ok());
    provider.connection.url = "ldap://unused.invalid".into();
    assert!(validate_webhook_provider(&provider).is_err());
    provider.connection = Default::default();
    provider.sync.deactivate_missing = Some(false);
    assert!(validate_webhook_provider(&provider).is_err());
    provider.sync = Default::default();
    provider.attribute_mapping.mail = Some("mailOverride".into());
    assert!(validate_webhook_provider(&provider).is_err());
    for kind in ["csv", "ldap", "active-directory"] {
        provider.provider_type = kind.into();
        assert!(validate_webhook_provider(&provider).is_err());
    }
    let mut config = minimal_config();
    config.realms[0].tenant_id = Some("tenant".into());
    config.realms[0].protocols.directory.enabled = true;
    provider.provider_type = "webhook".into();
    provider.attribute_mapping = Default::default();
    provider.enabled = true;
    config.realms[0].protocols.directory.providers = vec![provider];
    assert!(config.validate().is_ok());
    config.realms[0].tenant_id = None;
    assert!(config.validate().is_err());
    config.realms[0].tenant_id = Some("tenant".into());
    let duplicate = config.realms[0].protocols.directory.providers[0].clone();
    config.realms[0]
        .protocols
        .directory
        .providers
        .push(duplicate);
    assert!(config.validate().is_err());
    // Deserialization does not activate an inbound binding implicitly.
    let dir = std::env::temp_dir().join(format!("qid-webhook-config-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    std::fs::write(&path,"server:\n  listen: 127.0.0.1:0\n  public_base_url: https://id.example.com\nstorage:\n  primary:\n    url: unused.json\nrealms:\n  - id: corp\n    issuer: https://id.example.com/corp\n    protocols:\n      directory:\n        providers:\n          - id: hr\n            type: webhook\n").unwrap();
    let config = QidConfig::from_file(path.to_str().unwrap()).unwrap();
    assert!(!config.realms[0].protocols.directory.providers[0].enabled);
    std::fs::remove_dir_all(dir).unwrap();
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
