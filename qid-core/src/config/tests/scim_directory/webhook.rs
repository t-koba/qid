use super::super::*;
use super::*;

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
