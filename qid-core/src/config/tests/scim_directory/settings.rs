use super::super::*;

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
