use super::*;

#[test]
fn rust_defaults_match_serde_defaults_for_nested_config() {
    assert_eq!(
        serde_json::from_value::<CorsConfig>(serde_json::json!({})).unwrap(),
        CorsConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<PrimaryStorageConfig>(serde_json::json!({})).unwrap(),
        PrimaryStorageConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<FileStorageConfig>(serde_json::json!({})).unwrap(),
        FileStorageConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<ScimProtocolConfig>(serde_json::json!({})).unwrap(),
        ScimProtocolConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<PasskeyConfig>(serde_json::json!({})).unwrap(),
        PasskeyConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<PasswordConfig>(serde_json::json!({})).unwrap(),
        PasswordConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<TotpConfig>(serde_json::json!({})).unwrap(),
        TotpConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<BrowserSessionConfig>(serde_json::json!({})).unwrap(),
        BrowserSessionConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<RefreshTokenConfig>(serde_json::json!({})).unwrap(),
        RefreshTokenConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<ProxyAssertionConfig>(serde_json::json!({})).unwrap(),
        ProxyAssertionConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<PepDecisionConfig>(serde_json::json!({})).unwrap(),
        PepDecisionConfig::default()
    );
    let decision: PepDecisionConfig =
        serde_json::from_value(serde_json::json!({ "fail_policy": "deny" })).unwrap();
    assert_eq!(decision.fail_policy, "deny");
    let decision: PepDecisionConfig =
        serde_json::from_value(serde_json::json!({ "fail_policy": "allow" })).unwrap();
    assert_eq!(decision.fail_policy, "allow");
    assert_eq!(
        serde_json::from_value::<PepDecisionCacheConfig>(serde_json::json!({})).unwrap(),
        PepDecisionCacheConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<PolicyConfig>(serde_json::json!({})).unwrap(),
        PolicyConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<LogConfig>(serde_json::json!({})).unwrap(),
        LogConfig::default()
    );
    assert_eq!(
        serde_json::from_value::<MetricsConfig>(serde_json::json!({})).unwrap(),
        MetricsConfig::default()
    );
    assert_eq!(PrimaryStorageConfig::default().r#type, "sqlite");
    assert_eq!(ScimProtocolConfig::default().base_path, "/scim/v2");
    assert!(
        ScimProtocolConfig::default()
            .event_callback_allowed_hosts
            .is_empty()
    );
    assert_eq!(MetricsConfig::default().listen, "127.0.0.1:9464");
}

#[test]
fn file_storage_flush_mode_is_validated() {
    let mut config = minimal_config();
    config.storage.file.flush_mode = "interval_ms(250)".to_string();
    config.validate().unwrap();
    assert_eq!(config.storage.file.flush_interval_ms().unwrap(), Some(250));

    config.storage.file.flush_mode = "interval_ms(0)".to_string();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("greater than zero"));
}

#[test]
fn yaml_provider_preserves_serde_yaml_scalar_semantics() {
    // The YAML provider replaces serde_yaml 0.9. Operator configs must keep the
    // same accepted semantics; pin the scalar forms that differ between YAML
    // 1.1 defaults and serde_yaml's YAML 1.2-style inference.
    let value: serde_json::Value = Figment::from(Yaml::string(
        "word: yes\nneg: no\non: on\noff: off\nleading: 012\nunder: 1_000\nnan: .nan\ninf: .inf\ndup: 1\ndup: 2\n",
    ))
    .extract()
    .expect("extract untyped yaml");
    assert_eq!(value["word"], serde_json::json!("yes"));
    assert_eq!(value["neg"], serde_json::json!("no"));
    assert_eq!(value["on"], serde_json::json!("on"));
    assert_eq!(value["off"], serde_json::json!("off"));
    assert_eq!(value["leading"], serde_json::json!("012"));
    assert_eq!(value["under"], serde_json::json!("1_000"));
    assert_eq!(value["nan"], serde_json::Value::Null);
    assert_eq!(value["inf"], serde_json::Value::Null);
    assert_eq!(value["dup"], serde_json::json!(2));
}

#[test]
fn public_url_scheme_falls_back_to_https() {
    assert_eq!(public_url_scheme("http://localhost:8080"), "http");
    for url in [
        "https://id.example.com",
        "ftp://id.example.com",
        "not a url",
        "",
    ] {
        assert_eq!(public_url_scheme(url), "https", "url {url}");
    }
}

#[test]
fn hsts_allows_zero_max_age_as_removal_signal() {
    let mut config = minimal_config();
    config.validate().expect("defaults are valid");
    // RFC 6797 section 6.1.1: enabled with `max-age=0` removes the stored
    // policy, so it is valid configuration.
    config.server.hsts.max_age_seconds = 0;
    config
        .validate()
        .expect("enabled HSTS with max_age_seconds=0 is the removal signal");
    let mut config = minimal_config();
    config.server.hsts.enabled = false;
    config.server.hsts.max_age_seconds = 0;
    config
        .validate()
        .expect("disabled HSTS emits nothing, so its bound is unused");
}
