use super::*;

#[test]
fn accounting_sink_defaults_when_omitted() {
    let parsed: Result<NetworkAaaProtocolConfig, _> = serde_json::from_str("{}");
    assert!(parsed.is_ok(), "{parsed:?}");
    if let Ok(omitted) = parsed {
        assert_eq!(omitted.accounting_sink_queue_capacity, 1024);
        assert_eq!(omitted.accounting_sink_record_timeout_seconds, 5);
        assert_eq!(
            NetworkAaaProtocolConfig::default().accounting_sink_queue_capacity,
            1024
        );
        assert_eq!(
            NetworkAaaProtocolConfig::default().accounting_sink_record_timeout_seconds,
            5
        );
    }
}

#[test]
fn accounting_sink_accepts_positive_overrides() {
    let parsed: Result<NetworkAaaProtocolConfig, _> = serde_json::from_str(
        r#"{"accounting_sink_queue_capacity":2048,"accounting_sink_record_timeout_seconds":10}"#,
    );
    assert!(parsed.is_ok(), "{parsed:?}");
    if let Ok(configured) = parsed {
        assert_eq!(configured.accounting_sink_queue_capacity, 2048);
        assert_eq!(configured.accounting_sink_record_timeout_seconds, 10);
    }
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .network_aaa
        .accounting_sink_queue_capacity = 2048;
    config.realms[0]
        .protocols
        .network_aaa
        .accounting_sink_record_timeout_seconds = 10;
    assert!(config.validate().is_ok(), "{:?}", config.validate().err());
}

#[test]
fn accounting_sink_queue_capacity_is_positive_only() {
    let mut config = minimal_config();
    // Any positive value is deployment policy: the queue allocates only
    // for jobs actually enqueued, so the largest representable capacity
    // is accepted exactly (no channel-construction ceiling).
    config.realms[0]
        .protocols
        .network_aaa
        .accounting_sink_queue_capacity = usize::MAX as u64;
    assert!(config.validate().is_ok());

    config.realms[0]
        .protocols
        .network_aaa
        .accounting_sink_queue_capacity = 0;
    let result = config.validate();
    assert!(result.is_err(), "zero queue capacity must fail validation");
    if let Err(error) = result {
        assert!(
            error.message().contains("accounting_sink_queue_capacity"),
            "{error}"
        );
    }
}

#[test]
fn accounting_sink_rejects_zero_queue_capacity() {
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .network_aaa
        .accounting_sink_queue_capacity = 0;
    let result = config.validate();
    assert!(result.is_err(), "zero queue capacity must fail validation");
    if let Err(error) = result {
        assert!(
            error.message().contains("accounting_sink_queue_capacity"),
            "{error}"
        );
    }
}

#[test]
fn accounting_sink_rejects_zero_record_timeout() {
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .network_aaa
        .accounting_sink_record_timeout_seconds = 0;
    let result = config.validate();
    assert!(result.is_err(), "zero record timeout must fail validation");
    if let Err(error) = result {
        assert!(
            error
                .message()
                .contains("accounting_sink_record_timeout_seconds"),
            "{error}"
        );
    }
}
