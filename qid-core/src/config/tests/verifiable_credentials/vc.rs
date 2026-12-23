use super::*;

#[test]
fn vc_max_credential_lifetime_defaults_to_24h() {
    let vc = VcProtocolConfig::default();
    assert_eq!(vc.max_credential_lifetime_seconds, 86400);
    // Missing field in stored config keeps parsing and takes the default.
    let parsed: VcProtocolConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(parsed.max_credential_lifetime_seconds, 86400);
}

#[test]
fn vc_consumer_audiences_are_optional_exact_and_validated() {
    let mut config = minimal_config();
    let parsed: VcProtocolConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert!(parsed.credential_audience.is_none());
    assert!(parsed.status_audience.is_none());
    config.validate().unwrap();
    for name in ["credential_audience", "status_audience"] {
        for value in [
            "",
            " ",
            "\t",
            " api://qid/vc",
            "api://qid/vc ",
            "api://qid/v c",
        ] {
            config.realms[0].protocols.vc =
                serde_json::from_value(serde_json::json!({name: value})).unwrap();
            let error = config.validate().unwrap_err();
            assert!(error.message().contains(name), "{error}");
        }
    }
    config.realms[0].protocols.vc = serde_json::from_value(serde_json::json!({
        "credential_audience": "api://qid/vc",
        "status_audience": "api://qid/vc-status"
    }))
    .unwrap();
    config.validate().unwrap();
    let plan = crate::plan::RuntimePlan::from_config(&config).unwrap();
    let realm = plan.first_realm().unwrap();
    assert_eq!(
        realm.vc_credential_audience.as_deref(),
        Some("api://qid/vc")
    );
    assert_eq!(
        realm.vc_status_audience.as_deref(),
        Some("api://qid/vc-status")
    );
}

#[test]
fn vc_nonce_rate_limit_config_defaults_rejects_zero_and_unknown_fields() {
    use crate::config::protocol::{
        DEFAULT_VC_NONCE_RATE_LIMIT_MAX_ATTEMPTS, DEFAULT_VC_NONCE_RATE_LIMIT_WINDOW_SECONDS,
    };

    let defaults = VcProtocolConfig::default();
    assert_eq!(defaults.nonce_rate_limit_max_attempts, None);
    assert_eq!(defaults.nonce_rate_limit_window_seconds, None);
    assert_eq!(DEFAULT_VC_NONCE_RATE_LIMIT_MAX_ATTEMPTS, 5_000);
    assert_eq!(DEFAULT_VC_NONCE_RATE_LIMIT_WINDOW_SECONDS, 300);

    let configured: VcProtocolConfig = serde_json::from_str(
        r#"{"nonce_rate_limit_max_attempts":2,"nonce_rate_limit_window_seconds":1}"#,
    )
    .unwrap();
    assert_eq!(configured.nonce_rate_limit_max_attempts, Some(2));
    assert_eq!(configured.nonce_rate_limit_window_seconds, Some(1));
    assert!(serde_json::from_str::<VcProtocolConfig>(r#"{"nonce_rate_limit_unknown":1}"#).is_err());

    // Zero is not a usable budget: validation rejects it fail-closed.
    let mut config = minimal_config();
    config.realms[0].protocols.vc.nonce_rate_limit_max_attempts = Some(0);
    let error = config.validate().unwrap_err();
    assert!(
        error
            .message()
            .contains("protocols.vc.nonce_rate_limit_max_attempts"),
        "{error}"
    );
    let mut config = minimal_config();
    config.realms[0]
        .protocols
        .vc
        .nonce_rate_limit_window_seconds = Some(0);
    let error = config.validate().unwrap_err();
    assert!(
        error
            .message()
            .contains("protocols.vc.nonce_rate_limit_window_seconds"),
        "{error}"
    );

    // Positive values validate.
    let mut config = minimal_config();
    config.realms[0].protocols.vc.nonce_rate_limit_max_attempts = Some(2);
    config.realms[0]
        .protocols
        .vc
        .nonce_rate_limit_window_seconds = Some(1);
    config.validate().unwrap();
}
