use super::*;
use qid_core::config::VcProtocolConfig;

fn empty_budgets() -> Budgets {
    RwLock::new(HashMap::new())
}

fn vc_config(max: u32, window: u64) -> VcProtocolConfig {
    VcProtocolConfig {
        nonce_rate_limit_max_attempts: Some(max),
        nonce_rate_limit_window_seconds: Some(window),
        ..VcProtocolConfig::default()
    }
}

#[test]
fn configured_attempts_pass_and_the_next_is_rejected_without_internals() {
    let budgets = empty_budgets();
    let config = vc_config(2, 60);
    assert!(enforce_in(&budgets, "realm-limit-a", &config, 1_700_000_000).is_ok());
    assert!(enforce_in(&budgets, "realm-limit-a", &config, 1_700_000_000).is_ok());

    let error = enforce_in(&budgets, "realm-limit-a", &config, 1_700_000_000).unwrap_err();
    assert_eq!(error.status_code(), 429);
    assert_eq!(
        error.message(),
        format!("too many requests: {DENIED_MESSAGE}")
    );
    let message = error.message().to_ascii_lowercase();
    assert!(!message.contains("budget"));
    assert!(!message.contains("rate"));
    assert!(!message.contains("limit"));
    assert!(!message.contains("window"));
    assert!(!message.contains("realm-limit-a"));
}

#[test]
fn each_configured_realm_has_an_independent_counter() {
    let budgets = empty_budgets();
    let now = 1_700_000_000;
    let config = vc_config(1, 60);
    assert!(enforce_in(&budgets, "realm-limit-b", &config, now).is_ok());
    assert!(enforce_in(&budgets, "realm-limit-b", &config, now).is_err());
    assert!(enforce_in(&budgets, "realm-limit-c", &config, now).is_ok());
}

#[test]
fn expired_window_allows_attempts_again_at_explicit_times() {
    let budgets = empty_budgets();
    let config = vc_config(1, 60);
    let now = 1_700_000_000;
    assert!(enforce_in(&budgets, "realm-limit-expiry", &config, now).is_ok());
    assert_eq!(
        enforce_in(&budgets, "realm-limit-expiry", &config, now)
            .unwrap_err()
            .status_code(),
        429
    );
    assert!(enforce_in(&budgets, "realm-limit-expiry", &config, now + 61).is_ok());
}

#[test]
fn a_fresh_budget_map_starts_with_empty_counters() {
    let config = vc_config(1, 60);
    let now = 1_700_000_000;
    let old = empty_budgets();
    assert!(enforce_in(&old, "realm-lifetime", &config, now).is_ok());
    assert!(enforce_in(&old, "realm-lifetime", &config, now).is_err());

    // A new state (and its new configuration) starts with fresh budgets.
    let fresh = empty_budgets();
    assert!(enforce_in(&fresh, "realm-lifetime", &config, now).is_ok());
}

#[test]
fn missing_configuration_falls_back_to_the_documented_defaults() {
    let budgets = empty_budgets();
    let config = VcProtocolConfig::default();
    assert_eq!(
        config.nonce_rate_limit_max_attempts, None,
        "absent attempts must mean the documented default"
    );
    assert_eq!(
        config.nonce_rate_limit_window_seconds, None,
        "absent window must mean the documented default"
    );
    assert_eq!(DEFAULT_VC_NONCE_RATE_LIMIT_MAX_ATTEMPTS, 5_000);
    assert_eq!(DEFAULT_VC_NONCE_RATE_LIMIT_WINDOW_SECONDS, 300);
    // One admission under real defaults spends nothing observable here;
    // the check is that defaults construct a usable budget.
    assert!(enforce_in(&budgets, "realm-defaults", &config, 1_700_000_000).is_ok());
}
