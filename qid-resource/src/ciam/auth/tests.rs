use super::*;

#[test]
fn ciam_protection_blocks_bad_ip_and_rate_limits_attempt_bursts() {
    let blocked = evaluate_ciam_protection(
        "corp",
        &CiamProtectionRequest {
            user_id: Some("user-1".to_string()),
            client_id: "web".to_string(),
            action: "login".to_string(),
            ip: Some("203.0.113.10".to_string()),
            asn: Some("64500".to_string()),
            device_id: None,
            user_agent: Some("headless".to_string()),
            known_bad_ip: true,
            automation_signals: vec!["webdriver".to_string()],
            recent_attempts: 3,
            failed_attempts: 1,
            window_seconds: 300,
            now_epoch_seconds: 1_800_000_000,
        },
    );
    assert_eq!(blocked.outcome, CiamProtectionOutcome::Block);
    assert!(blocked.labels.contains(&"known_bad_ip".to_string()));

    let limited = evaluate_ciam_protection(
        "corp",
        &CiamProtectionRequest {
            user_id: Some("user-1".to_string()),
            client_id: "web".to_string(),
            action: "password_reset".to_string(),
            ip: Some("203.0.113.20".to_string()),
            asn: None,
            device_id: Some("device-1".to_string()),
            user_agent: None,
            known_bad_ip: false,
            automation_signals: Vec::new(),
            recent_attempts: 12,
            failed_attempts: 5,
            window_seconds: 120,
            now_epoch_seconds: 1_800_000_000,
        },
    );
    assert_eq!(limited.outcome, CiamProtectionOutcome::RateLimit);
    assert_eq!(limited.retry_after_seconds, Some(120));
    assert!(limited.rate_limit_key.starts_with("ciam_rate_"));
}
