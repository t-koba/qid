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

#[test]
fn password_reset_token_is_single_use_short_ttl_and_device_bound() {
    let req = PasswordResetIssueRequest {
        user_id: "user-1".to_string(),
        device_id: Some("device-1".to_string()),
    };
    let issued = issue_password_reset("corp", &req, 900).unwrap();
    let challenge = issued.challenge;
    let material = issued.delivery_secret;
    let record = PasswordResetToken {
        id: challenge.id.clone(),
        realm_id: "corp".to_string(),
        user_id: "user-1".to_string(),
        token_hash: issued.token_hash,
        device_id: Some("device-1".to_string()),
        risk_json: serde_json::json!({"score": 10}),
        expires_at_epoch_seconds: challenge.expires_at_epoch_seconds,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 1_800_000_000,
    };

    consume_password_reset(
        &record,
        &PasswordResetConsumeRequest {
            token_id: challenge.id.clone(),
            token: material.clone(),
            device_id: Some("device-1".to_string()),
            new_password: "new-secure-password".to_string(),
            now_epoch_seconds: 1_800_000_100,
        },
    )
    .unwrap();

    let err = consume_password_reset(
        &record,
        &PasswordResetConsumeRequest {
            token_id: challenge.id,
            token: material,
            device_id: Some("other-device".to_string()),
            new_password: "new-secure-password".to_string(),
            now_epoch_seconds: 1_800_000_100,
        },
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "bad request: device_mismatch");
}
