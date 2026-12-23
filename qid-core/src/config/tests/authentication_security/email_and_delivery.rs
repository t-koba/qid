use super::*;

#[test]
fn email_verification_policy_defaults_and_bounds() {
    let mut config = minimal_config();
    let policy = &config.realms[0].authentication.email_verification;
    assert_eq!(
        (
            policy.ttl_seconds,
            policy.max_attempts,
            policy.max_issuances_per_window,
            policy.issuance_window_seconds
        ),
        (600, 5, 5, 3600)
    );
    for (ttl, attempts, issuances, window) in [
        (1, 1, 1, 1),
        (3600, 10, 100, 86400),
        (3601, 5, 5, 3600),
        (600, 5, 101, 3600),
        (600, 5, 5, 86401),
    ] {
        config.realms[0].authentication.email_verification = EmailVerificationConfig {
            ttl_seconds: ttl,
            max_attempts: attempts,
            max_issuances_per_window: issuances,
            issuance_window_seconds: window,
        };
        config.validate().unwrap();
    }
    for (ttl, attempts, issuances, window) in [
        (0, 5, 5, 3600),
        (600, 0, 5, 3600),
        (600, 5, 0, 3600),
        (600, 5, 5, 0),
    ] {
        config.realms[0].authentication.email_verification = EmailVerificationConfig {
            ttl_seconds: ttl,
            max_attempts: attempts,
            max_issuances_per_window: issuances,
            issuance_window_seconds: window,
        };
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("email_verification")
        );
    }
    assert!(
        serde_json::from_value::<EmailVerificationConfig>(serde_json::json!({"unexpected":1}))
            .is_err()
    );
    let parsed: AuthenticationConfig = serde_json::from_value(serde_json::json!({
        "email_verification":{"ttl_seconds":120,"max_attempts":2}
    }))
    .unwrap();
    assert_eq!(
        (
            parsed.email_verification.ttl_seconds,
            parsed.email_verification.max_attempts,
            parsed.email_verification.max_issuances_per_window,
            parsed.email_verification.issuance_window_seconds
        ),
        (120, 2, 5, 3600)
    );
    for (json, issuances, window) in [
        (serde_json::json!({"max_issuances_per_window": 2}), 2, 3600),
        (serde_json::json!({"issuance_window_seconds": 60}), 5, 60),
    ] {
        let policy: EmailVerificationConfig = serde_json::from_value(json).unwrap();
        assert_eq!((policy.ttl_seconds, policy.max_attempts), (600, 5));
        assert_eq!(
            (
                policy.max_issuances_per_window,
                policy.issuance_window_seconds
            ),
            (issuances, window)
        );
        policy.validate().unwrap();
    }
}
#[test]
fn password_reset_policy_and_notification_capacity_defaults_and_bounds() {
    let mut config = minimal_config();
    assert_eq!(
        config.realms[0].authentication.password_reset,
        PasswordResetConfig::default()
    );
    let notification: ServerNotificationConfig = serde_json::from_value(serde_json::json!({
        "provider":"https://delivery.example.com"
    }))
    .unwrap();
    assert_eq!(notification.max_concurrent_deliveries, 16);
    config.server.notification = Some(notification);
    for (ttl, max, window, valid) in [
        (900, 5, 3600, true),
        (1, 1, 1, true),
        (1800, u32::MAX, 86400, true),
        (1801, 5, 3600, true),
        (900, 5, 86401, true),
        (0, 5, 3600, false),
        (900, 0, 3600, false),
        (900, 5, 0, false),
    ] {
        config.realms[0].authentication.password_reset = PasswordResetConfig {
            ttl_seconds: ttl,
            max_issuances_per_window: max,
            issuance_window_seconds: window,
        };
        assert_eq!(config.validate().is_ok(), valid, "{ttl}/{max}/{window}");
    }
    config.realms[0].authentication.password_reset = PasswordResetConfig::default();
    for (limit, valid) in [
        (0, false),
        (1, true),
        (16, true),
        (1024, true),
        (1025, true),
        (usize::MAX, true),
    ] {
        config
            .server
            .notification
            .as_mut()
            .unwrap()
            .max_concurrent_deliveries = limit;
        assert_eq!(config.validate().is_ok(), valid, "{limit}");
    }
    assert!(
        serde_json::from_value::<PasswordResetConfig>(serde_json::json!({"unknown":1})).is_err()
    );
}
#[test]
fn email_magic_link_defaults_validation_and_runtime_policy() {
    let mut config = minimal_config();
    let policy = &config.realms[0].authentication.email_magic_link;
    assert!(!policy.enabled);
    assert_eq!(
        (
            policy.ttl_seconds,
            policy.max_attempts,
            policy.max_issuances_per_window,
            policy.issuance_window_seconds
        ),
        (600, 5, 5, 3600)
    );
    config.realms[0].authentication.email_magic_link.enabled = true;
    assert!(config.validate().is_err());
    config.server.notification = Some(ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 1,
    });
    config.validate().unwrap();
    let mut collision = config.clone();
    let mut other = collision.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://id.example.com/realms/other".into();
    other.sessions.browser.cookie_name = EMAIL_MAGIC_LINK_BINDING_COOKIE_NAME.into();
    collision.realms.push(other);
    assert!(collision.validate().is_err());
    let plan = crate::plan::RuntimePlan::from_config(&config).unwrap();
    assert!(plan.realms[0].email_magic_link.enabled);
    for id in [".", ".."] {
        let mut bad = config.clone();
        bad.realms[0].id = id.into();
        assert!(bad.validate().is_err());
    }
    for base in [
        "http://id.example.com",
        "https://user@id.example.com",
        "https://id.example.com/?query",
        "https://id.example.com/#fragment",
    ] {
        let mut bad = config.clone();
        bad.server.public_base_url = base.into();
        assert!(bad.validate().is_err(), "{base}");
    }
    for (ttl, attempts, issuances, window) in [
        (3601, 5, 5, 3600),
        (600, 21, 5, 3600),
        (600, 5, 101, 3600),
        (600, 5, 5, 86401),
    ] {
        let policy = EmailMagicLinkConfig {
            enabled: false,
            ttl_seconds: ttl,
            max_attempts: attempts,
            max_issuances_per_window: issuances,
            issuance_window_seconds: window,
        };
        assert!(policy.validate().is_ok());
    }
    for (ttl, attempts, issuances, window) in [
        (0, 5, 5, 3600),
        (600, 0, 5, 3600),
        (600, 5, 0, 3600),
        (600, 5, 5, 0),
    ] {
        let policy = EmailMagicLinkConfig {
            enabled: false,
            ttl_seconds: ttl,
            max_attempts: attempts,
            max_issuances_per_window: issuances,
            issuance_window_seconds: window,
        };
        assert!(policy.validate().is_err());
    }
    for path in [
        "/verify",
        "//:realm/verify",
        "/:realm/../verify",
        "/:realm/verify?redirect=x",
        "/:realm/:realm",
        "/:realm/:other",
        "/:realm/%2fverify",
        "/:realm/*tail",
    ] {
        let mut bad = config.clone();
        bad.server.paths.auth_email_magic_link_verify = path.into();
        assert!(bad.validate().is_err(), "{path}");
    }
    let paths: ServerPaths = serde_json::from_value(serde_json::json!({
        "auth_email_magic_link_send": "/mail/:realm/send", "auth_email_magic_link_verify": "/mail/:realm/verify"
    })).unwrap();
    config.server.paths = paths;
    config.validate().unwrap();
    let auth: AuthenticationConfig =
        serde_json::from_value(serde_json::json!({"email_magic_link": {"enabled": true}})).unwrap();
    assert_eq!(auth.email_magic_link.ttl_seconds, 600);
    assert!(
        serde_json::from_value::<AuthenticationConfig>(
            serde_json::json!({"email_magic_link": {"redirect_url": "https://evil.example"}})
        )
        .is_err()
    );
}
#[test]
fn sms_recovery_defaults_validation_and_redaction() {
    let mut config = minimal_config();
    let policy = &config.realms[0].authentication.mfa.sms_recovery;
    assert!(!policy.enabled && policy.destinations.is_empty());
    assert_eq!(
        (
            policy.ttl_seconds,
            policy.max_attempts,
            policy.max_issuances_per_window,
            policy.issuance_window_seconds
        ),
        (300, 5, 5, 3600)
    );
    config.realms[0].authentication.mfa.sms_recovery.enabled = true;
    assert!(config.validate().is_err());
    config.server.notification = Some(ServerNotificationConfig {
        provider: "https://notify.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 1,
    });
    config.realms[0]
        .authentication
        .mfa
        .sms_recovery
        .destinations
        .insert("account".into(), "+12025550123".into());
    config.validate().unwrap();
    let plan = crate::plan::RuntimePlan::from_config(&config).unwrap();
    assert!(plan.realms[0].mfa.sms_recovery.enabled);
    assert!(
        !format!("{:?}", config.realms[0].authentication.mfa.sms_recovery).contains("+12025550123")
    );
    for base in [
        "http://id.example.com",
        "https://u:p@id.example.com",
        "https://id.example.com/?query",
        "https://id.example.com/#fragment",
    ] {
        let mut bad = config.clone();
        bad.server.public_base_url = base.into();
        assert!(bad.validate().is_err());
    }
    // Any positive deployment policy loads, including windows above the
    // previously documented ceiling.
    for window in [86401, u64::MAX] {
        let mut wide = config.clone();
        wide.realms[0]
            .authentication
            .mfa
            .sms_recovery
            .issuance_window_seconds = window;
        assert!(wide.validate().is_ok());
    }
    for case in [
        "ttl",
        "attempts",
        "issuances",
        "window",
        "destination",
        "cookie",
    ] {
        let mut bad = config.clone();
        let p = &mut bad.realms[0].authentication.mfa.sms_recovery;
        match case {
            "ttl" => p.ttl_seconds = 0,
            "attempts" => p.max_attempts = 0,
            "issuances" => p.max_issuances_per_window = 0,
            "window" => p.issuance_window_seconds = 0,
            "destination" => {
                p.destinations
                    .insert("account".into(), "request supplied phone".into());
            }
            _ => {
                bad.realms[0].sessions.browser.cookie_name = SMS_RECOVERY_BINDING_COOKIE_NAME.into()
            }
        }
        assert!(bad.validate().is_err());
    }
    let mfa: MfaConfig =
        serde_json::from_value(serde_json::json!({"sms_recovery":{"enabled":true}})).unwrap();
    assert!(mfa.sms_recovery.enabled);
    assert!(
        serde_json::from_value::<MfaConfig>(
            serde_json::json!({"sms_recovery":{"phone":"untrusted"}})
        )
        .is_err()
    );
}
