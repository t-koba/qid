use super::*;

#[test]
fn server_notification_is_absent_by_default() {
    let config = minimal_config();
    assert!(config.server.notification.is_none());
    config.validate().expect("minimal config validates");
}

#[test]
fn server_notification_accepts_supported_providers() {
    for provider in [
        "https://hooks.example.com/notify",
        "smtp://mail.example.com",
        "smtps://mail.example.com:465",
    ] {
        let mut config = minimal_config();
        config.server.notification = Some(ServerNotificationConfig {
            provider: provider.to_string(),
            timeout_seconds: 10,
            max_concurrent_deliveries: 16,
        });
        config.validate().expect("supported provider validates");
    }
}

#[test]
fn server_notification_rejects_invalid_provider_and_timeout() {
    for provider in [
        "",
        "not-a-url",
        "http://hooks.example.com/notify",
        "ftp://hooks.example.com/notify",
        "https://user:secret@hooks.example.com/notify",
        "https://hooks.example.com/notify?access_token=secret",
        "https://hooks.example.com/notify#fragment",
        " https://hooks.example.com/notify",
        "smtp://user:secret@mail.example.com",
        "smtp://mail.example.com?tls=required",
        "smtp://mail.example.com#fragment",
        "smtp://mail.example.com/ehlo",
        "smtp://",
    ] {
        let mut config = minimal_config();
        config.server.notification = Some(ServerNotificationConfig {
            provider: provider.to_string(),
            timeout_seconds: 10,
            max_concurrent_deliveries: 16,
        });
        let message = config
            .validate()
            .expect_err("invalid provider must fail")
            .to_string();
        assert!(
            message.contains("server.notification.provider"),
            "unexpected message for {provider:?}: {message}"
        );
        assert!(
            !message.contains("secret"),
            "notification error must not echo credentials: {message}"
        );
    }
    let mut config = minimal_config();
    config.server.notification = Some(ServerNotificationConfig {
        provider: "https://hooks.example.com/notify".to_string(),
        timeout_seconds: 0,
        max_concurrent_deliveries: 16,
    });
    let message = config
        .validate()
        .expect_err("zero timeout must fail")
        .to_string();
    assert!(message.contains("server.notification.timeout_seconds"));
}

#[test]
fn server_notification_debug_redacts_provider_url() {
    let notification = ServerNotificationConfig {
        provider: "https://hooks.example.com/path-secret".to_string(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 16,
    };
    let debug = format!("{notification:?}");
    assert!(!debug.contains("path-secret"));
    assert!(debug.contains("<redacted>"));
}
