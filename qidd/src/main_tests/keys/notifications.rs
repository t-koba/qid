use super::*;

#[test]
fn notification_transport_composes_https_and_rejects_bad_provider() {
    assert!(
        compose_notification_transport(&minimal_config())
            .expect("absent notification composes")
            .is_none()
    );
    let mut config = minimal_config();
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://hooks.example.com/notify".to_string(),
        timeout_seconds: 5,
        max_concurrent_deliveries: 16,
    });
    assert!(
        compose_notification_transport(&config)
            .expect("https notification composes")
            .is_some()
    );

    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://hooks.example.com/notify".to_string(),
        timeout_seconds: 0,
        max_concurrent_deliveries: 16,
    });
    assert!(compose_notification_transport(&config).is_err());

    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "http://hooks.example.com/notify".to_string(),
        timeout_seconds: 5,
        max_concurrent_deliveries: 16,
    });
    let err = match compose_notification_transport(&config) {
        Ok(_) => panic!("http must fail"),
        Err(err) => err,
    };
    assert!(!err.to_string().contains("secret"));

    for provider in [
        "https://hooks.example.com/notify?access_token=secret",
        "https://hooks.example.com/notify#fragment",
        " https://hooks.example.com/notify",
    ] {
        config.server.notification = Some(qid_core::config::ServerNotificationConfig {
            provider: provider.to_string(),
            timeout_seconds: 5,
            max_concurrent_deliveries: 16,
        });
        assert!(compose_notification_transport(&config).is_err());
    }
}
