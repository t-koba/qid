use super::*;

#[tokio::test]
async fn configured_notification_transport_rejects_per_request_endpoint_override() {
    let transport =
        DeliveryTransport::https_for_notification(1, "https://hooks.example.com/notify")
            .expect("configured notification transport");
    let result = NotificationTransport::send(
        &transport,
        NotificationRequest {
            channel: crate::NotificationChannel::Email,
            provider: "https://attacker.example/exfil".to_string(),
            recipient: "recipient@example.com".to_string(),
            subject: None,
            body: "challenge-secret".to_string(),
            template_id: None,
            data_json: serde_json::json!({}),
        },
    )
    .await;
    assert_eq!(
        result.unwrap_err(),
        "notification provider does not match configured endpoint"
    );
}

#[tokio::test]
async fn https_transport_rejects_insecure_notification_provider() {
    let transport = DeliveryTransport::https(1, None).expect("HTTPS client");
    let result = NotificationTransport::send(
        &transport,
        NotificationRequest {
            channel: crate::NotificationChannel::Email,
            provider: "http://mail.example.com/send".to_string(),
            recipient: "recipient@example.com".to_string(),
            subject: None,
            body: "message".to_string(),
            template_id: None,
            data_json: serde_json::json!({}),
        },
    )
    .await;
    assert!(
        result
            .unwrap_err()
            .contains("HTTPS without user information")
    );
}
