use super::super::*;
use super::InMemoryNotificationTransport;
use super::*;

#[tokio::test]
async fn notification_delivery_sends_email_and_records_redacted_audit_event() {
    crate::test_support::with_repo(async |repo, _dir| {
        let transport = InMemoryNotificationTransport::new(202);

        let report = run_notification_delivery_job(
            &repo,
            &transport,
            NotificationDeliveryConfig {
                realm_id: Some("corp".to_string()),
                channel: NotificationChannel::Email,
                provider: "smtp://mail.example.com".to_string(),
                recipient: "alice@example.com".to_string(),
                subject: Some("Verify your email".to_string()),
                body: "Use code 123456".to_string(),
                template_id: Some("email.verify".to_string()),
                data_json: serde_json::json!({"code": "123456"}),
                now_epoch: 300,
                actor: "worker".to_string(),
                reason: "scheduled email delivery".to_string(),
                record_audit_event: true,
                completed_attempts: 0,
                retry_policy: NotificationRetryPolicy::default(),
            },
        )
        .await
        .expect("notification delivery");

        assert_eq!(report.status, NotificationDeliveryStatus::Delivered);
        assert_eq!(report.provider_status, Some(202));
        assert_eq!(report.provider_message_id.as_deref(), Some("msg-1"));
        assert!(report.audit_event_id.is_some());
        let request = {
            let requests = transport.requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            requests[0].clone()
        };
        assert_eq!(request.channel, NotificationChannel::Email);
        assert_eq!(request.recipient, "alice@example.com");
        assert_eq!(request.template_id.as_deref(), Some("email.verify"));

        let events = repo
            .list_audit_events(Some(&"corp".into()), 10)
            .await
            .expect("audit events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, "notification.deliver");
        assert_eq!(events[0].target_id, report.recipient_hash);
        assert_eq!(events[0].metadata_json["channel"], "email");
        assert_eq!(
            events[0].metadata_json["recipient_sha256"],
            report.recipient_hash
        );
        assert!(
            !events[0]
                .metadata_json
                .to_string()
                .contains("alice@example.com")
        );
        assert!(!events[0].metadata_json.to_string().contains("Use code"));
    })
    .await;
}

#[tokio::test]
async fn notification_delivery_push_retry_and_validation_fail_closed() {
    crate::test_support::with_repo(async |repo, _dir| {
        let transport = InMemoryNotificationTransport::new(503);

        let report = run_notification_delivery_job(
            &repo,
            &transport,
            NotificationDeliveryConfig {
                realm_id: Some("corp".to_string()),
                channel: NotificationChannel::Push,
                provider: "apns://team/app".to_string(),
                recipient: "device-token-1".to_string(),
                subject: None,
                body: "Approve sign-in".to_string(),
                template_id: Some("push.approve".to_string()),
                data_json: serde_json::json!({"challenge": "chal-1"}),
                now_epoch: 300,
                actor: "worker".to_string(),
                reason: "scheduled push delivery".to_string(),
                record_audit_event: false,
                completed_attempts: 1,
                retry_policy: NotificationRetryPolicy {
                    max_attempts: 3,
                    base_delay_ms: 500,
                    max_delay_ms: 5_000,
                },
            },
        )
        .await
        .expect("notification delivery");

        assert_eq!(report.status, NotificationDeliveryStatus::FailedRetryable);
        assert_eq!(
            report.retry,
            NotificationRetryDecision {
                retry: true,
                attempt: 2,
                delay_ms: Some(1_000),
                first_error: None,
            }
        );

        let err = run_notification_delivery_job(
            &repo,
            &transport,
            NotificationDeliveryConfig {
                realm_id: Some("corp".to_string()),
                channel: NotificationChannel::Email,
                provider: "smtp://mail.example.com".to_string(),
                recipient: "not-an-email".to_string(),
                subject: None,
                body: "Hello".to_string(),
                template_id: None,
                data_json: serde_json::json!({}),
                now_epoch: 300,
                actor: "worker".to_string(),
                reason: "invalid email delivery".to_string(),
                record_audit_event: true,
                completed_attempts: 0,
                retry_policy: NotificationRetryPolicy::default(),
            },
        )
        .await
        .expect_err("invalid email recipient must fail closed");
        assert!(err.message().contains("email address"));
    })
    .await;
}
