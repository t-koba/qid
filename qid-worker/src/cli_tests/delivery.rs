use super::audit::append_audit_event;
use super::*;

#[tokio::test]
async fn siem_deliver_command_captures_request_without_network() {
    let dir = temp_dir("siem");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let repo = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    append_audit_event(&repo, "event-1", 100).await;
    drop(repo);
    let request_output = dir.join("siem-request.json");

    let result = run(Args {
        config,
        command: Command::SiemDeliver {
            realm: Some("corp".to_string()),
            endpoint_url: "https://siem.example.com/audit".to_string(),
            request_output: Some(request_output.clone()),
            dry_run: true,
            timeout_seconds: 10,
            limit: 10,
            now: Some(200),
            traceparent: None,
            audit_correlation_id: Some("corr-1".to_string()),
            include_metadata: true,
            actor: "qid-worker".to_string(),
            reason: "scheduled siem delivery".to_string(),
            record_audit_event: false,
            completed_attempts: 0,
            max_attempts: 5,
            base_delay_ms: 1000,
            max_delay_ms: 60000,
        },
    })
    .await
    .expect("siem deliver");

    assert_eq!(result["command"], "audit_siem_deliver");
    assert_eq!(result["report"]["status"], "skipped_dry_run");
    let repo = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    let delivery_id = result["report"]["delivery_id"]
        .as_str()
        .expect("delivery id");
    let queued = repo
        .get_siem_delivery(delivery_id)
        .await
        .expect("queue lookup")
        .expect("queue row");
    assert_eq!(
        queued.status,
        qid_storage::prelude::SiemDeliveryStatus::Pending
    );
    assert_eq!(queued.attempts, 0);
    let captured: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(request_output).expect("captured request"))
            .expect("captured request JSON");
    assert_eq!(captured["method"], "POST");
    assert_eq!(captured["body"]["event_count"], 1);
    assert_eq!(captured["body"]["events"][0]["id"], "event-1");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn notification_deliver_command_writes_request_and_audit() {
    let dir = temp_dir("notification");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let request_output = dir.join("notification-request.json");

    let result = run(Args {
        config,
        command: Command::NotificationDeliver {
            realm: Some("corp".to_string()),
            channel: "email".to_string(),
            provider: "https://mail.example.com/send".to_string(),
            recipient: "alice@example.com".to_string(),
            subject: Some("Verify your email".to_string()),
            body: "Use code 123456".to_string(),
            template_id: Some("email.verify".to_string()),
            data_json: r#"{"code":"123456"}"#.to_string(),
            request_output: Some(request_output.clone()),
            dry_run: true,
            timeout_seconds: 10,
            now: Some(300),
            actor: "qid-worker".to_string(),
            reason: "scheduled notification delivery".to_string(),
            record_audit_event: true,
            completed_attempts: 0,
            max_attempts: 5,
            base_delay_ms: 1000,
            max_delay_ms: 60000,
        },
    })
    .await
    .expect("notification deliver");

    assert_eq!(result["command"], "notification_deliver");
    assert_eq!(result["report"]["status"], "skipped_dry_run");
    assert_eq!(result["report"]["channel"], "email");
    let captured: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(request_output).expect("captured request"))
            .expect("captured request JSON");
    assert_eq!(captured["body"]["channel"], "email");
    assert_eq!(captured["body"]["recipient"], "alice@example.com");
    assert_eq!(captured["body"]["template_id"], "email.verify");

    let refreshed = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    let events = refreshed
        .list_audit_events(Some(&RealmId::from("corp".to_string())), 10)
        .await
        .expect("audit events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "notification.deliver");
    assert_eq!(
        events[0].target_id,
        result["report"]["recipient_hash"]
            .as_str()
            .expect("recipient hash")
    );
    assert!(
        !events[0]
            .metadata_json
            .to_string()
            .contains("alice@example.com")
    );
    assert!(!events[0].metadata_json.to_string().contains("Use code"));
    std::fs::remove_dir_all(&dir).ok();
}
