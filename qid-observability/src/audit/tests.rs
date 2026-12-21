use super::*;

fn core_event(id: &str, created_at: u64) -> CoreAuditEvent {
    CoreAuditEvent {
        id: id.to_string(),
        realm_id: Some("corp".to_string()),
        actor: "admin@example.com".to_string(),
        action: "user.create".to_string(),
        target_type: "user".to_string(),
        target_id: "usr_1".to_string(),
        reason: "ticket-123".to_string(),
        metadata_json: serde_json::json!({ "email": "user@example.com" }),
        created_at,
        previous_hash: None,
        event_hash: None,
    }
}

#[test]
fn jsonl_export_includes_correlation_and_metadata() {
    let options = AuditExportOptions {
        traceparent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00".into()),
        audit_correlation_id: Some("corr-1".into()),
        ..AuditExportOptions::default()
    };
    let jsonl = export_jsonl(&[core_event("evt-1", 100)], &options).unwrap();
    let line = jsonl.trim_end();
    let value: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(value["schema_version"], "qid.audit.v1");
    assert_eq!(value["metadata"]["email"], "user@example.com");
    assert_eq!(value["otel"]["traceparent"], options.traceparent.unwrap());
    assert_eq!(value["siem"]["audit_correlation_id"], "corr-1");
}

#[test]
fn jsonl_export_can_redact_metadata() {
    let options = AuditExportOptions {
        include_metadata: false,
        ..AuditExportOptions::default()
    };
    let jsonl = export_jsonl(&[core_event("evt-1", 100)], &options).unwrap();
    let value: serde_json::Value = serde_json::from_str(jsonl.trim_end()).unwrap();
    assert_eq!(value["metadata"], serde_json::json!({}));
}

#[test]
fn siem_payload_wraps_records() {
    let payload = siem_webhook_payload(
        &[core_event("evt-1", 100), core_event("evt-2", 200)],
        &AuditExportOptions::default(),
        1700000000,
    );
    assert_eq!(payload["schema_version"], "qid.audit.webhook.v1");
    assert_eq!(payload["event_count"], 2);
    assert_eq!(payload["delivered_at"], 1700000000);
    assert_eq!(payload["events"].as_array().unwrap().len(), 2);
}

#[test]
fn retention_plan_respects_legal_hold() {
    let events = vec![core_event("old", 10), core_event("new", 200)];
    let plan = plan_retention(
        &events,
        200,
        AuditRetentionPolicy {
            retention_days: 0,
            legal_hold: true,
        },
    );
    assert!(plan.legal_hold);
    assert_eq!(plan.expired_ids, Vec::<String>::new());
    assert_eq!(plan.retained_ids, vec!["old", "new"]);
}

#[test]
fn retention_plan_separates_expired_events() {
    let events = vec![core_event("old", 10), core_event("new", 200)];
    let plan = plan_retention(
        &events,
        200,
        AuditRetentionPolicy {
            retention_days: 0,
            legal_hold: false,
        },
    );
    assert_eq!(plan.cutoff_epoch, Some(200));
    assert_eq!(plan.expired_ids, vec!["old"]);
    assert_eq!(plan.retained_ids, vec!["new"]);
}
