#[test]
fn rejected_or_unsupported_worker_reports_make_the_command_exit_nonzero() {
    for status in ["rejected", "unsupported_actions"] {
        let report = serde_json::json!({"command": "key_rotation", "report": {"status": status}});
        assert!(
            crate::sync::sync_failed(&report),
            "status {status} must fail"
        );
    }
    for status in ["ready", "action_required", "executed"] {
        let report = serde_json::json!({"command": "key_rotation", "report": {"status": status}});
        assert!(
            !crate::sync::sync_failed(&report),
            "status {status} must pass"
        );
    }
    assert_eq!(
        serde_json::to_value(crate::KeyRotationPlanningJobStatus::Rejected).expect("status"),
        "rejected"
    );
    assert_eq!(
        serde_json::to_value(crate::KeyRotationExecutionJobStatus::UnsupportedActions)
            .expect("status"),
        "unsupported_actions"
    );
}

#[test]
fn failed_delivery_reports_make_the_command_exit_nonzero() {
    for status in [
        crate::AuditSiemDeliveryStatus::FailedRetryable,
        crate::AuditSiemDeliveryStatus::FailedPermanent,
    ] {
        let status = serde_json::to_value(status).expect("status serializes");
        let report =
            serde_json::json!({"command": "audit_siem_deliver", "report": {"status": status}});
        assert!(
            crate::sync::sync_failed(&report),
            "status {status} must fail"
        );
    }
    for status in [
        crate::NotificationDeliveryStatus::FailedRetryable,
        crate::NotificationDeliveryStatus::FailedPermanent,
    ] {
        let status = serde_json::to_value(status).expect("status serializes");
        let report =
            serde_json::json!({"command": "notification_deliver", "report": {"status": status}});
        assert!(
            crate::sync::sync_failed(&report),
            "status {status} must fail"
        );
    }
    let delivered = serde_json::json!({
        "command": "audit_siem_redrive",
        "report": {"status": crate::AuditSiemDeliveryStatus::Delivered}
    });
    assert!(!crate::sync::sync_failed(&delivered));
    let skipped = serde_json::json!({
        "command": "audit_siem_deliver",
        "report": {"status": crate::AuditSiemDeliveryStatus::SkippedDryRun}
    });
    assert!(!crate::sync::sync_failed(&skipped));
}

#[test]
fn a_failed_directory_sync_makes_the_command_exit_nonzero() {
    let status =
        serde_json::to_value(crate::DirectorySyncJobStatus::Failed).expect("the status serializes");
    assert_eq!(status, "failed");
    let failed = serde_json::json!({
        "command": "directory_sync",
        "report": {"status": status, "errors": ["provider missing-provider not found"]}
    });
    assert!(crate::sync::sync_failed(&failed));
    let audit_failure = serde_json::json!({
        "command": "directory_sync",
        "report": {
            "status": "completed",
            "errors": ["failed to persist directory sync audit event"]
        }
    });
    assert!(crate::sync::sync_failed(&audit_failure));
    let skipped = serde_json::json!({
        "command": "directory_sync",
        "report": {"status": "skipped_disabled", "errors": []}
    });
    assert!(!crate::sync::sync_failed(&skipped));
    let other = serde_json::json!({"command": "audit_retention_evaluate"});
    assert!(!crate::sync::sync_failed(&other));
}
