use super::super::*;
use super::*;
use super::{CapturingTransport, seed_audit_event};

#[tokio::test]
async fn siem_delivery_posts_payload_and_records_audit_event() {
    crate::test_support::with_repo(async |repo, _dir| {
        seed_audit_event(&repo, "event-1", 100).await;
        let transport = CapturingTransport::new(202);

        let report = run_audit_siem_delivery_job(
            &repo,
            &transport,
            AuditSiemDeliveryConfig {
                realm_id: Some("corp".to_string()),
                endpoint_url: "https://siem.example.com/audit".to_string(),
                limit: 10,
                now_epoch: 200,
                traceparent: Some(
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00".to_string(),
                ),
                audit_correlation_id: Some("corr-1".to_string()),
                include_metadata: true,
                actor: "worker".to_string(),
                reason: "scheduled siem delivery".to_string(),
                record_audit_event: true,
                completed_attempts: 0,
                retry_policy: AuditSiemRetryPolicy::default(),
            },
        )
        .await
        .unwrap();

        assert_eq!(report.status, AuditSiemDeliveryStatus::Delivered);
        assert_eq!(report.event_count, 1);
        assert_eq!(report.http_status, Some(202));
        assert!(report.audit_event_id.is_some());
        let request = {
            let requests = transport.requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            requests[0].clone()
        };
        assert_eq!(request.method, "POST");
        assert_eq!(request.headers["content-type"], "application/json");
        assert_eq!(request.headers["x-qid-audit-correlation-id"], "corr-1");
        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["schema_version"], "qid.audit.webhook.v1");
        assert_eq!(body["event_count"], 1);
        assert_eq!(body["events"][0]["id"], "event-1");
        assert_eq!(
            repo.list_audit_events(Some(&"corp".into()), 10)
                .await
                .unwrap()
                .len(),
            2
        );
    })
    .await;
}

#[tokio::test]
async fn siem_delivery_marks_retryable_failure() {
    crate::test_support::with_repo(async |repo, _dir| {
        seed_audit_event(&repo, "event-1", 100).await;
        let transport = CapturingTransport::new(503);

        let report = run_audit_siem_delivery_job(
            &repo,
            &transport,
            AuditSiemDeliveryConfig {
                realm_id: Some("corp".to_string()),
                endpoint_url: "https://siem.example.com/audit".to_string(),
                limit: 10,
                now_epoch: 200,
                traceparent: None,
                audit_correlation_id: None,
                include_metadata: false,
                actor: "worker".to_string(),
                reason: "scheduled siem delivery".to_string(),
                record_audit_event: false,
                completed_attempts: 1,
                retry_policy: AuditSiemRetryPolicy {
                    max_attempts: 3,
                    base_delay_ms: 1_000,
                    max_delay_ms: 10_000,
                },
            },
        )
        .await
        .unwrap();

        assert_eq!(report.status, AuditSiemDeliveryStatus::FailedRetryable);
        let delivery_id = report.delivery_id.as_ref().expect("delivery id");
        let queued = repo
            .get_siem_delivery(delivery_id)
            .await
            .expect("SIEM delivery lookup")
            .expect("SIEM delivery queued");
        assert_eq!(queued.status, SiemDeliveryStatus::Pending);
        assert_eq!(queued.attempts, 2);
        assert_eq!(queued.next_retry_at, Some(202));
        assert_eq!(
            report.retry,
            AuditSiemRetryDecision {
                retry: true,
                attempt: 2,
                delay_ms: Some(2_000),
                first_error: None,
            }
        );
    })
    .await;
}

#[tokio::test]
async fn siem_delivery_marks_dead_after_retry_budget_is_exhausted() {
    crate::test_support::with_repo(async |repo, _dir| {
        seed_audit_event(&repo, "event-1", 100).await;
        let transport = CapturingTransport::new(503);

        let report = run_audit_siem_delivery_job(
            &repo,
            &transport,
            AuditSiemDeliveryConfig {
                realm_id: Some("corp".to_string()),
                endpoint_url: "https://siem.example.com/audit".to_string(),
                limit: 10,
                now_epoch: 200,
                traceparent: None,
                audit_correlation_id: None,
                include_metadata: false,
                actor: "worker".to_string(),
                reason: "scheduled siem delivery".to_string(),
                record_audit_event: false,
                completed_attempts: 2,
                retry_policy: AuditSiemRetryPolicy {
                    max_attempts: 3,
                    base_delay_ms: 1_000,
                    max_delay_ms: 10_000,
                },
            },
        )
        .await
        .unwrap();

        assert_eq!(report.status, AuditSiemDeliveryStatus::FailedPermanent);
        let queued = repo
            .get_siem_delivery(report.delivery_id.as_ref().expect("delivery id"))
            .await
            .expect("SIEM delivery lookup")
            .expect("SIEM delivery queued");
        assert_eq!(queued.status, SiemDeliveryStatus::Dead);
        assert_eq!(queued.attempts, 3);
        assert_eq!(queued.next_retry_at, None);
    })
    .await;
}

#[tokio::test]
async fn siem_redrive_sends_persistent_payload_and_marks_delivered() {
    crate::test_support::with_repo(async |repo, _dir| {
        seed_audit_event(&repo, "event-1", 100).await;
        let failing_transport = CapturingTransport::new(503);
        let failed = run_audit_siem_delivery_job(
            &repo,
            &failing_transport,
            AuditSiemDeliveryConfig {
                realm_id: Some("corp".to_string()),
                endpoint_url: "https://siem.example.com/audit".to_string(),
                limit: 10,
                now_epoch: 200,
                traceparent: None,
                audit_correlation_id: None,
                include_metadata: false,
                actor: "worker".to_string(),
                reason: "scheduled siem delivery".to_string(),
                record_audit_event: false,
                completed_attempts: 2,
                retry_policy: AuditSiemRetryPolicy {
                    max_attempts: 3,
                    base_delay_ms: 1_000,
                    max_delay_ms: 10_000,
                },
            },
        )
        .await
        .unwrap();
        let delivery_id = failed.delivery_id.expect("delivery id");

        let successful_transport = CapturingTransport::new(202);
        let redriven = run_audit_siem_redrive_job(
            &repo,
            &successful_transport,
            AuditSiemRedriveConfig {
                delivery_id: delivery_id.clone(),
                now_epoch: 300,
                actor: "worker".to_string(),
                reason: "scheduled siem redrive".to_string(),
                record_audit_event: false,
                retry_policy: AuditSiemRetryPolicy::default(),
            },
        )
        .await
        .unwrap();

        assert_eq!(redriven.status, AuditSiemDeliveryStatus::Delivered);
        let queued = repo
            .get_siem_delivery(&delivery_id)
            .await
            .expect("SIEM delivery lookup")
            .expect("SIEM delivery queued");
        assert_eq!(queued.status, SiemDeliveryStatus::Delivered);
        assert_eq!(queued.attempts, 4);
        assert_eq!(queued.next_retry_at, None);
        let requests = successful_transport.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["events"][0]["id"], "event-1");
    })
    .await;
}
