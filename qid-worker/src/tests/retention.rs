use super::super::*;
use super::*;
use super::{InMemoryWormArchive, seed_audit_event};

#[tokio::test]
async fn retention_job_records_evaluation_event() {
    crate::test_support::with_repo(async |repo, _dir| {
        seed_audit_event(&repo, "old", 10).await;
        seed_audit_event(&repo, "new", 200).await;
        repo.set_audit_retention_config(&AuditRetentionConfig {
            realm_id: Some("corp".to_string()),
            retention_days: 0,
            legal_hold: false,
            updated_by: "admin@example.com".to_string(),
            reason: "ticket-1".to_string(),
            updated_at: 199,
        })
        .await
        .unwrap();

        let report = run_audit_retention_job(
            &repo,
            AuditRetentionJobConfig {
                realm_id: Some("corp".to_string()),
                actor: "worker".to_string(),
                reason: "scheduled retention evaluation".to_string(),
                now_epoch: 200,
                record_audit_event: true,
            },
        )
        .await
        .unwrap();

        assert_eq!(report.status, AuditRetentionJobStatus::Evaluated);
        assert_eq!(
            report.plan.as_ref().unwrap().expired_event_ids,
            vec!["old".to_string()]
        );
        assert!(report.audit_event_id.is_some());
        let events = repo
            .list_audit_events(Some(&"corp".into()), 10)
            .await
            .unwrap();
        assert_eq!(events.len(), 3);
        assert!(
            repo.verify_audit_chain(Some(&"corp".into()))
                .await
                .unwrap()
                .valid
        );
    })
    .await;
}

#[tokio::test]
async fn retention_job_skips_when_policy_is_missing() {
    crate::test_support::with_repo(async |repo, _dir| {
        seed_audit_event(&repo, "event", 100).await;

        let report = run_audit_retention_job(
            &repo,
            AuditRetentionJobConfig {
                realm_id: Some("corp".to_string()),
                actor: "worker".to_string(),
                reason: "scheduled retention evaluation".to_string(),
                now_epoch: 200,
                record_audit_event: true,
            },
        )
        .await
        .unwrap();

        assert_eq!(report.status, AuditRetentionJobStatus::SkippedNoPolicy);
        assert!(report.audit_event_id.is_none());
        assert_eq!(
            repo.list_audit_events(Some(&"corp".into()), 10)
                .await
                .unwrap()
                .len(),
            1
        );
    })
    .await;
}

#[tokio::test]
async fn retention_execution_requires_archive_before_ready() {
    use sqlx::{Connection, SqliteConnection};

    crate::test_support::with_repo(async |repo, dir| {
        let mut fixture =
            SqliteConnection::connect(&format!("sqlite:{}", dir.join("test.db").display()))
                .await
                .unwrap();
        // Avoid repeated scans for the chain tip while seeding the large fixture.
        sqlx::query("CREATE INDEX fixture_audit_previous_hash ON audit_events(previous_hash)")
            .execute(&mut fixture)
            .await
            .unwrap();
        seed_audit_event(&repo, "old", 10).await;
        for i in 0..1_000 {
            seed_audit_event(&repo, &format!("retained-{i:04}"), 200).await;
        }
        sqlx::query("DROP INDEX fixture_audit_previous_hash")
            .execute(&mut fixture)
            .await
            .unwrap();
        fixture.close().await.unwrap();
        repo.set_audit_retention_config(&AuditRetentionConfig {
            realm_id: Some("corp".to_string()),
            retention_days: 0,
            legal_hold: false,
            updated_by: "admin@example.com".to_string(),
            reason: "ticket-2".to_string(),
            updated_at: 199,
        })
        .await
        .unwrap();
        let archive = InMemoryWormArchive::default();

        let report = run_audit_retention_execution_job(
            &repo,
            &archive,
            AuditRetentionExecutionConfig {
                realm_id: Some("corp".to_string()),
                now_epoch: 200,
                actor: "worker".to_string(),
                reason: "scheduled retention execution".to_string(),
                archive_required: true,
                include_metadata_in_archive: true,
                record_audit_event: true,
                timestamp: None,
            },
            None,
        )
        .await
        .unwrap();

        assert_eq!(report.status, AuditRetentionExecutionStatus::Ready);
        assert_eq!(report.purge_event_ids, vec!["old".to_string()]);
        let archive_report = report.archive_report.unwrap();
        assert_eq!(archive_report.event_count, 1_001);
        assert!(report.audit_event_id.is_some());
        assert!(
            repo.verify_audit_chain(Some(&"corp".into()))
                .await
                .unwrap()
                .valid
        );
        let objects = archive.objects.borrow();
        assert_eq!(objects.len(), 2);
        let body = &objects[&archive_report.body_object.unwrap().key].body;
        assert!(std::str::from_utf8(body).unwrap().lines().any(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["id"] == "old"
        }));
        let verification = verify_audit_evidence_archive(&archive_report.manifest.unwrap(), body);
        assert!(verification.valid, "{verification:?}");
    })
    .await;
}

#[tokio::test]
async fn retention_execution_skips_legal_hold() {
    crate::test_support::with_repo(async |repo, _dir| {
        seed_audit_event(&repo, "old", 10).await;
        repo.set_audit_retention_config(&AuditRetentionConfig {
            realm_id: Some("corp".to_string()),
            retention_days: 0,
            legal_hold: true,
            updated_by: "admin@example.com".to_string(),
            reason: "legal-hold".to_string(),
            updated_at: 199,
        })
        .await
        .unwrap();
        let archive = InMemoryWormArchive::default();

        let report = run_audit_retention_execution_job(
            &repo,
            &archive,
            AuditRetentionExecutionConfig {
                realm_id: Some("corp".to_string()),
                now_epoch: 200,
                actor: "worker".to_string(),
                reason: "scheduled retention execution".to_string(),
                archive_required: true,
                include_metadata_in_archive: true,
                record_audit_event: true,
                timestamp: None,
            },
            None,
        )
        .await
        .unwrap();

        assert_eq!(
            report.status,
            AuditRetentionExecutionStatus::SkippedLegalHold
        );
        assert!(report.purge_event_ids.is_empty());
        assert!(report.archive_report.is_none());
        assert!(report.audit_event_id.is_none());
        assert!(archive.objects.borrow().is_empty());
    })
    .await;
}
