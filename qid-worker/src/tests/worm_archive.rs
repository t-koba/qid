use super::super::*;
use super::*;
use super::{InMemoryWormArchive, seed_audit_event};

#[tokio::test]
async fn worm_archive_writes_body_manifest_and_audit_event() {
    crate::test_support::with_repo(async |repo, _dir| {
        seed_audit_event(&repo, "event-1", 100).await;
        seed_audit_event(&repo, "event-2", 200).await;
        let archive = InMemoryWormArchive::default();

        let report = run_audit_worm_archive_job(
            &repo,
            &archive,
            AuditWormArchiveConfig {
                realm_id: Some("corp".to_string()),
                limit: 10,
                now_epoch: 300,
                include_metadata: true,
                actor: "worker".to_string(),
                reason: "scheduled archive".to_string(),
                record_audit_event: true,
                timestamp: None,
            },
            None,
        )
        .await
        .unwrap();

        assert_eq!(report.status, AuditWormArchiveStatus::Archived);
        assert_eq!(report.event_count, 2);
        assert!(report.audit_event_id.is_some());
        let manifest = report.manifest.as_ref().unwrap();
        assert_eq!(manifest.schema_version, "qid.audit.evidence.v2");
        assert!(manifest.timestamp.is_none());
        assert!(report.signature_object.is_none());
        assert_eq!(manifest.event_count, 2);
        assert_eq!(manifest.first_event_id.as_deref(), Some("event-1"));
        assert_eq!(manifest.last_event_id.as_deref(), Some("event-2"));
        let (body_object, manifest_object) = {
            let objects = archive.objects.borrow();
            assert_eq!(objects.len(), 2);
            let body_key = report.body_object.as_ref().unwrap().key.clone();
            let manifest_key = report.manifest_object.as_ref().unwrap().key.clone();
            (objects[&body_key].clone(), objects[&manifest_key].clone())
        };
        assert_eq!(body_object.content_type, "application/x-ndjson");
        assert_eq!(manifest_object.content_type, "application/json");
        let manifest_body: serde_json::Value =
            serde_json::from_slice(&manifest_object.body).unwrap();
        assert_eq!(manifest_body["body_sha256"], manifest.body_sha256);
        let verification = verify_audit_evidence_archive(manifest, &body_object.body);
        assert!(verification.valid);
        assert!(verify_audit_timestamp_evidence(manifest, &body_object.body, b"", &[]).is_err());
        assert_eq!(verification.event_count, 2);
        assert_eq!(verification.first_event_id.as_deref(), Some("event-1"));
        assert_eq!(verification.last_event_id.as_deref(), Some("event-2"));
        assert_eq!(
            verification.first_event_hash.as_deref(),
            manifest.first_event_hash.as_deref()
        );
        assert_eq!(
            verification.last_event_hash.as_deref(),
            manifest.last_event_hash.as_deref()
        );

        let mut tampered_body = body_object.body.clone();
        tampered_body.extend_from_slice(b"\n");
        let tampered = verify_audit_evidence_archive(manifest, &tampered_body);
        assert!(!tampered.valid);
        assert_eq!(tampered.error.as_deref(), Some("body_sha256 mismatch"));

        let mut lines = std::str::from_utf8(&body_object.body)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        lines[0]["previous_hash"] = serde_json::json!("broken-link");
        let relinked_body = lines
            .into_iter()
            .map(|value| serde_json::to_string(&value).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let mut relinked_manifest = manifest.clone();
        relinked_manifest.body_sha256 = hex_sha256(relinked_body.as_bytes());
        let relinked = verify_audit_evidence_archive(&relinked_manifest, relinked_body.as_bytes());
        assert!(!relinked.valid);
        assert_eq!(
            relinked.error.as_deref(),
            Some("audit export chain is not contiguous")
        );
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
async fn worm_archive_report_builds_compliance_evidence_pack() {
    crate::test_support::with_repo(async |repo, _dir| {
        seed_audit_event(&repo, "event-1", 100).await;
        seed_audit_event(&repo, "event-2", 200).await;
        let archive = InMemoryWormArchive::default();

        let mut report = run_audit_worm_archive_job(
            &repo,
            &archive,
            AuditWormArchiveConfig {
                realm_id: Some("corp".to_string()),
                limit: 10,
                now_epoch: 300,
                include_metadata: true,
                actor: "worker".to_string(),
                reason: "scheduled archive".to_string(),
                record_audit_event: false,
                timestamp: None,
            },
            None,
        )
        .await
        .unwrap();
        report.body_object.as_mut().unwrap().location =
            "file:///var/lib/qid/evidence/corp/audit.jsonl".to_string();

        let pack = compliance_evidence_pack_from_audit_archive(
            "tenant-saas",
            vec!["SOC2-CC6.1".to_string(), "ISO27001-A.5.15".to_string()],
            100,
            301,
            &report,
        )
        .unwrap();

        assert_eq!(pack.tenant_id, "tenant-saas");
        assert!(pack.id.starts_with("audit-evidence-tenant-saas-300-"));
        assert_eq!(
            pack.object_uri,
            "file:///var/lib/qid/evidence/corp/audit.jsonl"
        );
        assert_eq!(
            pack.sha256_hex,
            report.manifest.as_ref().unwrap().body_sha256
        );
        assert_eq!(pack.generated_at, 300);

        let skipped = AuditWormArchiveReport {
            status: AuditWormArchiveStatus::SkippedNoEvents,
            realm_id: Some("corp".to_string()),
            event_count: 0,
            manifest: None,
            body_object: None,
            timestamp_object: None,
            signature_object: None,
            manifest_object: None,
            audit_event_id: None,
        };
        assert!(
            compliance_evidence_pack_from_audit_archive(
                "tenant-saas",
                vec!["SOC2-CC6.1".to_string()],
                100,
                301,
                &skipped,
            )
            .is_err()
        );

        report.body_object.as_mut().unwrap().location =
            "memory://audit/corp/300/body.jsonl".to_string();
        assert!(
            compliance_evidence_pack_from_audit_archive(
                "tenant-saas",
                vec!["SOC2-CC6.1".to_string()],
                100,
                301,
                &report,
            )
            .is_err()
        );
    })
    .await;
}

#[test]
fn worm_archive_rejects_overwrite() {
    let archive = InMemoryWormArchive::default();
    let object = AuditWormObject {
        key: "audit/corp/object.jsonl".to_string(),
        content_type: "application/x-ndjson".to_string(),
        body: b"event\n".to_vec(),
        metadata: BTreeMap::new(),
    };
    assert!(archive.put_once(object.clone()).is_ok());
    assert!(archive.put_once(object).is_err());
}
