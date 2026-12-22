use super::super::*;
use super::*;

#[tokio::test]
async fn key_rotation_planning_job_records_rejected_plan_audit_event() {
    crate::test_support::with_repo(async |repo, _dir| {
        let report = run_key_rotation_planning_job(
            &repo,
            KeyRotationPlanningJobConfig {
                inventory: vec![
                    KeyringInventoryRecord {
                        realm_id: "corp".to_string(),
                        keyring_name: "corp-shared".to_string(),
                        kid: "shared-1".to_string(),
                        purpose: qid_ops::KeyPurpose::PepAssertion,
                        signer_type: "local".to_string(),
                        created_at_epoch: 100,
                        not_before_epoch: 100,
                        retire_after_epoch: 10_000,
                        revoked: false,
                    },
                    KeyringInventoryRecord {
                        realm_id: "corp".to_string(),
                        keyring_name: "corp-shared".to_string(),
                        kid: "shared-2".to_string(),
                        purpose: qid_ops::KeyPurpose::OidcToken,
                        signer_type: "local".to_string(),
                        created_at_epoch: 100,
                        not_before_epoch: 100,
                        retire_after_epoch: 10_000,
                        revoked: false,
                    },
                ],
                requirements: vec![KeyRotationRequirement {
                    realm_id: "corp".to_string(),
                    purpose: qid_ops::KeyPurpose::PepAssertion,
                    max_age_days: 90,
                    overlap_days: 14,
                    require_remote_signer: true,
                    require_dedicated_keyring: true,
                }],
                now_epoch: 1_000,
                actor: "qid-worker".to_string(),
                reason: "scheduled key rotation planning".to_string(),
                record_audit_event: true,
            },
        )
        .await
        .expect("key rotation planning");

        assert_eq!(report.status, KeyRotationPlanningJobStatus::Rejected);
        assert_eq!(report.rejected_count, 1);
        assert!(report.audit_event_id.is_some());

        let events = repo
            .list_audit_events(Some(&"corp".into()), 10)
            .await
            .expect("audit events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, "key_rotation.plan");
        assert_eq!(events[0].metadata_json["rejected_count"], 1);
    })
    .await;
}

#[tokio::test]
async fn key_rotation_execution_job_writes_encrypted_successor_key_and_audit_event() {
    let dir = std::env::temp_dir().join(format!("qid_worker_rotation_{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).expect("create rotation test directory");
    let store_path = dir.join("store.json");
    let repo = FileRepository::new(store_path.to_str().expect("store path is not UTF-8"))
        .await
        .expect("file repository");
    repo.migrate().await.expect("file migration");
    let output_dir = dir.join("keys");

    let report = run_key_rotation_execution_job(
        &repo,
        KeyRotationExecutionJobConfig {
            plan: KeyRotationPlan {
                status: KeyRotationPlanStatus::ActionRequired,
                realm_id: "corp".to_string(),
                purpose: KeyPurpose::OidcToken,
                active_kid: Some("old".to_string()),
                successor_kid: None,
                actions: vec![KeyRotationAction {
                    action: KeyRotationActionKind::GenerateSuccessor,
                    keyring_name: "corp-main".to_string(),
                    kid: Some("next".to_string()),
                    reason: "rotation_overlap_window_open".to_string(),
                }],
                reasons: Vec::new(),
            },
            output_dir: output_dir.clone(),
            algorithm: "ES256".to_string(),
            key_passphrase: b"test-passphrase".to_vec(),
            now_epoch: 123,
            actor: "qid-worker".to_string(),
            reason: "scheduled key rotation execution".to_string(),
            record_audit_event: true,
            force: false,
        },
    )
    .await
    .expect("key rotation execution");

    assert_eq!(report.status, KeyRotationExecutionJobStatus::Executed);
    assert_eq!(report.executed.len(), 1);
    assert!(report.unsupported.is_empty());
    let executed = &report.executed[0];
    assert_eq!(executed.kid, "next");
    assert!(executed.encrypted_key_path.exists());
    assert!(executed.public_key_path.exists());
    assert!(executed.public_jwk_path.exists());

    let encrypted_json =
        std::fs::read_to_string(&executed.encrypted_key_path).expect("encrypted key file");
    assert!(!encrypted_json.contains("PRIVATE KEY"));
    let encrypted = parse_encrypted_key(&encrypted_json).expect("parse encrypted key");
    assert_eq!(encrypted.kid, "next");
    assert_eq!(encrypted.alg, "ES256");
    let protector = PassphraseProtector::new(b"test-passphrase".to_vec()).expect("key protector");
    let private_pem = protector.unseal(&encrypted).expect("decrypt encrypted key");
    assert!(private_pem.contains("PRIVATE KEY"));

    let public_jwk = std::fs::read_to_string(&executed.public_jwk_path).expect("public jwk file");
    assert!(public_jwk.contains("\"kid\": \"next\""));
    let events = repo
        .list_audit_events(Some(&"corp".into()), 10)
        .await
        .expect("audit events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "key_rotation.execute");
    assert_eq!(events[0].metadata_json["status"], "executed");
    assert_eq!(events[0].metadata_json["executed"][0]["kid"], "next");

    drop(private_pem);
    drop(repo);
    std::fs::remove_dir_all(&dir).ok();
}
