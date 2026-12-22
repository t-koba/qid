use super::*;

#[tokio::test]
async fn key_rotation_plan_command_uses_real_storage_and_records_audit() {
    let dir = temp_dir("key-rotation");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);

    let result = run(Args {
        config,
        command: Command::KeyRotationPlan {
            inventory: vec![
                "corp,corp-shared,shared-1,pep_assertion,local,100,100,10000".to_string(),
                "corp,corp-shared,shared-2,oidc_token,local,100,100,10000".to_string(),
            ],
            requirement: vec!["corp,pep_assertion,90,14,true,true".to_string()],
            actor: "qid-worker".to_string(),
            reason: "scheduled key rotation planning".to_string(),
            now: Some(1_000),
            record_audit_event: true,
        },
    })
    .await
    .expect("key rotation plan");

    assert_eq!(result["command"], "key_rotation_plan");
    assert_eq!(result["report"]["status"], "rejected");
    assert_eq!(result["report"]["rejected_count"], 1);
    assert_eq!(
        result["report"]["plans"][0]["reasons"][0],
        "dedicated_keyring_required:corp-shared"
    );
    let refreshed = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    let events = refreshed
        .list_audit_events(Some(&RealmId::from("corp".to_string())), 10)
        .await
        .expect("audit events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "key_rotation.plan");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn key_rotation_execute_command_writes_successor_key_and_records_audit() {
    let dir = temp_dir("key-rotation-execute");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let plan_json = dir.join("plan.json");
    std::fs::write(
        &plan_json,
        serde_json::to_string(&KeyRotationPlan {
            status: qid_ops::KeyRotationPlanStatus::ActionRequired,
            realm_id: "corp".to_string(),
            purpose: qid_ops::KeyPurpose::OidcToken,
            active_kid: Some("old".to_string()),
            successor_kid: None,
            actions: vec![qid_ops::KeyRotationAction {
                action: qid_ops::KeyRotationActionKind::GenerateSuccessor,
                keyring_name: "corp-main".to_string(),
                kid: Some("next".to_string()),
                reason: "rotation_overlap_window_open".to_string(),
            }],
            reasons: Vec::new(),
        })
        .expect("serialize plan"),
    )
    .expect("write plan");
    let passphrase_file = dir.join("passphrase");
    std::fs::write(&passphrase_file, "test-passphrase\n").expect("write passphrase");
    let output_dir = dir.join("keys");

    let result = run(Args {
        config,
        command: Command::KeyRotationExecute {
            plan_json,
            output_dir: output_dir.clone(),
            algorithm: "ES256".to_string(),
            passphrase_file: Some(passphrase_file),
            actor: "qid-worker".to_string(),
            reason: "scheduled key rotation execution".to_string(),
            now: Some(123),
            record_audit_event: true,
            force: false,
        },
    })
    .await
    .expect("key rotation execute");

    assert_eq!(result["command"], "key_rotation_execute");
    assert_eq!(result["report"]["status"], "executed");
    let encrypted_path = output_dir.join("signing-key-corp-main-ES256-next.pem.enc");
    let public_key_path = output_dir.join("signing-key-corp-main-ES256-next.pub.pem");
    let public_jwk_path = output_dir.join("signing-key-corp-main-ES256-next.jwk.json");
    assert!(encrypted_path.exists());
    assert!(public_key_path.exists());
    assert!(public_jwk_path.exists());
    assert!(
        !std::fs::read_to_string(&encrypted_path)
            .expect("encrypted key")
            .contains("PRIVATE KEY")
    );
    let refreshed = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    let events = refreshed
        .list_audit_events(Some(&RealmId::from("corp".to_string())), 10)
        .await
        .expect("audit events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "key_rotation.execute");
    assert_eq!(events[0].metadata_json["executed"][0]["kid"], "next");
    std::fs::remove_dir_all(&dir).ok();
}
