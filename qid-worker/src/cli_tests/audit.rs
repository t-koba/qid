use super::*;

pub(super) async fn append_audit_event(repo: &AnyRepository, id: &str, created_at: u64) {
    repo.append_audit_event(&AuditEvent {
        id: id.to_string(),
        realm_id: Some("corp".to_string()),
        actor: "admin@example.com".to_string(),
        action: "audit.test".to_string(),
        target_type: "audit".to_string(),
        target_id: id.to_string(),
        reason: "test".to_string(),
        metadata_json: serde_json::json!({ "id": id }),
        created_at,
        previous_hash: None,
        event_hash: None,
    })
    .await
    .expect("audit event");
}

#[tokio::test]
async fn retention_evaluate_command_uses_real_storage() {
    let dir = temp_dir("retention");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let repo = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    append_audit_event(&repo, "old", 10).await;
    append_audit_event(&repo, "new", 200).await;
    repo.set_audit_retention_config(&AuditRetentionConfig {
        realm_id: Some("corp".to_string()),
        retention_days: 0,
        legal_hold: false,
        updated_by: "admin@example.com".to_string(),
        reason: "ticket-1".to_string(),
        updated_at: 199,
    })
    .await
    .expect("retention config");
    drop(repo);

    let result = run(Args {
        config,
        command: Command::RetentionEvaluate {
            realm: Some("corp".to_string()),
            actor: "qid-worker".to_string(),
            reason: "scheduled retention evaluation".to_string(),
            now: Some(200),
            record_audit_event: true,
        },
    })
    .await
    .expect("retention evaluate");

    assert_eq!(result["command"], "audit_retention_evaluate");
    assert_eq!(result["report"]["status"], "evaluated");
    assert_eq!(result["report"]["plan"]["expired_event_ids"][0], "old");
    let refreshed = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    assert_eq!(
        refreshed
            .list_audit_events(Some(&RealmId::from("corp".to_string())), 10)
            .await
            .expect("audit events")
            .len(),
        3
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn worm_archive_command_writes_append_only_files() {
    let dir = temp_dir("archive");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let repo = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    append_audit_event(&repo, "event-1", 100).await;
    drop(repo);
    let archive_dir = dir.join("archive");
    std::fs::create_dir_all(&archive_dir).expect("create archive dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&archive_dir, std::fs::Permissions::from_mode(0o700))
            .expect("set archive dir permissions");
    }

    let result = run(Args {
        config,
        command: Command::WormArchive {
            realm: Some("corp".to_string()),
            archive_dir: archive_dir.clone(),
            limit: 10,
            actor: "qid-worker".to_string(),
            reason: "scheduled audit archive".to_string(),
            now: Some(300),
            include_metadata: true,
            record_audit_event: true,
            tsa_url: None,
            tsa_ca: Vec::new(),
            tsa_timeout_seconds: 10,
        },
    })
    .await
    .expect("worm archive");

    assert_eq!(result["command"], "audit_worm_archive");
    assert_eq!(result["report"]["status"], "archived");
    let body_location = result["report"]["body_object"]["location"]
        .as_str()
        .expect("body location");
    let body_path = body_location
        .strip_prefix("file://")
        .expect("file location");
    assert!(Path::new(body_path).exists());
    assert!(archive_dir.exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn audit_worm_verify_command_checks_files_without_runtime_config() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer},
        pkcs8::DecodePrivateKey,
    };

    let dir = temp_dir("archive");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let repo = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    append_audit_event(&repo, "event-1", 100).await;
    drop(repo);
    let archive_dir = dir.join("archive");
    std::fs::create_dir_all(&archive_dir).expect("create archive dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&archive_dir, std::fs::Permissions::from_mode(0o700))
            .expect("set archive dir permissions");
    }

    let result = run(Args {
        config: config.clone(),
        command: Command::WormArchive {
            realm: Some("corp".to_string()),
            archive_dir: archive_dir.clone(),
            limit: 10,
            actor: "qid-worker".to_string(),
            reason: "scheduled audit archive".to_string(),
            now: Some(300),
            include_metadata: true,
            record_audit_event: true,
            tsa_url: None,
            tsa_ca: Vec::new(),
            tsa_timeout_seconds: 10,
        },
    })
    .await
    .expect("worm archive");

    assert_eq!(result["command"], "audit_worm_archive");
    assert_eq!(result["report"]["status"], "archived");
    assert!(result["report"]["signature_object"].is_null());
    let object_path =
        |name: &str| archive_dir.join(result["report"][name]["key"].as_str().unwrap());
    let manifest = object_path("manifest_object");
    let body = object_path("body_object");
    let signature = dir.join("proof.jws");
    let pinned_jwk = dir.join("audit.jwk.json");
    let key = qid_crypto::jwk::generate_es256("cli-audit-key").unwrap();
    fs::write(&pinned_jwk, serde_json::to_vec(&key.public_jwk).unwrap()).unwrap();
    let protected = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"cli-audit-key"}"#);
    let payload = URL_SAFE_NO_PAD.encode(fs::read(&manifest).unwrap());
    let signing_key = SigningKey::from_pkcs8_pem(&key.private_pem).unwrap();
    let proof: Signature = signing_key.sign(format!("{protected}.{payload}").as_bytes());
    fs::write(
        &signature,
        format!("{protected}..{}", URL_SAFE_NO_PAD.encode(proof.to_bytes())),
    )
    .unwrap();

    fs::remove_file(&config).unwrap();
    fs::remove_file(store).unwrap();
    let verify = |body: &Path| {
        Args::try_parse_from([
            "qid-worker",
            "--config",
            config.to_str().unwrap(),
            "audit-worm-verify",
            "--manifest",
            manifest.to_str().unwrap(),
            "--body",
            body.to_str().unwrap(),
            "--signature",
            signature.to_str().unwrap(),
            "--pinned-jwk",
            pinned_jwk.to_str().unwrap(),
        ])
        .unwrap()
    };
    let verified = run(verify(&body)).await.unwrap();
    assert_eq!(verified["report"]["valid"], true);
    let changed_body = dir.join("changed.jsonl");
    fs::write(&changed_body, b"changed").unwrap();
    assert!(
        run(verify(&changed_body))
            .await
            .unwrap_err()
            .to_string()
            .contains("body_sha256 mismatch")
    );
    std::fs::remove_dir_all(&dir).ok();
}
