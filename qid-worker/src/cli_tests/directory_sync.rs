use super::*;

#[tokio::test]
async fn directory_sync_dry_run_plans_without_changing_users_or_audit() {
    let dir = temp_dir("directory-sync-dry-run");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let csv_path = dir.join("workforce.csv");
    std::fs::write(
        &csv_path,
        "external_id,email,display_name,department,manager_external_id,event\nhr-plan-1,plan@example.com,Plan One,Research,,joiner\n",
    )
    .expect("write csv");
    let store_url =
        serde_json::to_string(&store.to_string_lossy()).expect("store path should serialize");
    let csv_url =
        serde_json::to_string(&csv_path.to_string_lossy()).expect("csv path should serialize");
    std::fs::write(
        &config,
        format!(
            r#"
server:
  listen: "127.0.0.1:0"
  public_base_url: "https://id.example.com"
storage:
  primary:
    url: {store_url}
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
    protocols:
      directory:
        enabled: true
        providers:
          - id: hr-csv
            type: csv
            enabled: true
            connection:
              url: {csv_url}
            sync:
              deactivate_missing: false
"#
        ),
    )
    .expect("config file");

    let result = run(Args {
        config,
        command: Command::DirectorySync {
            realm: "corp".to_string(),
            provider_id: "hr-csv".to_string(),
            actor: "qid-worker".to_string(),
            reason: "dry-run plan regression".to_string(),
            now: Some(100),
            record_audit_event: true,
            dry_run: true,
        },
    })
    .await
    .expect("dry-run plans instead of refusing");
    assert_eq!(result["command"], "directory_sync");
    assert_eq!(result["report"]["status"], "planned");
    assert_eq!(result["report"]["dry_run"], true);
    assert_eq!(result["report"]["created"], 1);
    assert!(result["report"]["audit_event_id"].is_null());

    let refreshed = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    assert!(
        refreshed
            .list_scim_users(&RealmId::from("corp".to_string()))
            .await
            .expect("SCIM users")
            .is_empty(),
        "a plan must not persist the would-be user"
    );
    assert!(
        refreshed
            .list_audit_events(Some(&RealmId::from("corp".to_string())), 10)
            .await
            .expect("audit events")
            .is_empty(),
        "a plan must not record an audit event"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn directory_sync_honors_realm_level_kill_switch_before_connect() {
    let dir = temp_dir("directory-sync-disabled");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let base_config = std::fs::read_to_string(&config).expect("base config");
    let disabled_directory_config = base_config.replace(
            "    issuer: \"https://id.example.com/realms/corp\"\n",
            "    issuer: \"https://id.example.com/realms/corp\"\n    protocols:\n      directory:\n        enabled: false\n        providers:\n          - id: corp-ldap\n            type: ldap\n            enabled: true\n            connection:\n              url: \"ldap://dir.invalid\"\n",
        );
    std::fs::write(&config, disabled_directory_config).expect("disabled directory config");

    let initial_user = ScimUser {
        id: "user-before-disabled-sync".to_string(),
        realm_id: "corp".to_string(),
        external_id: Some("uid=keep,dc=example,dc=com".to_string()),
        user_name: "keep@example.com".to_string(),
        name_json: serde_json::json!({"givenName": "Keep"}),
        emails_json: serde_json::json!([{"value": "keep@example.com"}]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: Some("corp-ldap".to_string()),
        deprovisioned_at: None,
        active: true,
    };
    let repo = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    repo.create_scim_user(&initial_user)
        .await
        .expect("seed user");
    drop(repo);

    let result = run(Args {
        config,
        command: Command::DirectorySync {
            realm: "corp".to_string(),
            provider_id: "corp-ldap".to_string(),
            actor: "qid-worker".to_string(),
            reason: "disabled kill-switch regression".to_string(),
            now: Some(100),
            record_audit_event: true,
            dry_run: false,
        },
    })
    .await
    .expect("disabled directory sync should report instead of failing");
    assert_eq!(result["command"], "directory_sync");
    assert_eq!(result["report"]["status"], "skipped_disabled");
    assert_eq!(result["report"]["provider_id"], "corp-ldap");
    assert!(result["report"]["audit_event_id"].is_null());

    let refreshed = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("repository");
    let users = refreshed
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .expect("SCIM users");
    assert_eq!(
        serde_json::to_value(users).expect("serialize SCIM users"),
        serde_json::to_value(vec![initial_user]).expect("serialize initial user")
    );
    assert!(
        refreshed
            .list_audit_events(Some(&RealmId::from("corp".to_string())), 10)
            .await
            .expect("audit events")
            .is_empty()
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn directory_sync_dry_run_open_leaves_store_bytes_untouched() {
    // Entry-point regression: a normal open reclaims the attributable stage
    // artifact, but the dry-run path must never invoke that mutating open.
    let dir = temp_dir("directory-sync-dry-run-read-only");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let config_path = dir.join("qid.yaml");
    let store = dir.join("qid-store.json");
    let csv_path = dir.join("workforce.csv");
    std::fs::write(
        &csv_path,
        "external_id,email,display_name,department,manager_external_id,event\nhr-plan-1,plan@example.com,Plan One,Research,,joiner\n",
    )
    .expect("write csv");
    let store_url =
        serde_json::to_string(&store.to_string_lossy()).expect("store path should serialize");
    let csv_url =
        serde_json::to_string(&csv_path.to_string_lossy()).expect("csv path should serialize");
    std::fs::write(
        &config_path,
        format!(
            r#"
server:
  listen: "127.0.0.1:0"
  public_base_url: "https://id.example.com"
storage:
  primary:
    url: {store_url}
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
    protocols:
      directory:
        enabled: true
        providers:
          - id: hr-csv
            type: csv
            enabled: true
            connection:
              url: {csv_url}
            sync:
              deactivate_missing: false
"#
        ),
    )
    .expect("config file");

    // Materialize an empty store so the writer's owner marker exists, then
    // seed a current DCR usage row before planting an attributable stage artifact.
    {
        let seeded = AnyRepository::connect(store.to_str().expect("store path"))
            .await
            .expect("seed repository");
        drop(seeded);
    }
    let mut stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&store).expect("store bytes")).expect("store JSON");
    stored["store"]["dcr_iat_uses"] =
        serde_json::json!({"fixture-fingerprint": {"expires_at": 1000, "registrations": 1}});
    std::fs::write(&store, serde_json::to_vec(&stored).expect("store JSON"))
        .expect("write store fixture");
    let stage_dir = PathBuf::from(format!("{}.stage", store.display()));
    std::fs::create_dir_all(&stage_dir).expect("stage dir");
    assert!(
        stage_dir.join("owner").exists(),
        "writer owner marker must exist after seeding"
    );
    let stage_file = stage_dir.join("current.tmp");
    std::fs::write(&stage_file, b"garbage-not-json").expect("plant stage artifact");

    fn snapshot_stage(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut entries = Vec::new();
        if let Ok(listing) = std::fs::read_dir(dir) {
            for entry in listing.flatten() {
                let path = entry.path();
                if path.is_file() {
                    // Use lossy file names only for the snapshot key; bytes are exact.
                    entries.push((
                        path.file_name().unwrap().to_string_lossy().into_owned(),
                        std::fs::read(&path).unwrap_or_default(),
                    ));
                }
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    }

    let before_store = std::fs::read(&store).expect("store snapshot");
    let before_stage = snapshot_stage(&stage_dir);
    assert!(
        before_stage.iter().any(|(name, _)| name == "current.tmp"),
        "fixture must contain an attributable stage artifact"
    );

    let result = run(Args {
        config: config_path.clone(),
        command: Command::DirectorySync {
            realm: "corp".to_string(),
            provider_id: "hr-csv".to_string(),
            actor: "qid-worker".to_string(),
            reason: "dry-run read-only regression".to_string(),
            now: Some(100),
            record_audit_event: true,
            dry_run: true,
        },
    })
    .await
    .expect("dry-run plans instead of refusing");
    assert_eq!(result["command"], "directory_sync");
    assert_eq!(result["report"]["status"], "planned");
    assert_eq!(result["report"]["dry_run"], true);

    assert_eq!(
        std::fs::read(&store).expect("store bytes after dry-run"),
        before_store,
        "dry-run startup must not rewrite the store file"
    );
    assert_eq!(
        snapshot_stage(&stage_dir),
        before_stage,
        "dry-run startup must not reclaim the stage artifact"
    );
    assert!(
        stage_file.exists(),
        "attributable stage artifact must still be present untouched"
    );

    // Control: the same fixture through the maintaining open still performs
    // its maintenance, proving the fixture actually triggers writes.
    let maintained = AnyRepository::connect(store.to_str().expect("store path"))
        .await
        .expect("maintaining open");
    drop(maintained);
    assert!(
        !stage_file.exists(),
        "maintaining open must reclaim the attributable stage artifact"
    );
    assert_eq!(
        std::fs::read(&store).expect("store bytes after maintaining open"),
        before_store,
        "maintaining open must not rewrite a current-format store"
    );
    std::fs::remove_dir_all(&dir).ok();
}
