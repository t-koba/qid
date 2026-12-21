use super::*;

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("qid-agent-{name}-{}", ulid::Ulid::new()))
}

fn write_config(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    let store = dir.join("qid-store.json");
    let config = dir.join("qid.yaml");
    let store_url =
        serde_json::to_string(&store.to_string_lossy()).expect("store path should serialize");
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
    authentication:
      password:
        enabled: true
"#
        ),
    )
    .expect("config file");
    (config, store)
}

#[test]
fn posture_parser_splits_trims_and_deduplicates() {
    let posture = normalize_posture(vec![
        "disk_encrypted, firewall_enabled".to_string(),
        "disk_encrypted".to_string(),
        "os_updated".to_string(),
    ])
    .expect("posture");
    assert_eq!(
        posture,
        vec!["disk_encrypted", "firewall_enabled", "os_updated"]
    );
}

#[test]
fn spiffe_validation_rejects_mismatched_trust_domain() {
    let err = ensure_spiffe_trust_domain("spiffe://prod.example/ns/default/sa/api", "corp")
        .expect_err("trust domain mismatch");
    assert!(
        err.to_string()
            .contains("spiffe_id trust domain does not match trust_domain")
    );
}

#[tokio::test]
async fn device_register_and_heartbeat_use_real_storage() {
    let dir = temp_dir("device");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);

    let repo = AnyRepository::connect(store.to_str().expect("utf-8 store"))
        .await
        .expect("repository");
    repo.create_user(&qid_core::models::User {
        id: "user-1".to_string(),
        realm_id: "corp".to_string(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create user");
    drop(repo);

    let result = run(Args {
        config: config.clone(),
        command: Command::DeviceRegister {
            realm: "corp".to_string(),
            user_id: "user-1".to_string(),
            device_name: Some("laptop".to_string()),
            device_type: "macos".to_string(),
            posture: vec![
                "disk_encrypted,firewall_enabled".to_string(),
                "os_updated".to_string(),
            ],
            observed_at: Some(100),
        },
    })
    .await
    .expect("device register");

    let device_id = result["device"]["id"]
        .as_str()
        .expect("device id")
        .to_string();
    let lookup_repo = AnyRepository::connect(store.to_str().expect("utf-8 store"))
        .await
        .expect("repository");
    let device = lookup_repo
        .get_device(&device_id)
        .await
        .expect("device lookup")
        .expect("device");
    assert_eq!(
        device.posture,
        vec!["disk_encrypted", "firewall_enabled", "os_updated"]
    );
    assert_eq!(device.last_seen_at, 100);
    drop(lookup_repo);

    for last_seen_at in [250, 150] {
        let heartbeat = run(Args {
            config: config.clone(),
            command: Command::DeviceHeartbeat {
                device_id: device_id.clone(),
                last_seen_at: Some(last_seen_at),
            },
        })
        .await
        .expect("device heartbeat");
        assert_eq!(heartbeat["command"], "device_heartbeat");

        let refreshed_repo = AnyRepository::connect(store.to_str().expect("utf-8 store"))
            .await
            .expect("refreshed repository");
        let updated = refreshed_repo
            .get_device(&device_id)
            .await
            .expect("updated device lookup")
            .expect("updated device");
        assert_eq!(updated.last_seen_at, 250);
        assert_eq!(heartbeat["device"], serde_json::to_value(updated).unwrap());
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn workload_register_enforces_spiffe_and_persists_identity() {
    let dir = temp_dir("workload");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);

    let result = run(Args {
        config,
        command: Command::WorkloadRegister {
            realm: "corp".to_string(),
            spiffe_id: "spiffe://prod.example/ns/default/sa/api".to_string(),
            trust_domain: "prod.example".to_string(),
            description: Some("API workload".to_string()),
            authorities_json: Some(r#"{"bundle":"prod"}"#.to_string()),
        },
    })
    .await
    .expect("workload register");
    assert_eq!(result["command"], "workload_register");

    let repo = AnyRepository::connect(store.to_str().expect("utf-8 store"))
        .await
        .expect("repository");
    let identity = repo
        .get_workload_identity_by_spiffe(
            &RealmId::from("corp".to_string()),
            "spiffe://prod.example/ns/default/sa/api",
        )
        .await
        .expect("workload lookup")
        .expect("workload");
    assert_eq!(identity.trust_domain, "prod.example");
    assert_eq!(identity.authorities_json["bundle"], "prod");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn workload_register_again_keeps_the_stored_authorities() {
    let dir = temp_dir("workload-again");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (config, store) = write_config(&dir);
    let spiffe_id = "spiffe://prod.example/ns/default/sa/api";

    run(Args {
        config: config.clone(),
        command: Command::WorkloadRegister {
            realm: "corp".to_string(),
            spiffe_id: spiffe_id.to_string(),
            trust_domain: "prod.example".to_string(),
            description: Some("API workload".to_string()),
            authorities_json: Some(r#"{"bundle":"prod"}"#.to_string()),
        },
    })
    .await
    .expect("workload register");

    // Registering the same SPIFFE ID again without stating authorities
    // keeps the stored ones.
    run(Args {
        config,
        command: Command::WorkloadRegister {
            realm: "corp".to_string(),
            spiffe_id: spiffe_id.to_string(),
            trust_domain: "prod.example".to_string(),
            description: None,
            authorities_json: None,
        },
    })
    .await
    .expect("workload register again");

    let repo = AnyRepository::connect(store.to_str().expect("utf-8 store"))
        .await
        .expect("repository");
    let identity = repo
        .get_workload_identity_by_spiffe(&RealmId::from("corp".to_string()), spiffe_id)
        .await
        .expect("workload lookup")
        .expect("workload");
    assert_eq!(identity.authorities_json["bundle"], "prod");
    assert_eq!(identity.description.as_deref(), Some("API workload"));
    std::fs::remove_dir_all(&dir).ok();
}
