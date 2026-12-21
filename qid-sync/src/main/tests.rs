use super::*;
use qid_storage::prelude::ScimRepository;

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("qid-sync-{name}-{}", ulid::Ulid::new()))
}

#[tokio::test]
async fn hr_import_command_uses_real_storage_and_directory_import() {
    let dir = temp_dir("hr-import");
    std::fs::create_dir_all(&dir).expect("temp dir");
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
"#
        ),
    )
    .expect("config file");
    let input = dir.join("hr.json");
    std::fs::write(
        &input,
        r#"[{
                "external_id": "hr-1",
                "user_name": "alice@example.com",
                "email": "alice@example.com",
                "display_name": "Alice Example",
                "department": "Engineering",
                "manager_external_id": null,
                "event": "joiner"
            }]"#,
    )
    .expect("hr input");

    let result = run(Args {
        config: config.clone(),
        command: Command::HrImport {
            realm: "corp".to_string(),
            input,
        },
    })
    .await
    .expect("qid-sync run");

    assert_eq!(result["command"], "hr_import");
    assert_eq!(result["results"][0]["action"], "created");
    let repo = AnyRepository::connect(store.to_str().expect("utf-8 store"))
        .await
        .expect("repository");
    let users = repo
        .list_scim_users(&qid_core::tenant::RealmId::from("corp".to_string()))
        .await
        .expect("SCIM users");
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].external_id.as_deref(), Some("hr-1"));
    std::fs::remove_dir_all(&dir).ok();
}
