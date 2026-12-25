use super::*;
use clap::Parser;
use qid_core::config::{PushConfig, push_retention_seconds};
use qid_core::{
    models::{
        AdminElevation, AuditEvent, AuditRetentionConfig, DeviceAuthorizationGrant, ScimUser,
    },
    tenant::RealmId,
};
use qid_storage::prelude::*;

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("qid-worker-cli-{name}-{}", ulid::Ulid::new()))
}

fn write_config(dir: &Path) -> (PathBuf, PathBuf) {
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
    (config, store)
}

mod audit;
mod delivery;
mod directory_sync;
mod key_rotation;
mod push;
mod scim_outbound;
