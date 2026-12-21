use anyhow::{Context, bail, ensure};
use clap::Parser;
use qid_core::{
    config::QidConfig,
    models::{Device, WorkloadIdentity},
    tenant::RealmId,
    util::now_seconds,
};
use qid_storage::{AnyRepository, prelude::*};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Parser)]
#[command(name = "qid-agent")]
#[command(about = "qid endpoint posture and workload identity agent")]
struct Args {
    #[arg(short, long, global = true, default_value = "/etc/qid/qid.yaml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Register or update endpoint posture for a user device.
    DeviceRegister {
        #[arg(long)]
        realm: String,
        #[arg(long)]
        user_id: String,
        #[arg(long)]
        device_name: Option<String>,
        #[arg(long, default_value = "endpoint")]
        device_type: String,
        #[arg(long = "posture")]
        posture: Vec<String>,
        #[arg(long)]
        observed_at: Option<u64>,
    },
    /// Update the last-seen timestamp for an existing device.
    DeviceHeartbeat {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        last_seen_at: Option<u64>,
    },
    /// List registered devices for a user.
    Devices {
        #[arg(long)]
        user_id: String,
    },
    /// Register a workload identity for SPIFFE-aware agents.
    WorkloadRegister {
        #[arg(long)]
        realm: String,
        #[arg(long)]
        spiffe_id: String,
        #[arg(long)]
        trust_domain: String,
        #[arg(long)]
        description: Option<String>,
        /// The authorities to record; the stored ones are kept when this is absent.
        #[arg(long)]
        authorities_json: Option<String>,
    },
    /// List workload identities for a realm.
    Workloads {
        #[arg(long)]
        realm: String,
    },
    /// Delete a workload identity of a realm by id.
    WorkloadDelete {
        #[arg(long)]
        realm: String,
        #[arg(long)]
        id: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let result = run(args).await?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

async fn run(args: Args) -> anyhow::Result<serde_json::Value> {
    let repo = open_repo(&args.config).await?;
    match args.command {
        Command::DeviceRegister {
            realm,
            user_id,
            device_name,
            device_type,
            posture,
            observed_at,
        } => {
            ensure!(!realm.trim().is_empty(), "realm must not be empty");
            ensure!(!user_id.trim().is_empty(), "user_id must not be empty");
            ensure!(
                !device_type.trim().is_empty(),
                "device_type must not be empty"
            );
            let observed_at = observed_at.unwrap_or_else(now_seconds);
            let user = repo
                .get_user_by_id(&user_id)
                .await?
                .ok_or_else(|| anyhow::anyhow!("user not found: {user_id}"))?;
            ensure!(
                user.realm_id == realm,
                "user {user_id} does not belong to realm {realm}"
            );
            let device = Device {
                id: ulid::Ulid::new().to_string(),
                user_id,
                realm_id: realm.clone(),
                device_name,
                device_type,
                posture: normalize_posture(posture)?,
                registered_at: observed_at,
                last_seen_at: observed_at,
            };
            repo.register_device(&device).await?;
            Ok(serde_json::json!({
                "command": "device_register",
                "realm": realm,
                "device": device,
            }))
        }
        Command::DeviceHeartbeat {
            device_id,
            last_seen_at,
        } => {
            let Some(mut device) = repo.get_device(&device_id).await? else {
                bail!("device not found: {device_id}");
            };
            device.last_seen_at = last_seen_at.unwrap_or_else(now_seconds);
            repo.update_device_last_seen(&device).await?;
            let stored = repo
                .get_device(&device_id)
                .await?
                .ok_or_else(|| anyhow::anyhow!("device not found: {device_id}"))?;
            ensure!(
                stored.id == device.id
                    && stored.realm_id == device.realm_id
                    && stored.user_id == device.user_id,
                "device identity changed: {device_id}"
            );
            Ok(serde_json::json!({
                "command": "device_heartbeat",
                "device": stored,
            }))
        }
        Command::Devices { user_id } => {
            ensure!(!user_id.trim().is_empty(), "user_id must not be empty");
            let devices = repo.get_user_devices(&user_id).await?;
            Ok(serde_json::json!({
                "command": "devices",
                "user_id": user_id,
                "devices": devices,
            }))
        }
        Command::WorkloadRegister {
            realm,
            spiffe_id,
            trust_domain,
            description,
            authorities_json,
        } => {
            ensure!(!realm.trim().is_empty(), "realm must not be empty");
            ensure_spiffe_trust_domain(&spiffe_id, &trust_domain)?;
            let realm_id = RealmId::from(realm.clone());
            let stated_authorities = authorities_json
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .context("authorities_json must be valid JSON")?;
            // The SPIFFE ID names the identity in the realm, so registering
            // it again updates the identity that carries it. A field the
            // operator does not state keeps its stored value.
            let stored = repo
                .get_workload_identity_by_spiffe(&realm_id, &spiffe_id)
                .await?;
            let (id, stored_description, stored_authorities) = match stored {
                Some(stored) => (stored.id, stored.description, stored.authorities_json),
                None => (ulid::Ulid::new().to_string(), None, serde_json::Value::Null),
            };
            let identity = WorkloadIdentity {
                id,
                realm_id: realm.clone(),
                spiffe_id,
                description: description.or(stored_description),
                trust_domain,
                authorities_json: stated_authorities.unwrap_or(stored_authorities),
            };
            repo.create_workload_identity(&identity).await?;
            Ok(serde_json::json!({
                "command": "workload_register",
                "realm": realm,
                "workload_identity": identity,
            }))
        }
        Command::Workloads { realm } => {
            ensure!(!realm.trim().is_empty(), "realm must not be empty");
            let realm_id = RealmId::from(realm.clone());
            let identities = repo.list_workload_identities(&realm_id).await?;
            Ok(serde_json::json!({
                "command": "workloads",
                "realm": realm,
                "workload_identities": identities,
            }))
        }
        Command::WorkloadDelete { realm, id } => {
            ensure!(!realm.trim().is_empty(), "realm must not be empty");
            ensure!(!id.trim().is_empty(), "id must not be empty");
            let realm_id = RealmId::from(realm.clone());
            repo.delete_workload_identity(&realm_id, &id).await?;
            Ok(serde_json::json!({
                "command": "workload_delete",
                "realm": realm,
                "id": id,
                "deleted": true,
            }))
        }
    }
}

async fn open_repo(config_path: &Path) -> anyhow::Result<Arc<AnyRepository>> {
    let config = QidConfig::from_file(config_path.to_str().context("invalid config path")?)
        .context("failed to load config")?;
    let storage_url = config
        .storage
        .primary
        .resolve_url_or("qid-store.json")
        .context("failed to resolve storage URL")?;
    Ok(Arc::new(
        AnyRepository::connect(&storage_url)
            .await
            .context("failed to connect to storage")?,
    ))
}

fn normalize_posture(values: Vec<String>) -> anyhow::Result<Vec<String>> {
    let mut normalized = Vec::new();
    for item in values {
        for part in item.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if !normalized.iter().any(|existing| existing == part) {
                normalized.push(part.to_string());
            }
        }
    }
    ensure!(
        !normalized.is_empty(),
        "at least one posture signal is required"
    );
    Ok(normalized)
}

fn ensure_spiffe_trust_domain(spiffe_id: &str, trust_domain: &str) -> anyhow::Result<()> {
    ensure!(
        !trust_domain.trim().is_empty(),
        "trust_domain must not be empty"
    );
    qid_core::spiffe::require_spiffe_trust_domain(spiffe_id, trust_domain)?;
    Ok(())
}

#[cfg(test)]
#[path = "main/tests.rs"]
mod tests;
