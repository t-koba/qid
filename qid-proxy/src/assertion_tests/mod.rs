use super::*;

/// Scoped store path for a file-repository fixture: dropping the returned
/// directory removes both the JSON store and its process-lock sidecar.
fn test_store() -> anyhow::Result<(tempfile::TempDir, std::path::PathBuf)> {
    let dir = tempfile::tempdir()?;
    let path = dir
        .path()
        .join(format!("qid-proxy-assertion-{}.json", ulid::Ulid::new()));
    Ok((dir, path))
}

/// Device-only mock: delegates real device writes to the file backend but
/// injects a storage failure on the user-device read under test.
struct DeviceErrorRepository {
    inner: qid_storage::FileRepository,
}

#[async_trait::async_trait]
impl DeviceRepository for DeviceErrorRepository {
    async fn register_device(&self, device: &qid_core::models::Device) -> QidResult<()> {
        self.inner.register_device(device).await
    }

    async fn get_device(&self, device_id: &str) -> QidResult<Option<qid_core::models::Device>> {
        self.inner.get_device(device_id).await
    }

    async fn get_user_devices(&self, _user_id: &str) -> QidResult<Vec<qid_core::models::Device>> {
        Err(QidError::Storage {
            message: "injected device repository outage".to_string(),
        })
    }

    async fn update_device_last_seen(&self, device: &qid_core::models::Device) -> QidResult<()> {
        self.inner.update_device_last_seen(device).await
    }
}

fn session(now: u64) -> Session {
    Session {
        id: "sid_01J".to_string(),
        realm_id: "corp".to_string(),
        user_id: "usr_01J".to_string(),
        auth_time: now - 120,
        acr: Some("phr".to_string()),
        amr: vec!["pwd".to_string(), "hwk".to_string()],
        idle_expires_at: now + 300,
        absolute_expires_at: now + 3600,
        revoked: false,
        created_at: now - 120,
        cnf: None,
    }
}

mod audience;
mod basics;
mod device;
mod issuance;
mod session;
mod subject_context;
