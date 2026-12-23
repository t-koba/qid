use qid_core::config::{DirectoryAttributeMapping, DirectoryConnectionConfig, DirectorySyncConfig};

use qid_core::error::{QidError, QidResult};

use qid_directory::LdapDirectoryEntry;

use qid_directory::connector::DirectoryConnector;

use qid_storage::{AnyRepository, AuditRepository, RealmRepository, ScimRepository, SqlRepository};

use std::sync::Arc;

/// A directory connector for the sync regressions: it returns fixed entries,
/// or fails with a fixed fault.
struct StubDirectoryConnector {
    entries: Vec<LdapDirectoryEntry>,
    fault: Option<QidError>,
}

impl StubDirectoryConnector {
    fn returning(entries: Vec<LdapDirectoryEntry>) -> Self {
        Self {
            entries,
            fault: None,
        }
    }

    fn failing(fault: QidError) -> Self {
        Self {
            entries: Vec::new(),
            fault: Some(fault),
        }
    }
}

#[async_trait::async_trait]
impl DirectoryConnector for StubDirectoryConnector {
    async fn connect(&mut self, _config: &DirectoryConnectionConfig) -> QidResult<()> {
        Ok(())
    }

    async fn fetch_users(
        &self,
        _sync: &DirectorySyncConfig,
        _mapping: &DirectoryAttributeMapping,
    ) -> QidResult<Vec<LdapDirectoryEntry>> {
        match &self.fault {
            Some(fault) => Err(fault.clone()),
            None => Ok(self.entries.clone()),
        }
    }

    async fn disconnect(&mut self) -> QidResult<()> {
        Ok(())
    }
}

/// A repository and configuration with one enabled directory provider, so
/// a sync job reaches its fetch.
async fn sync_fixture(
    repo: SqlRepository,
    dir: &std::path::Path,
) -> (Arc<AnyRepository>, qid_core::config::QidConfig) {
    let db_path = dir.join("test.db");
    repo.create_realm(
        &"default".into(),
        &"corp".into(),
        "https://id.example.com/realms/corp",
        None,
    )
    .await
    .expect("create realm");
    let cfg_path = dir.join("qid.yaml");
    std::fs::write(&cfg_path, format!("server:\n  listen: \"127.0.0.1:0\"\n  public_base_url: \"https://id.example.com\"\nstorage:\n  primary:\n    url: {}\nrealms:\n  - id: corp\n    issuer: \"https://id.example.com/realms/corp\"\n    protocols:\n      directory:\n        enabled: true\n        providers:\n          - id: corp-ldap\n            type: ldap\n            enabled: true\n            connection:\n              url: \"ldap://dir.invalid\"\n            sync:\n              deactivate_missing: true\n", serde_json::to_string(&db_path.to_string_lossy()).expect("store url"))).expect("write config");
    let config = qid_core::config::QidConfig::from_file(cfg_path.to_str().expect("cfg path"))
        .expect("config");
    (Arc::new(AnyRepository::Sql(repo)), config)
}

fn sync_job_config() -> crate::DirectorySyncJobConfig {
    crate::DirectorySyncJobConfig {
        realm_id: "corp".to_string(),
        provider_id: "corp-ldap".to_string(),
        actor: "qid-worker".to_string(),
        reason: "connector injection regression".to_string(),
        now_epoch: 100,
        record_audit_event: false,
        dry_run: false,
    }
}

mod apply;
mod audit;
mod csv;
mod exit_codes;
mod fetch_fault;
mod webhook;
