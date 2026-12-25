//! Operations configuration.

use super::*;

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpsConfig {
    #[serde(default)]
    pub cache: OpsCacheConfig,
    #[serde(default)]
    pub cluster: OpsClusterConfig,
    #[serde(default)]
    pub backup: OpsBackupConfig,
    #[serde(default)]
    pub emergency: OpsEmergencyConfig,
    #[serde(default)]
    pub cleanup: OpsCleanupConfig,
}

impl OpsConfig {
    pub fn validate(&self) -> QidResult<()> {
        self.cache.validate()?;
        self.cluster.validate()?;
        self.backup.validate()?;
        self.cleanup.validate()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpsCleanupConfig {
    #[serde(default = "default_file_protocol_state_cleanup_interval_seconds")]
    pub file_protocol_state_interval_seconds: u64,
    #[serde(default = "default_file_protocol_state_cleanup_batch_limit")]
    pub file_protocol_state_batch_limit: u32,
}

impl Default for OpsCleanupConfig {
    fn default() -> Self {
        Self {
            file_protocol_state_interval_seconds:
                default_file_protocol_state_cleanup_interval_seconds(),
            file_protocol_state_batch_limit: default_file_protocol_state_cleanup_batch_limit(),
        }
    }
}

impl OpsCleanupConfig {
    fn validate(&self) -> QidResult<()> {
        if !(1..=86_400).contains(&self.file_protocol_state_interval_seconds) {
            return Err(QidError::Config {
                message: "ops.cleanup.file_protocol_state_interval_seconds must be in 1..=86400"
                    .to_string(),
            });
        }
        if !(1..=1000).contains(&self.file_protocol_state_batch_limit) {
            return Err(QidError::Config {
                message: "ops.cleanup.file_protocol_state_batch_limit must be in 1..=1000"
                    .to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpsCacheConfig {
    #[serde(default = "default_ops_cache_kind")]
    pub kind: String,
    #[serde(default)]
    pub endpoints: Vec<String>,
    #[serde(default = "default_ops_cache_key_prefix")]
    pub key_prefix: String,
    #[serde(default = "default_ops_cache_ttl_seconds")]
    pub ttl_seconds: u64,
}

impl Default for OpsCacheConfig {
    fn default() -> Self {
        Self {
            kind: default_ops_cache_kind(),
            endpoints: Vec::new(),
            key_prefix: default_ops_cache_key_prefix(),
            ttl_seconds: default_ops_cache_ttl_seconds(),
        }
    }
}

impl OpsCacheConfig {
    fn validate(&self) -> QidResult<()> {
        match self.kind.as_str() {
            "disabled" => Ok(()),
            "redis" | "valkey" => {
                if self.endpoints.is_empty() {
                    return Err(QidError::Config {
                        message: format!("ops.cache.kind={} requires endpoints", self.kind),
                    });
                }
                if self.endpoints.iter().any(|e| e.trim().is_empty()) {
                    return Err(QidError::Config {
                        message: "ops.cache.endpoints must not contain blank entries".to_string(),
                    });
                }
                if self.key_prefix.trim().is_empty() {
                    return Err(QidError::Config {
                        message: "ops.cache.key_prefix must not be empty".to_string(),
                    });
                }
                if self.ttl_seconds == 0 {
                    return Err(QidError::Config {
                        message: "ops.cache.ttl_seconds must be greater than zero".to_string(),
                    });
                }
                Ok(())
            }
            other => Err(QidError::Config {
                message: format!("unsupported ops.cache.kind: {other}"),
            }),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpsClusterConfig {
    #[serde(default)]
    pub cluster_id: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default = "default_leader_lease_ttl_seconds")]
    pub leader_lease_ttl_seconds: u64,
    #[serde(default)]
    pub multi_region_active_active: bool,
}

impl Default for OpsClusterConfig {
    fn default() -> Self {
        Self {
            cluster_id: None,
            region: None,
            node_id: None,
            leader_lease_ttl_seconds: default_leader_lease_ttl_seconds(),
            multi_region_active_active: false,
        }
    }
}

impl OpsClusterConfig {
    fn validate(&self) -> QidResult<()> {
        if self.leader_lease_ttl_seconds == 0 {
            return Err(QidError::Config {
                message: "ops.cluster.leader_lease_ttl_seconds must be greater than zero"
                    .to_string(),
            });
        }
        if self.multi_region_active_active {
            for (name, value) in [
                ("cluster_id", &self.cluster_id),
                ("region", &self.region),
                ("node_id", &self.node_id),
            ] {
                if value.as_deref().unwrap_or_default().trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "ops.cluster.{name} is required when multi_region_active_active is enabled"
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpsBackupConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub object_store_uri: Option<String>,
    #[serde(default)]
    pub migration_version: Option<String>,
}

impl OpsBackupConfig {
    fn validate(&self) -> QidResult<()> {
        if self.enabled {
            if self
                .object_store_uri
                .as_deref()
                .unwrap_or_default()
                .trim()
                .is_empty()
            {
                return Err(QidError::Config {
                    message: "ops.backup.object_store_uri is required when backup is enabled"
                        .to_string(),
                });
            }
            if self
                .migration_version
                .as_deref()
                .unwrap_or_default()
                .trim()
                .is_empty()
            {
                return Err(QidError::Config {
                    message: "ops.backup.migration_version is required when backup is enabled"
                        .to_string(),
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpsEmergencyConfig {
    #[serde(default)]
    pub read_only: bool,
}

pub(crate) fn default_ops_cache_kind() -> String {
    "disabled".to_string()
}

pub(crate) fn default_ops_cache_key_prefix() -> String {
    "qid".to_string()
}

pub(crate) fn default_ops_cache_ttl_seconds() -> u64 {
    60
}

fn default_leader_lease_ttl_seconds() -> u64 {
    30
}

fn default_file_protocol_state_cleanup_interval_seconds() -> u64 {
    60
}

fn default_file_protocol_state_cleanup_batch_limit() -> u32 {
    100
}
