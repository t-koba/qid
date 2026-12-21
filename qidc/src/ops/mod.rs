use anyhow::Context;
use qid_core::config::QidConfig;
use qid_ops::{
    BackupObject, CacheBackendConfig, CacheBackendKind, RestoreObjectStore, verify_backup_manifest,
};
use std::path::PathBuf;

mod confinement;
use confinement::*;

mod file_replace;
use file_replace::*;

pub(crate) fn parse_backup_object(raw: &str) -> anyhow::Result<BackupObject> {
    let mut parts = raw.splitn(3, ':');
    let path = parts
        .next()
        .filter(|part| !part.trim().is_empty())
        .context("backup object path must not be empty")?;
    let sha256 = parts
        .next()
        .filter(|part| !part.trim().is_empty())
        .context("backup object sha256 must not be empty")?;
    let bytes = parts
        .next()
        .context("backup object bytes must be present")?
        .parse::<u64>()
        .context("backup object bytes must be an integer")?;
    Ok(BackupObject {
        path: path.to_string(),
        sha256: sha256.to_string(),
        bytes,
    })
}

pub(crate) fn ops_readiness_descriptions() -> serde_json::Value {
    serde_json::json!({
        "emergency_read_only": "ops.emergency.read_only is a restore/orchestration interlock, not daemon-enforced read-only",
        "backup": "ops.backup.object_store_uri/migration_version declare an external backup target and expected schema version, not evidence a backup ran",
        "cluster": "ops.cluster.multi_region_active_active is a declared topology label, not validated active-active HA or leader election",
    })
}

pub(crate) fn cache_backend_config_from_qid(
    config: &QidConfig,
) -> anyhow::Result<CacheBackendConfig> {
    let cache = &config.storage.cache;
    let endpoints = cache
        .resolve_endpoints()
        .map_err(|err| anyhow::anyhow!(err.message().to_string()))?;
    Ok(CacheBackendConfig {
        kind: match cache.kind.as_str() {
            "disabled" => CacheBackendKind::Disabled,
            "redis" => CacheBackendKind::Redis,
            "valkey" => CacheBackendKind::Valkey,
            other => anyhow::bail!("unsupported cache.kind: {other}"),
        },
        endpoints,
        key_prefix: cache.key_prefix.clone(),
        ttl_seconds: cache.ttl_seconds,
    })
}

pub(crate) fn read_backup_manifest(
    path: &std::path::Path,
) -> anyhow::Result<qid_ops::BackupManifest> {
    let raw_manifest = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let manifest: qid_ops::BackupManifest =
        serde_json::from_str(&raw_manifest).context("invalid backup manifest JSON")?;
    if !verify_backup_manifest(&manifest) {
        anyhow::bail!("backup manifest hash verification failed");
    }
    Ok(manifest)
}

pub(crate) struct LocalRestoreStore {
    source_dir: PathBuf,
    target_dir: PathBuf,
}

impl LocalRestoreStore {
    pub(crate) fn new(source_dir: PathBuf, target_dir: PathBuf) -> Self {
        Self {
            source_dir,
            target_dir,
        }
    }
}

impl RestoreObjectStore for LocalRestoreStore {
    fn read_backup_object(&self, path: &str) -> Result<Vec<u8>, qid_core::QidError> {
        let safe_path = safe_join(&self.source_dir, path)
            .map_err(|msg| qid_core::QidError::BadRequest { message: msg })?;
        validate_read_confined(&self.source_dir, &safe_path)
            .map_err(|msg| qid_core::QidError::BadRequest { message: msg })?;
        std::fs::read(&safe_path).map_err(|e| qid_core::QidError::Internal {
            message: format!("failed to read source object: {e}"),
        })
    }

    fn write_restore_object(
        &mut self,
        path: &str,
        body: &[u8],
        allow_overwrite: bool,
    ) -> Result<String, qid_core::QidError> {
        let output_path = safe_join(&self.target_dir, path)
            .map_err(|msg| qid_core::QidError::BadRequest { message: msg })?;
        create_parent_dirs_confined(&self.target_dir, &output_path)?;
        check_canonical_containment(&self.target_dir, &output_path)
            .map_err(|message| qid_core::QidError::BadRequest { message })?;

        let target_exists = match std::fs::symlink_metadata(&output_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(qid_core::QidError::BadRequest {
                    message: "refuses to follow symlink for restore object".to_string(),
                });
            }
            Ok(meta) if meta.is_file() => true,
            Ok(_) => {
                return Err(qid_core::QidError::BadRequest {
                    message: "refuses to overwrite non-regular restore object".to_string(),
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                return Err(qid_core::QidError::Internal {
                    message: format!("failed to inspect restore object: {e}"),
                });
            }
        };
        if target_exists && !allow_overwrite {
            return Err(qid_core::QidError::BadRequest {
                message: "target object already exists".to_string(),
            });
        }

        if !target_exists {
            // Missing targets are staged in a unique same-directory file and
            // published with no-clobber semantics, so a target created after
            // the metadata check is never replaced. Bytes are fully written
            // and synced before the atomic no-replace publication.
            create_new_file_atomically(&output_path, body)?;
            return Ok(output_path.display().to_string());
        }

        // Overwrite of an existing regular file uses an atomic staged
        // replacement in the same directory: the incumbent directory entry is
        // only swapped after the replacement bytes are fully staged with the
        // incumbent access metadata. A write failure therefore leaves the
        // incumbent bytes in place, and a hard-linked outside entry keeps its
        // old inode. There is deliberately no silent fallback to truncating
        // the incumbent in place.
        overwrite_regular_file_atomically(&output_path, body)?;
        Ok(output_path.display().to_string())
    }
}
// Atomic staged creation for a missing restore target.
//
// The new bytes are staged in a unique same-directory file (same filesystem)
// with directory-inherited permissions and fully written and synced before the
// directory entry is published atomically with no-clobber semantics. The stage
// is never made more accessible than the intended final file: it inherits the
// parent directory default permissions/ACL by creating it without an explicit
// mode override, matching what direct exclusive creation would have produced.
// A target created after the initial metadata check is never replaced;
// publication maps its appearance to the existing
// `target object appeared during restore` BadRequest. Only the disposable
// stage is removed on failure; a competitor is never touched. There is
// deliberately no fallback to direct writes or overwriting.
//
// Publication uses native no-replace operations: Linux
// `renameat2(RENAME_NOREPLACE)`, macOS `renamex_np(RENAME_EXCL)`, and Windows
// `MoveFileW` without replace. Platforms without a native no-clobber publish
// fail closed.
#[cfg(test)]
mod restore_confinement_tests;
