use anyhow::Context;
use qid_core::config::QidConfig;
use qid_ops::{
    BackupObject, CacheBackendConfig, CacheBackendKind, KeyPurpose, KeyRotationRequirement,
    KeyringInventoryRecord, RestoreObjectStore, verify_backup_manifest,
};
use std::path::PathBuf;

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

pub(crate) fn parse_keyring_inventory_record(raw: &str) -> anyhow::Result<KeyringInventoryRecord> {
    let fields = split_csv_fields(raw);
    if !(fields.len() == 8 || fields.len() == 9) {
        anyhow::bail!(
            "key inventory must have 8 or 9 fields: realm,keyring,kid,purpose,signer_type,created,not_before,retire_after[,revoked]"
        );
    }
    Ok(KeyringInventoryRecord {
        realm_id: non_empty_field(&fields, 0, "realm")?.to_string(),
        keyring_name: non_empty_field(&fields, 1, "keyring")?.to_string(),
        kid: non_empty_field(&fields, 2, "kid")?.to_string(),
        purpose: parse_key_purpose(non_empty_field(&fields, 3, "purpose")?)?,
        signer_type: non_empty_field(&fields, 4, "signer_type")?.to_string(),
        created_at_epoch: parse_u64_field(&fields, 5, "created")?,
        not_before_epoch: parse_u64_field(&fields, 6, "not_before")?,
        retire_after_epoch: parse_u64_field(&fields, 7, "retire_after")?,
        revoked: fields
            .get(8)
            .map(|value| parse_bool_field(value, "revoked"))
            .transpose()?
            .unwrap_or(false),
    })
}

pub(crate) fn parse_key_rotation_requirement(raw: &str) -> anyhow::Result<KeyRotationRequirement> {
    let fields = split_csv_fields(raw);
    if fields.len() != 6 {
        anyhow::bail!(
            "key rotation requirement must have 6 fields: realm,purpose,max_age_days,overlap_days,require_remote,require_dedicated"
        );
    }
    Ok(KeyRotationRequirement {
        realm_id: non_empty_field(&fields, 0, "realm")?.to_string(),
        purpose: parse_key_purpose(non_empty_field(&fields, 1, "purpose")?)?,
        max_age_days: parse_u64_field(&fields, 2, "max_age_days")?,
        overlap_days: parse_u64_field(&fields, 3, "overlap_days")?,
        require_remote_signer: parse_bool_field(
            non_empty_field(&fields, 4, "require_remote")?,
            "require_remote",
        )?,
        require_dedicated_keyring: parse_bool_field(
            non_empty_field(&fields, 5, "require_dedicated")?,
            "require_dedicated",
        )?,
    })
}

fn split_csv_fields(raw: &str) -> Vec<String> {
    raw.split(',').map(|part| part.trim().to_string()).collect()
}

fn non_empty_field<'a>(fields: &'a [String], index: usize, name: &str) -> anyhow::Result<&'a str> {
    fields
        .get(index)
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty())
        .with_context(|| format!("{name} must not be empty"))
}

fn parse_u64_field(fields: &[String], index: usize, name: &str) -> anyhow::Result<u64> {
    non_empty_field(fields, index, name)?
        .parse::<u64>()
        .with_context(|| format!("{name} must be an unsigned integer"))
}

fn parse_bool_field(value: &str, name: &str) -> anyhow::Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => anyhow::bail!("{name} must be true or false"),
    }
}

pub(crate) fn parse_key_purpose(value: &str) -> anyhow::Result<KeyPurpose> {
    Ok(match value {
        "oidc_token" => KeyPurpose::OidcToken,
        "saml_assertion" => KeyPurpose::SamlAssertion,
        "pep_assertion" => KeyPurpose::PepAssertion,
        "audit_log" => KeyPurpose::AuditLog,
        "browser_session" => KeyPurpose::BrowserSession,
        other if other.starts_with("other:") && other.len() > "other:".len() => {
            KeyPurpose::Other(other["other:".len()..].to_string())
        }
        other => anyhow::bail!("unsupported key purpose: {other}"),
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

        let mut options = std::fs::OpenOptions::new();
        options.write(true);
        if !target_exists {
            // Exclusive creation avoids following a target that appears after
            // the metadata check, whether or not overwrite was requested.
            options.create_new(true);
        }
        let mut file = options.open(&output_path).map_err(|e| {
            if !target_exists && e.kind() == std::io::ErrorKind::AlreadyExists {
                qid_core::QidError::BadRequest {
                    message: "target object appeared during restore".to_string(),
                }
            } else {
                qid_core::QidError::Internal {
                    message: format!("failed to open restore object: {e}"),
                }
            }
        })?;

        if target_exists {
            let link_count = hard_link_count(&file).map_err(|e| qid_core::QidError::Internal {
                message: format!("failed to inspect restore object links: {e}"),
            })?;
            if link_count != 1 {
                return Err(qid_core::QidError::BadRequest {
                    message: format!(
                        "refuses to overwrite hard-linked restore object (link count {link_count})"
                    ),
                });
            }
            // Keep the existing inode so its mode and ACL remain in force. A
            // multiply linked target was rejected above before truncation.
            file.set_len(0).map_err(|e| qid_core::QidError::Internal {
                message: format!("failed to truncate restore object: {e}"),
            })?;
        }

        use std::io::Write as _;
        file.write_all(body)
            .map_err(|e| qid_core::QidError::Internal {
                message: format!("failed to write restore object: {e}"),
            })?;
        Ok(output_path.display().to_string())
    }
}

fn hard_link_count(file: &std::fs::File) -> std::io::Result<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Ok(file.metadata()?.nlink())
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };

        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the file owns a live handle and `information` is writable
        // storage for the Win32 API result.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(u64::from(information.nNumberOfLinks))
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "hard-link count is unavailable on this platform",
        ))
    }
}

fn safe_join(base: &std::path::Path, relative: &str) -> Result<PathBuf, String> {
    let relative_path = std::path::Path::new(relative);
    if relative_path.is_absolute() {
        return Err("path must be relative".to_string());
    }
    for component in relative_path.components() {
        match component {
            std::path::Component::Normal(_) => {}
            _ => return Err("path contains unsafe components".to_string()),
        }
    }
    Ok(base.join(relative_path))
}

// Confinement for local restore files.
//
// `safe_join` above only enforces lexical safety (`..`, absolute paths).
// A pre-existing symlink such as `target_dir/<backup_id>` pointing outside
// `target_dir` still passes that check and `create_dir_all`/`write` would
// follow it. The helpers below refuse to traverse such symlinks and verify
// canonical containment for the directories that already exist (which also
// covers Windows directory junctions and other reparse points that
// `is_symlink` does not report).
//
// This is best-effort check-then-use with the standard library only: it does
// not use `openat2`/`O_NOFOLLOW` and is not race-free. A party that can
// concurrently modify `source_dir`/`target_dir` during execution could swap a
// symlink between the check and the read/write (TOCTOU). The confinement
// therefore assumes no concurrent attacker-controlled modification of those
// directories while `restore-execute` runs.

fn check_no_symlink_component(
    base: &std::path::Path,
    joined: &std::path::Path,
) -> Result<(), String> {
    if joined != base && !joined.starts_with(base) {
        return Err("restore path escapes restore base directory".to_string());
    }
    let mut current = joined;
    loop {
        if current == base {
            break;
        }
        match std::fs::symlink_metadata(current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err("refuses to follow symlink in restore path".to_string());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("failed to inspect restore path: {e}"));
            }
        }
        match current.parent() {
            Some(parent) => {
                current = parent;
            }
            None => break,
        }
    }
    Ok(())
}

fn check_canonical_containment(
    base: &std::path::Path,
    joined: &std::path::Path,
) -> Result<(), String> {
    let base_canon = match base.canonicalize() {
        Ok(canonical) => canonical,
        // Base does not exist yet (target case is created before calling
        // this; source case will fail at read time). Nothing to confine
        // against, symlink-component check above still applies.
        Err(_) => return Ok(()),
    };
    // Deepest existing ancestor of `joined` (or `joined` itself when it
    // exists). Canonicalizing it exposes symlink/junction escapes even for
    // reparse points that `is_symlink` does not report.
    let mut current = joined;
    loop {
        match current.canonicalize() {
            Ok(canonical) => {
                if !canonical.starts_with(&base_canon) {
                    return Err("restore path escapes restore base directory".to_string());
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("failed to inspect restore path: {e}"));
            }
        }
        match current.parent() {
            Some(parent) if parent != current => {
                if current == base {
                    return Ok(());
                }
                current = parent;
                if current != base && !current.starts_with(base) {
                    return Err("restore path escapes restore base directory".to_string());
                }
                if current == base {
                    return Ok(());
                }
            }
            _ => return Ok(()),
        }
    }
}

fn validate_read_confined(base: &std::path::Path, joined: &std::path::Path) -> Result<(), String> {
    check_no_symlink_component(base, joined)?;
    check_canonical_containment(base, joined)?;
    Ok(())
}

fn create_parent_dirs_confined(
    base: &std::path::Path,
    joined: &std::path::Path,
) -> Result<(), qid_core::QidError> {
    let parent = joined
        .parent()
        .ok_or_else(|| qid_core::QidError::BadRequest {
            message: "restore path has no parent directory".to_string(),
        })?;
    if parent != base && !parent.starts_with(base) {
        return Err(qid_core::QidError::BadRequest {
            message: "restore path escapes restore base directory".to_string(),
        });
    }
    std::fs::create_dir_all(base).map_err(|e| qid_core::QidError::Internal {
        message: format!("failed to create restore directory: {e}"),
    })?;
    let base_canon = base
        .canonicalize()
        .map_err(|e| qid_core::QidError::Internal {
            message: format!("failed to inspect restore directory: {e}"),
        })?;
    // Ordered from the base outwards so each parent is verified confined
    // before a child is created beneath it. Single-level `create_dir`
    // (not `create_dir_all`) avoids silently traversing a symlink.
    let mut stack: Vec<PathBuf> = Vec::new();
    let mut current = parent;
    while current != base {
        if !current.starts_with(base) {
            return Err(qid_core::QidError::BadRequest {
                message: "restore path escapes restore base directory".to_string(),
            });
        }
        stack.push(current.to_path_buf());
        match current.parent() {
            Some(next) => current = next,
            None => {
                return Err(qid_core::QidError::BadRequest {
                    message: "restore path escapes restore base directory".to_string(),
                });
            }
        }
    }
    stack.reverse();
    for dir in &stack {
        match std::fs::symlink_metadata(dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(qid_core::QidError::BadRequest {
                    message: "refuses to follow symlink in restore path".to_string(),
                });
            }
            Ok(meta) if !meta.file_type().is_dir() => {
                return Err(qid_core::QidError::BadRequest {
                    message: "restore path component is not a directory".to_string(),
                });
            }
            Ok(_) => {
                let canonical = dir
                    .canonicalize()
                    .map_err(|e| qid_core::QidError::Internal {
                        message: format!("failed to inspect restore directory: {e}"),
                    })?;
                if !canonical.starts_with(&base_canon) {
                    return Err(qid_core::QidError::BadRequest {
                        message: "restore path escapes restore base directory".to_string(),
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(dir).map_err(|e| qid_core::QidError::Internal {
                    message: format!("failed to create restore directory: {e}"),
                })?;
            }
            Err(e) => {
                return Err(qid_core::QidError::Internal {
                    message: format!("failed to inspect restore directory: {e}"),
                });
            }
        }
    }
    // Re-verify the immediate parent after creation (covers junctions that
    // `is_symlink` does not report and were just created or pre-existed).
    if let Ok(canonical) = parent.canonicalize()
        && !canonical.starts_with(&base_canon)
    {
        return Err(qid_core::QidError::BadRequest {
            message: "restore path escapes restore base directory".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod restore_confinement_tests {
    use super::*;
    use qid_ops::{
        BackupObject, RestoreExecutionConfig, RestoreExecutionStatus, build_backup_manifest,
    };

    fn unique_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("qidc-restore-{tag}-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).expect("create restore test dir");
        dir
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn nested_relative_paths_still_restore() {
        let root = unique_dir("nested-ok");
        let source = root.join("source");
        let target = root.join("target");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(&target).expect("target dir");
        let body = b"nested restore body".to_vec();
        let manifest = build_backup_manifest(
            "source",
            "1",
            1,
            vec![BackupObject {
                path: "nested/realms.json".to_string(),
                sha256: qid_ops::sha256_hex(&body),
                bytes: body.len() as u64,
            }],
        )
        .expect("manifest");
        // Source layout mirrors object path.
        std::fs::create_dir_all(source.join("nested")).expect("source nested");
        std::fs::write(source.join("nested/realms.json"), &body).expect("nested source");
        let mut store = LocalRestoreStore::new(source, target.clone());
        let report = qid_ops::run_restore_execution(
            &mut store,
            &manifest,
            RestoreExecutionConfig {
                target_cluster_id: "target".to_string(),
                current_migration_version: "1".to_string(),
                read_only_enabled: true,
                allow_overwrite: false,
                dry_run: false,
            },
        )
        .expect("restore executes");
        assert_eq!(report.status, RestoreExecutionStatus::Restored);
        let written = target.join(format!("{}/nested/realms.json", manifest.backup_id));
        assert_eq!(std::fs::read(&written).expect("restored file"), body);
        cleanup(&root);
    }

    #[cfg(unix)]
    #[test]
    fn target_file_symlink_is_rejected() {
        use std::os::unix::fs::symlink;
        let root = unique_dir("target-file-symlink");
        let target = root.join("target");
        std::fs::create_dir_all(&target).expect("target dir");
        let outside_file = root.join("outside-secret");
        std::fs::write(&outside_file, b"secret").expect("outside file");
        let mut store = LocalRestoreStore::new(root.join("source"), target.clone());
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        symlink(&outside_file, target.join("backup-id/realms.json")).expect("symlink file");
        let err = store
            .write_restore_object("backup-id/realms.json", b"new body", true)
            .expect_err("file symlink must be rejected");
        assert!(
            err.message().contains("symlink") || err.message().contains("escapes"),
            "unexpected error: {}",
            err.message()
        );
        assert_eq!(
            std::fs::read(&outside_file).expect("outside intact"),
            b"secret"
        );
        cleanup(&root);
    }

    #[cfg(unix)]
    #[test]
    fn source_symlink_is_rejected() {
        use std::os::unix::fs::symlink;
        let root = unique_dir("source-symlink");
        let source = root.join("source");
        let outside = root.join("outside");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(&outside).expect("outside dir");
        let secret = outside.join("secret.json");
        std::fs::write(&secret, b"outside secret").expect("outside secret");
        symlink(&secret, source.join("realms.json")).expect("symlink source");
        let store = LocalRestoreStore::new(source, root.join("target"));
        let err = store
            .read_backup_object("realms.json")
            .expect_err("source symlink must be rejected");
        assert!(
            err.message().contains("symlink"),
            "unexpected error: {}",
            err.message()
        );
        cleanup(&root);
    }

    #[cfg(unix)]
    #[test]
    fn source_dir_symlink_escape_is_rejected() {
        use std::os::unix::fs::symlink;
        let root = unique_dir("source-dir-symlink");
        let source = root.join("source");
        let outside = root.join("outside");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(&outside).expect("outside dir");
        std::fs::write(outside.join("realms.json"), b"outside").expect("outside file");
        // source/sub -> outside
        symlink(&outside, source.join("sub")).expect("symlink subdir");
        let store = LocalRestoreStore::new(source, root.join("target"));
        let err = store
            .read_backup_object("sub/realms.json")
            .expect_err("source dir symlink must be rejected");
        assert!(
            err.message().contains("symlink") || err.message().contains("escapes"),
            "unexpected error: {}",
            err.message()
        );
        cleanup(&root);
    }

    #[cfg(windows)]
    #[test]
    fn target_dir_symlink_escape_is_rejected_windows() {
        use std::os::windows::fs::symlink_dir;
        let root = unique_dir("target-symlink-win");
        let source = root.join("source");
        let target = root.join("target");
        let outside = root.join("outside");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(&target).expect("target dir");
        std::fs::create_dir_all(&outside).expect("outside dir");
        let body = b"restore body".to_vec();
        std::fs::write(source.join("realms.json"), &body).expect("source object");
        let manifest = build_backup_manifest(
            "source",
            "1",
            1,
            vec![BackupObject {
                path: "realms.json".to_string(),
                sha256: qid_ops::sha256_hex(&body),
                bytes: body.len() as u64,
            }],
        )
        .expect("manifest");
        symlink_dir(&outside, target.join(&manifest.backup_id)).expect("symlink target");
        let mut store = LocalRestoreStore::new(source, target.clone());
        let report = qid_ops::run_restore_execution(
            &mut store,
            &manifest,
            RestoreExecutionConfig {
                target_cluster_id: "target".to_string(),
                current_migration_version: "1".to_string(),
                read_only_enabled: true,
                allow_overwrite: false,
                dry_run: false,
            },
        )
        .expect("restore reports failure");
        assert_eq!(report.status, RestoreExecutionStatus::Failed);
        assert!(!outside.join("realms.json").exists());
        cleanup(&root);
    }

    #[test]
    fn overwrite_rejects_hardlink_without_touching_either_entry() {
        let root = unique_dir("hardlink-overwrite");
        let source = root.join("source");
        let target = root.join("target");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let outside = root.join("outside-secret");
        std::fs::write(&outside, b"outside original").expect("outside file");
        let linked = target.join("backup-id/realms.json");
        if let Err(e) = std::fs::hard_link(&outside, &linked) {
            // Skip only when the platform or filesystem genuinely cannot
            // create hard links; any other failure is a real test failure.
            if e.kind() == std::io::ErrorKind::Unsupported {
                cleanup(&root);
                return;
            }
            panic!("hard_link failed: {e}");
        }
        let mut store = LocalRestoreStore::new(source, target);
        let err = store
            .write_restore_object("backup-id/realms.json", b"restored body", true)
            .expect_err("hard-linked target must be refused");
        assert!(
            err.message().contains("hard-linked"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read(&outside).expect("outside intact"),
            b"outside original"
        );
        assert_eq!(
            std::fs::read(&linked).expect("target intact"),
            b"outside original"
        );
        cleanup(&root);
    }

    #[test]
    fn overwrite_single_link_target_preserves_existing_permissions() {
        let root = unique_dir("preserve-target-mode");
        let source = root.join("source");
        let target = root.join("target");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        std::fs::write(&object, b"old body").expect("existing object");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600))
                .expect("restrict existing mode");
        }

        let mut store = LocalRestoreStore::new(source, target);
        store
            .write_restore_object("backup-id/realms.json", b"restored body", true)
            .expect("ordinary overwrite succeeds");

        assert_eq!(
            std::fs::read(&object).expect("updated object"),
            b"restored body"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&object)
                    .expect("target metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        cleanup(&root);
    }

    #[cfg(windows)]
    #[test]
    fn source_symlink_is_rejected_windows() {
        use std::os::windows::fs::symlink_file;
        let root = unique_dir("source-symlink-win");
        let source = root.join("source");
        let outside = root.join("outside");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(&outside).expect("outside dir");
        let secret = outside.join("secret.json");
        std::fs::write(&secret, b"outside secret").expect("outside secret");
        symlink_file(&secret, source.join("realms.json")).expect("symlink source");
        let store = LocalRestoreStore::new(source, root.join("target"));
        let err = store
            .read_backup_object("realms.json")
            .expect_err("source symlink must be rejected");
        assert!(err.message().contains("symlink"));
        cleanup(&root);
    }
}
