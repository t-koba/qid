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
fn create_new_file_atomically(
    output_path: &std::path::Path,
    body: &[u8],
) -> Result<(), qid_core::QidError> {
    create_new_with_hook(output_path, body, |file, body| {
        use std::io::Write as _;
        file.write_all(body)
    })
}

fn create_new_with_hook(
    output_path: &std::path::Path,
    body: &[u8],
    write_hook: impl FnOnce(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
) -> Result<(), qid_core::QidError> {
    let parent = output_path
        .parent()
        .ok_or_else(|| qid_core::QidError::BadRequest {
            message: "restore path has no parent directory".to_string(),
        })?;
    let staging = parent.join(format!(".qid-restore-{}.tmp", ulid::Ulid::new()));
    // No explicit mode: the stage inherits the parent directory defaults,
    // exactly as a directly created final file would.
    let mut stage = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging)
        .map_err(|e| qid_core::QidError::Internal {
            message: format!("failed to create restore object: {e}"),
        })?;
    if let Err(e) = write_hook(&mut stage, body) {
        return Err(finish_created_stage_on_write_error(
            stage,
            &staging,
            format!("failed to write restore object: {e}"),
        ));
    }
    // Finish the staged bytes before publication becomes visible.
    {
        use std::io::Write as _;
        if let Err(e) = stage.flush().and_then(|()| stage.sync_all()) {
            return Err(finish_created_stage_on_write_error(
                stage,
                &staging,
                format!("failed to write restore object: {e}"),
            ));
        }
    }
    publish_created_stage(stage, &staging, output_path)
}

// Closes and cleans the stage after a write failure; only the close timing
// and cleanup helper are platform-specific.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn finish_created_stage_on_write_error(
    stage: std::fs::File,
    staging: &std::path::Path,
    message: String,
) -> qid_core::QidError {
    // Keep the live handle for `remove_unix_staging_file`, which clears only
    // the disposable stage ACL on macOS when a copied ACL blocks unlink.
    unix_overwrite_failure(stage, staging, message)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn finish_created_stage_on_write_error(
    stage: std::fs::File,
    staging: &std::path::Path,
    message: String,
) -> qid_core::QidError {
    drop(stage);
    let message = append_create_stage_cleanup(staging, message);
    qid_core::QidError::Internal { message }
}

// Publishes the staged file with no-clobber semantics; only the close timing
// and cleanup helper are platform-specific. Cleanup removes only the
// disposable stage path, never the competitor or final path, and any cleanup
// failure is appended to the error.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn publish_created_stage(
    stage: std::fs::File,
    staging: &std::path::Path,
    output_path: &std::path::Path,
) -> Result<(), qid_core::QidError> {
    // Unix renames an open stage without issue, so the handle stays open for
    // cleanup and is dropped only on success or after cleanup has run.
    if let Err(e) = publish_staged_new_file(staging, output_path) {
        let failed = format!("failed to publish restore object: {e}");
        let cleanup = remove_unix_staging_file(&stage, staging);
        drop(stage);
        if is_publish_target_exists(&e) {
            let message = match cleanup {
                Ok(()) => "target object appeared during restore".to_string(),
                Err(cleanup) => {
                    format!("target object appeared during restore; {cleanup}")
                }
            };
            return Err(qid_core::QidError::BadRequest { message });
        }
        let message = match cleanup {
            Ok(()) => failed,
            Err(cleanup) => format!("{failed}; {cleanup}"),
        };
        return Err(qid_core::QidError::Internal { message });
    }
    drop(stage);
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn publish_created_stage(
    stage: std::fs::File,
    staging: &std::path::Path,
    output_path: &std::path::Path,
) -> Result<(), qid_core::QidError> {
    // Windows cannot rename an open file, so close before publishing.
    drop(stage);
    if let Err(e) = publish_staged_new_file(staging, output_path) {
        if is_publish_target_exists(&e) {
            let message = match remove_create_staging_file(staging) {
                Ok(()) => "target object appeared during restore".to_string(),
                Err(cleanup) => {
                    format!("target object appeared during restore; {cleanup}")
                }
            };
            return Err(qid_core::QidError::BadRequest { message });
        }
        let message =
            append_create_stage_cleanup(staging, format!("failed to publish restore object: {e}"));
        return Err(qid_core::QidError::Internal { message });
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn remove_create_staging_file(staging: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_file(staging) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("failed to remove staged restore object: {error}")),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn append_create_stage_cleanup(staging: &std::path::Path, message: String) -> String {
    match remove_create_staging_file(staging) {
        Ok(()) => message,
        Err(cleanup) => format!("{message}; {cleanup}"),
    }
}

#[cfg(target_os = "linux")]
fn publish_staged_new_file(
    staging: &std::path::Path,
    output_path: &std::path::Path,
) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let old = std::ffi::CString::new(staging.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let new = std::ffi::CString::new(output_path.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let ret = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            old.as_ptr(),
            libc::AT_FDCWD,
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn publish_staged_new_file(
    staging: &std::path::Path,
    output_path: &std::path::Path,
) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let old = std::ffi::CString::new(staging.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let new = std::ffi::CString::new(output_path.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let ret = unsafe { libc::renamex_np(old.as_ptr(), new.as_ptr(), libc::RENAME_EXCL) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn publish_staged_new_file(
    staging: &std::path::Path,
    output_path: &std::path::Path,
) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    fn wide(path: &std::path::Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }
    let from_wide = wide(staging);
    let to_wide = wide(output_path);
    // `MoveFileW` without `MOVEFILE_REPLACE_EXISTING` never replaces an
    // existing destination.
    let succeeded = unsafe {
        windows_sys::Win32::Storage::FileSystem::MoveFileW(from_wide.as_ptr(), to_wide.as_ptr())
    };
    if succeeded == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn publish_staged_new_file(
    staging: &std::path::Path,
    output_path: &std::path::Path,
) -> std::io::Result<()> {
    let _ = (staging, output_path);
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "atomic no-clobber publish is unsupported on this platform",
    ))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_publish_target_exists(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::AlreadyExists {
        return true;
    }
    matches!(error.raw_os_error(), Some(code) if code == libc::EEXIST)
}

#[cfg(windows)]
fn is_publish_target_exists(error: &std::io::Error) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS};
    if error.kind() == std::io::ErrorKind::AlreadyExists {
        return true;
    }
    matches!(
        error.raw_os_error(),
        Some(code) if code == ERROR_ALREADY_EXISTS as i32 || code == ERROR_FILE_EXISTS as i32
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn is_publish_target_exists(_error: &std::io::Error) -> bool {
    false
}

// Atomic staged replacement for an existing regular restore target.
//
// The replacement is staged in the same parent directory (same filesystem)
// and the directory entry is swapped atomically only after the staged bytes
// and access metadata are fully in place. Target ownership, ACL and permission
// bits with setuid/setgid cleared are applied to the stage via its file
// descriptor before any body bytes are written, so the stage is never more
// permissive than the incumbent and never becomes set-ID; the
// already-open stage handle remains writable after restrictive metadata is
// applied (write permission is checked at open time on both Unix and
// Windows), and a write failure therefore leaves the incumbent bytes in
// place. The swap also breaks hard links so outside links keep the old bytes.
// There is deliberately no silent fallback to truncating the incumbent.
//
// Per-target metadata preservation is applied before bytes; failures before
// rename retain the incumbent and surface any stage-cleanup error:
// - Linux: incumbent uid/gid via `fchown`, POSIX ACL `system.posix_acl_access`
//   via `fsetxattr`/`fremovexattr` on the stage fd (absence is preserved by
//   clearing any default-ACL-inherited access ACL), then incumbent permission
//   bits with setuid/setgid (`0o6000`) cleared via `fchmod`; atomic swap with
//   `rename`.
// - macOS: incumbent uid/gid via `fchown`, ACL via descriptor-based
//   `fcopyfile(..., COPYFILE_ACL)`, then incumbent permission bits with
//   setuid/setgid (`0o6000`) cleared via `fchmod`; atomic swap with `rename`.
//   Any `fcopyfile` failure is fatal. If a copied ACL
//   blocks stage cleanup, only that disposable stage ACL is cleared for unlink.
// - Other Unix: fail closed because extended ACL preservation is not
//   implemented there.
// - Windows: incumbent DACL (with its protected/unprotected inheritance
//   flag) applied before body bytes, then swapped with `ReplaceFileW` without
//   ignore-merge flags so ACL merge errors are fatal. Owner/group are not
//   separately changed on the stage.
// On platforms without an atomic staged replacement this fails closed and
// never truncates the incumbent.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn overwrite_regular_file_atomically(
    output_path: &std::path::Path,
    body: &[u8],
) -> Result<(), qid_core::QidError> {
    overwrite_unix_with_hook(output_path, body, |file, body| {
        use std::io::Write as _;
        file.write_all(body)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unix_overwrite_failure(
    stage: std::fs::File,
    staging: &std::path::Path,
    message: String,
) -> qid_core::QidError {
    let message = match remove_unix_staging_file(&stage, staging) {
        Ok(()) => message,
        Err(cleanup) => format!("{message}; {cleanup}"),
    };
    drop(stage);
    qid_core::QidError::Internal { message }
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn remove_unix_staging_file(
    stage: &std::fs::File,
    staging: &std::path::Path,
) -> Result<(), String> {
    match std::fs::remove_file(staging) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            #[cfg(target_os = "macos")]
            {
                use std::os::unix::io::AsRawFd as _;
                // A copied ACL may deny unlink of the stage itself. Restrict
                // this disposable inode, then clear only its ACL before retrying;
                // the incumbent ACL and bytes are never changed.
                let fd = stage.as_raw_fd();
                let restricted = unsafe { libc::fchmod(fd, 0o600 as libc::mode_t) };
                if restricted != 0 {
                    return Err(format!(
                        "failed to remove staged restore object: {error}; failed to restrict stage permissions: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                if let Err(acl_error) = clear_macos_extended_acl(fd) {
                    return Err(format!(
                        "failed to remove staged restore object: {error}; failed to clear stage ACL: {acl_error}"
                    ));
                }
                match std::fs::remove_file(staging) {
                    Ok(()) => Ok(()),
                    Err(retry) if retry.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(retry) => Err(format!(
                        "failed to remove staged restore object after clearing its ACL: {retry}"
                    )),
                }
            }
            #[cfg(target_os = "linux")]
            {
                let _ = stage;
                Err(format!("failed to remove staged restore object: {error}"))
            }
        }
    }
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn overwrite_unix_with_hook(
    output_path: &std::path::Path,
    body: &[u8],
    write_hook: impl FnOnce(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
) -> Result<(), qid_core::QidError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::io::AsRawFd as _;
    let incumbent_file = std::fs::File::open(output_path)
        .or_else(|_| std::fs::OpenOptions::new().write(true).open(output_path))
        .map_err(|e| qid_core::QidError::Internal {
            message: format!("failed to inspect restore object: {e}"),
        })?;
    let incumbent_meta = incumbent_file
        .metadata()
        .map_err(|e| qid_core::QidError::Internal {
            message: format!("failed to inspect restore object: {e}"),
        })?;
    {
        if !incumbent_meta.file_type().is_file() {
            return Err(qid_core::QidError::BadRequest {
                message: "refuses to overwrite non-regular restore object".to_string(),
            });
        }
    }
    let incumbent_mode = {
        use std::os::unix::fs::PermissionsExt as _;
        incumbent_meta.permissions().mode() & 0o7777
    };
    // Set-ID bits are never carried to the replacement, even when the
    // incumbent has them. Owner/group, ACL and ordinary rwx bits are still
    // preserved; only `0o6000` is stripped.
    let preserved_mode = incumbent_mode & !0o6000;
    let (incumbent_uid, incumbent_gid) = {
        use std::os::unix::fs::MetadataExt as _;
        (incumbent_meta.uid(), incumbent_meta.gid())
    };
    #[cfg(target_os = "linux")]
    let incumbent_acl = read_posix_acl_via_fd(incumbent_file.as_raw_fd())
        .map_err(|message| qid_core::QidError::Internal { message })?;
    let parent = output_path
        .parent()
        .ok_or_else(|| qid_core::QidError::BadRequest {
            message: "restore path has no parent directory".to_string(),
        })?;
    let staging = parent.join(format!(".qid-restore-{}.tmp", ulid::Ulid::new()));
    let mut stage = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)
        .map_err(|e| qid_core::QidError::Internal {
            message: format!("failed to create restore object: {e}"),
        })?;
    let chowned = unsafe { libc::fchown(stage.as_raw_fd(), incumbent_uid, incumbent_gid) };
    if chowned != 0 {
        let error = std::io::Error::last_os_error();
        return Err(unix_overwrite_failure(
            stage,
            &staging,
            format!("failed to preserve restore object ownership: {error}"),
        ));
    }
    #[cfg(target_os = "linux")]
    if let Err(message) = apply_posix_acl_to_stage_fd(stage.as_raw_fd(), incumbent_acl.as_deref()) {
        return Err(unix_overwrite_failure(stage, &staging, message));
    }
    #[cfg(target_os = "macos")]
    if let Err(message) =
        copy_acl_macos_via_fcopyfile(incumbent_file.as_raw_fd(), stage.as_raw_fd())
    {
        return Err(unix_overwrite_failure(stage, &staging, message));
    }
    let chmoded = unsafe { libc::fchmod(stage.as_raw_fd(), preserved_mode as libc::mode_t) };
    if chmoded != 0 {
        let error = std::io::Error::last_os_error();
        return Err(unix_overwrite_failure(
            stage,
            &staging,
            format!("failed to preserve restore object permissions: {error}"),
        ));
    }
    if let Err(e) = write_hook(&mut stage, body) {
        return Err(unix_overwrite_failure(
            stage,
            &staging,
            format!("failed to write restore object: {e}"),
        ));
    }
    // Writes must not make the replacement set-ID. Reassert the cleared mode
    // after the body lands (without touching the staged ACL), then verify the
    // stage carries no set-ID bits before the replacement becomes visible.
    {
        let chmoded = unsafe { libc::fchmod(stage.as_raw_fd(), preserved_mode as libc::mode_t) };
        if chmoded != 0 {
            let error = std::io::Error::last_os_error();
            return Err(unix_overwrite_failure(
                stage,
                &staging,
                format!("failed to preserve restore object permissions: {error}"),
            ));
        }
        let actual_mode = {
            use std::os::unix::fs::PermissionsExt as _;
            stage
                .metadata()
                .map(|metadata| metadata.permissions().mode() & 0o7777)
        };
        match actual_mode {
            Ok(mode) if mode == preserved_mode && mode & 0o6000 == 0 => {}
            _ => {
                return Err(unix_overwrite_failure(
                    stage,
                    &staging,
                    "failed to preserve restore object permissions: mode was not retained"
                        .to_string(),
                ));
            }
        }
    }
    drop(incumbent_file);
    if let Err(e) = std::fs::rename(&staging, output_path) {
        return Err(unix_overwrite_failure(
            stage,
            &staging,
            format!("failed to replace restore object: {e}"),
        ));
    }
    drop(stage);
    Ok(())
}
#[cfg(target_os = "linux")]
fn read_posix_acl_via_fd(fd: std::os::unix::io::RawFd) -> Result<Option<Vec<u8>>, String> {
    use std::ffi::CString;
    let name = CString::new("system.posix_acl_access")
        .map_err(|e| format!("failed to preserve restore object ACL: {e}"))?;
    let size = unsafe { libc::fgetxattr(fd, name.as_ptr(), std::ptr::null_mut(), 0) };
    if size < 0 {
        let code = std::io::Error::last_os_error().raw_os_error();
        if code == Some(libc::ENODATA)
            || code == Some(libc::ENOTSUP)
            || code == Some(libc::ENOSYS)
            || code == Some(libc::EOPNOTSUPP)
        {
            return Ok(None);
        }
        return Err(format!(
            "failed to preserve restore object ACL: {}",
            std::io::Error::last_os_error()
        ));
    }
    if size == 0 {
        return Ok(None);
    }
    let mut buffer = vec![0u8; size as usize];
    let got =
        unsafe { libc::fgetxattr(fd, name.as_ptr(), buffer.as_mut_ptr().cast(), buffer.len()) };
    if got < 0 {
        return Err(format!(
            "failed to preserve restore object ACL: {}",
            std::io::Error::last_os_error()
        ));
    }
    buffer.truncate(got as usize);
    if buffer.is_empty() {
        return Ok(None);
    }
    Ok(Some(buffer))
}
#[cfg(target_os = "linux")]
fn apply_posix_acl_to_stage_fd(
    fd: std::os::unix::io::RawFd,
    acl: Option<&[u8]>,
) -> Result<(), String> {
    use std::ffi::CString;
    let name = CString::new("system.posix_acl_access")
        .map_err(|e| format!("failed to preserve restore object ACL: {e}"))?;
    if let Some(bytes) = acl {
        let applied =
            unsafe { libc::fsetxattr(fd, name.as_ptr(), bytes.as_ptr().cast(), bytes.len(), 0) };
        if applied != 0 {
            return Err(format!(
                "failed to preserve restore object ACL: {}",
                std::io::Error::last_os_error()
            ));
        }
        return Ok(());
    }
    let removed = unsafe { libc::fremovexattr(fd, name.as_ptr()) };
    if removed != 0 {
        let code = std::io::Error::last_os_error().raw_os_error();
        if code == Some(libc::ENODATA)
            || code == Some(libc::ENOTSUP)
            || code == Some(libc::ENOSYS)
            || code == Some(libc::EOPNOTSUPP)
        {
            return Ok(());
        }
        return Err(format!(
            "failed to preserve restore object ACL absence: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}
#[cfg(target_os = "macos")]
fn copy_acl_macos_via_fcopyfile(
    from_fd: std::os::unix::io::RawFd,
    to_fd: std::os::unix::io::RawFd,
) -> Result<(), String> {
    unsafe {
        let state = libc::copyfile_state_alloc();
        if state.is_null() {
            return Err(
                "failed to preserve restore object ACL: copy state allocation failed".to_string(),
            );
        }
        let ret = libc::fcopyfile(from_fd, to_fd, state, libc::COPYFILE_ACL);
        let error = (ret != 0).then(std::io::Error::last_os_error);
        libc::copyfile_state_free(state);
        if let Some(error) = error {
            return Err(format!("failed to preserve restore object ACL: {error}"));
        }
    }
    Ok(())
}
#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn acl_init(count: libc::c_int) -> *mut libc::c_void;
    fn acl_set_fd_np(fd: libc::c_int, acl: *mut libc::c_void, acl_type: libc::c_int)
    -> libc::c_int;
    fn acl_free(obj: *mut libc::c_void) -> libc::c_int;
}
#[cfg(target_os = "macos")]
fn clear_macos_extended_acl(fd: std::os::unix::io::RawFd) -> Result<(), String> {
    const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
    let acl = unsafe { acl_init(0) };
    if acl.is_null() {
        return Err(format!(
            "failed to allocate empty stage ACL: {}",
            std::io::Error::last_os_error()
        ));
    }
    let result = unsafe { acl_set_fd_np(fd, acl, ACL_TYPE_EXTENDED) };
    let set_error = (result != 0).then(std::io::Error::last_os_error);
    let _ = unsafe { acl_free(acl) };
    if let Some(error) = set_error {
        return Err(format!("failed to clear stage ACL: {error}"));
    }
    Ok(())
}
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn overwrite_regular_file_atomically(
    output_path: &std::path::Path,
    body: &[u8],
) -> Result<(), qid_core::QidError> {
    let _ = (output_path, body);
    Err(qid_core::QidError::Internal {
        message:
            "atomic overwrite with access-control preservation is unsupported on this Unix platform"
                .to_string(),
    })
}
#[cfg(windows)]
fn overwrite_regular_file_atomically(
    output_path: &std::path::Path,
    body: &[u8],
) -> Result<(), qid_core::QidError> {
    overwrite_windows_with_hook(output_path, body, |file, body| {
        use std::io::Write as _;
        file.write_all(body)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })
}
#[cfg(windows)]
fn overwrite_windows_with_hook(
    output_path: &std::path::Path,
    body: &[u8],
    write_hook: impl FnOnce(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
) -> Result<(), qid_core::QidError> {
    let parent = output_path
        .parent()
        .ok_or_else(|| qid_core::QidError::BadRequest {
            message: "restore path has no parent directory".to_string(),
        })?;
    let staging = parent.join(format!(".qid-restore-{}.tmp", ulid::Ulid::new()));
    let mut stage = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging)
        .map_err(|e| qid_core::QidError::Internal {
            message: format!("failed to create restore object: {e}"),
        })?;
    if let Err(message) = copy_dacl_for_replace(output_path, &staging) {
        drop(stage);
        let _ = std::fs::remove_file(&staging);
        return Err(qid_core::QidError::Internal { message });
    }
    if let Err(e) = write_hook(&mut stage, body) {
        drop(stage);
        let _ = std::fs::remove_file(&staging);
        return Err(qid_core::QidError::Internal {
            message: format!("failed to write restore object: {e}"),
        });
    }
    drop(stage);
    if let Err(message) = replace_file_atomic(output_path, &staging) {
        let _ = std::fs::remove_file(&staging);
        return Err(qid_core::QidError::Internal { message });
    }
    Ok(())
}
#[cfg(windows)]
fn copy_dacl_for_replace(
    source: &std::path::Path,
    staging: &std::path::Path,
) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl,
        PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
        UNPROTECTED_DACL_SECURITY_INFORMATION,
    };
    fn wide(path: &std::path::Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }
    let source_wide = wide(source);
    let staging_wide = wide(staging);
    let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
    let mut descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            source_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!(
            "failed to preserve restore object ACL: {}",
            std::io::Error::from_raw_os_error(status as i32)
        ));
    }
    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    let control_ok =
        unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) };
    if control_ok == 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            LocalFree(descriptor as _);
        }
        return Err(format!("failed to preserve restore object ACL: {err}"));
    }
    let protection = if (control & SE_DACL_PROTECTED) != 0 {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    let security_info = DACL_SECURITY_INFORMATION | protection;
    let status = unsafe {
        SetNamedSecurityInfoW(
            staging_wide.as_ptr(),
            SE_FILE_OBJECT,
            security_info,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl as *const windows_sys::Win32::Security::ACL,
            std::ptr::null(),
        )
    };
    unsafe {
        LocalFree(descriptor as _);
    }
    if status != ERROR_SUCCESS {
        return Err(format!(
            "failed to preserve restore object ACL: {}",
            std::io::Error::from_raw_os_error(status as i32)
        ));
    }
    Ok(())
}
#[cfg(windows)]
fn replace_file_atomic(
    replaced: &std::path::Path,
    replacement: &std::path::Path,
) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;
    fn wide(path: &std::path::Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }
    let replaced_wide = wide(replaced);
    let replacement_wide = wide(replacement);
    let succeeded = unsafe {
        ReplaceFileW(
            replaced_wide.as_ptr(),
            replacement_wide.as_ptr(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if succeeded == 0 {
        return Err(format!(
            "failed to replace restore object: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}
#[cfg(not(any(unix, windows)))]
fn overwrite_regular_file_atomically(
    output_path: &std::path::Path,
    body: &[u8],
) -> Result<(), qid_core::QidError> {
    let _ = (output_path, body);
    Err(qid_core::QidError::Internal {
        message: "atomic overwrite is unsupported on this platform".to_string(),
    })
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

    #[cfg(target_os = "macos")]
    fn macos_acl_entries(path: &std::path::Path) -> Vec<String> {
        use std::process::Command;
        let output = Command::new("ls")
            .args(["-le", path.to_string_lossy().as_ref()])
            .output()
            .expect("ls -le must run");
        assert!(output.status.success(), "ls -le must succeed");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| line.trim_start().starts_with("0:"))
            .map(str::to_owned)
            .collect()
    }

    #[cfg(target_os = "macos")]
    fn clear_macos_acl(path: &std::path::Path) {
        use std::process::Command;
        let status = Command::new("chmod")
            .args(["-N", path.to_string_lossy().as_ref()])
            .status()
            .expect("macOS chmod must run");
        assert!(status.success(), "macOS ACL fixture must be removable");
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

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn overwrite_breaks_hardlink_without_touching_outside_inode() {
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
        store
            .write_restore_object("backup-id/realms.json", b"restored body", true)
            .expect("overwrite over a hard link succeeds by replacing the entry");
        // The restore path carries the new bytes while the outside link keeps
        // the old bytes byte-for-byte: the staged rename breaks the link
        // instead of writing through the shared inode.
        assert_eq!(
            std::fs::read(&linked).expect("target restored"),
            b"restored body"
        );
        assert_eq!(
            std::fs::read(&outside).expect("outside intact"),
            b"outside original"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let outside_ino = std::fs::metadata(&outside).expect("outside meta").ino();
            let linked_ino = std::fs::metadata(&linked).expect("linked meta").ino();
            assert_ne!(
                outside_ino, linked_ino,
                "staged replace must break the hard link"
            );
        }
        cleanup(&root);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn overwrite_write_failure_leaves_incumbent_unchanged() {
        // Deterministic injected stage-write failure: no process-global
        // limits or signals, so this test is safe to run in parallel with
        // other tests. The hook fails after ownership/mode/ACL have been
        // applied to the stage, exercising the same cleanup path production
        // uses for real write errors.
        let root = unique_dir("overwrite-write-failure");
        let target = root.join("target");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        std::fs::write(&object, b"old body").expect("existing object");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600))
                .expect("restrict existing mode");
        }
        let err = super::overwrite_unix_with_hook(
            &object,
            b"replacement that must not land",
            |file, body| {
                use std::io::Write as _;
                file.write_all(&body[..8])?;
                Err(std::io::Error::other("injected stage write failure"))
            },
        )
        .expect_err("injected write must fail");
        assert!(
            err.message().contains("failed to write restore object"),
            "unexpected error: {}",
            err.message()
        );
        assert_eq!(
            std::fs::read(&object).expect("incumbent intact"),
            b"old body"
        );
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&object)
                    .expect("incumbent meta")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        let parent = object.parent().expect("parent");
        let leftovers: Vec<_> = std::fs::read_dir(parent)
            .expect("read parent")
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .filter(|name| name.to_string_lossy().starts_with(".qid-restore-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "staged file must be removed: {leftovers:?}"
        );
        cleanup(&root);
    }
    #[cfg(windows)]
    #[test]
    fn overwrite_write_failure_leaves_incumbent_unchanged_windows() {
        let root = unique_dir("overwrite-write-failure-win");
        let target = root.join("target");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        std::fs::write(&object, b"old body").expect("existing object");
        let err = super::overwrite_windows_with_hook(
            &object,
            b"replacement that must not land",
            |file, body| {
                use std::io::Write as _;
                file.write_all(&body[..8])?;
                Err(std::io::Error::other("injected stage write failure"))
            },
        )
        .expect_err("injected write must fail");
        assert!(
            err.message().contains("failed to write restore object"),
            "unexpected error: {}",
            err.message()
        );
        assert_eq!(
            std::fs::read(&object).expect("incumbent intact"),
            b"old body"
        );
        let parent = object.parent().expect("parent");
        let leftovers: Vec<_> = std::fs::read_dir(parent)
            .expect("read parent")
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .filter(|name| name.to_string_lossy().starts_with(".qid-restore-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "staged file must be removed: {leftovers:?}"
        );
        cleanup(&root);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn overwrite_supports_read_only_targets() {
        use std::os::unix::fs::PermissionsExt as _;
        if unsafe { libc::geteuid() } == 0 {
            // A privileged process can also open mode-0444 files writable, so
            // verify this compatibility behavior as an ordinary user.
            return;
        }
        let root = unique_dir("read-only-target");
        let source = root.join("source");
        let target = root.join("target");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        std::fs::write(&object, b"old body").expect("existing object");
        std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o444))
            .expect("remove write permission");

        let mut store = LocalRestoreStore::new(source, target);
        store
            .write_restore_object("backup-id/realms.json", b"restored body", true)
            .expect("read-only incumbent remains replaceable through its parent");
        assert_eq!(
            std::fs::metadata(&object)
                .expect("target metadata")
                .permissions()
                .mode()
                & 0o777,
            0o444,
            "replacement preserves the read-only mode"
        );
        assert_eq!(
            std::fs::read(&object).expect("updated object"),
            b"restored body"
        );
        cleanup(&root);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn overwrite_clears_setuid_setgid_mode_bits() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let root = unique_dir("clear-setid-mode");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("restrict test directory");
        let source = root.join("source");
        let target = root.join("target");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        std::fs::write(&object, b"old body").expect("existing object");
        std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o6750))
            .expect("set special mode bits");
        let fixture_mode = std::fs::metadata(&object)
            .expect("fixture metadata")
            .permissions()
            .mode()
            & 0o7777;
        if fixture_mode & 0o6000 == 0 {
            // Filesystem did not retain the set-ID fixture (for example a
            // nosuid mount); there is nothing to clear.
            cleanup(&root);
            return;
        }
        assert_eq!(
            fixture_mode & 0o777,
            0o750,
            "fixture must carry the ordinary rwx bits under test"
        );
        let (uid_before, gid_before) = {
            let meta = std::fs::metadata(&object).expect("fixture ownership");
            (meta.uid(), meta.gid())
        };

        let mut store = LocalRestoreStore::new(source, target);
        store
            .write_restore_object("backup-id/realms.json", b"restored body", true)
            .expect("overwrite succeeds while clearing set-ID bits");
        let after_mode = std::fs::metadata(&object)
            .expect("target metadata")
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(
            after_mode & 0o6000,
            0,
            "restore must not preserve incumbent setuid/setgid bits"
        );
        assert_eq!(
            after_mode & 0o777,
            0o750,
            "ordinary rwx bits must survive the staged replacement"
        );
        let after_meta = std::fs::metadata(&object).expect("after metadata");
        assert_eq!(
            (after_meta.uid(), after_meta.gid()),
            (uid_before, gid_before),
            "ownership must survive the staged replacement"
        );
        assert_eq!(
            std::fs::read(&object).expect("updated object"),
            b"restored body"
        );
        cleanup(&root);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn overwrite_supports_write_only_targets() {
        use std::os::unix::fs::PermissionsExt as _;
        if unsafe { libc::geteuid() } == 0 {
            // A privileged process can read mode-0222 files regardless of the
            // descriptor flags, so this regression is meaningful only as an
            // ordinary user (as on the supported CI runners).
            return;
        }
        let root = unique_dir("write-only-target");
        let source = root.join("source");
        let target = root.join("target");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        std::fs::write(&object, b"old body").expect("existing object");
        std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o222))
            .expect("remove read permission");

        let mut store = LocalRestoreStore::new(source, target);
        store
            .write_restore_object("backup-id/realms.json", b"restored body", true)
            .expect("write-only incumbent remains overwritable");
        assert_eq!(
            std::fs::metadata(&object)
                .expect("target metadata")
                .permissions()
                .mode()
                & 0o777,
            0o222,
            "replacement preserves the write-only mode"
        );
        std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600))
            .expect("temporarily restore read permission for content assertion");
        assert_eq!(
            std::fs::read(&object).expect("updated object"),
            b"restored body"
        );
        cleanup(&root);
    }

    #[cfg(all(unix, target_os = "linux"))]
    #[test]
    fn overwrite_preserves_posix_acl_xattr_where_supported() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        fn get_acl(path: &std::path::Path) -> Option<Vec<u8>> {
            let path_c = CString::new(path.as_os_str().as_bytes()).ok()?;
            let name = CString::new("system.posix_acl_access").ok()?;
            let size =
                unsafe { libc::getxattr(path_c.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
            if size < 0 {
                return None;
            }
            if size == 0 {
                return Some(Vec::new());
            }
            let mut buffer = vec![0u8; size as usize];
            let got = unsafe {
                libc::getxattr(
                    path_c.as_ptr(),
                    name.as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if got < 0 {
                return None;
            }
            buffer.truncate(got as usize);
            Some(buffer)
        }
        let root = unique_dir("preserve-posix-acl");
        let source = root.join("source");
        let target = root.join("target");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        std::fs::write(&object, b"old body").expect("existing object");
        std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o640))
            .expect("restrict existing mode");
        const UNDEF: u32 = 0xffff_ffff;
        fn acl_blob() -> Vec<u8> {
            let mut blob = Vec::new();
            blob.extend_from_slice(&2u32.to_le_bytes());
            for (tag, perm, id) in [
                (1u16, 6u16, UNDEF),
                (2u16, 4u16, 65534u32),
                (4u16, 4u16, UNDEF),
                (16u16, 4u16, UNDEF),
                (32u16, 0u16, UNDEF),
            ] {
                blob.extend_from_slice(&tag.to_le_bytes());
                blob.extend_from_slice(&perm.to_le_bytes());
                blob.extend_from_slice(&id.to_le_bytes());
            }
            blob
        }
        let object_c = CString::new(object.as_os_str().as_bytes()).expect("object cstring");
        let name = CString::new("system.posix_acl_access").expect("acl name");
        let blob = acl_blob();
        let applied = unsafe {
            libc::setxattr(
                object_c.as_ptr(),
                name.as_ptr(),
                blob.as_ptr().cast(),
                blob.len(),
                0,
            )
        };
        if applied != 0 {
            let code = std::io::Error::last_os_error().raw_os_error();
            if code == Some(libc::ENOTSUP)
                || code == Some(libc::ENOSYS)
                || code == Some(libc::EPERM)
                || code == Some(libc::EOPNOTSUPP)
            {
                cleanup(&root);
                return;
            }
            panic!(
                "setxattr for POSIX ACL fixture failed: {}",
                std::io::Error::last_os_error()
            );
        }
        std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o222))
            .expect("make ACL fixture write-only");
        let before = get_acl(&object).expect("ACL fixture must be readable");
        let mut store = LocalRestoreStore::new(source, target);
        store
            .write_restore_object("backup-id/realms.json", b"restored body", true)
            .expect("overwrite with extended ACL succeeds");
        assert_eq!(
            std::fs::metadata(&object)
                .expect("target metadata")
                .permissions()
                .mode()
                & 0o777,
            0o222,
            "write-only mode must survive the staged replacement"
        );
        assert_eq!(
            get_acl(&object).expect("ACL must remain readable"),
            before,
            "POSIX ACL xattr must survive a write-only staged replacement"
        );
        std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600))
            .expect("temporarily restore read permission for content assertion");
        assert_eq!(
            std::fs::read(&object).expect("updated object"),
            b"restored body"
        );
        cleanup(&root);
    }
    #[cfg(all(unix, target_os = "linux"))]
    #[test]
    fn overwrite_clears_inherited_default_acl_when_incumbent_has_none() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        fn get_access_acl(path: &std::path::Path) -> Result<Option<Vec<u8>>, i32> {
            let path_c = CString::new(path.as_os_str().as_bytes()).expect("path cstring");
            let name = CString::new("system.posix_acl_access").expect("acl name");
            let size =
                unsafe { libc::getxattr(path_c.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
            if size < 0 {
                let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if code == libc::ENODATA {
                    return Ok(None);
                }
                return Err(code);
            }
            if size == 0 {
                return Ok(None);
            }
            let mut buffer = vec![0u8; size as usize];
            let got = unsafe {
                libc::getxattr(
                    path_c.as_ptr(),
                    name.as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if got < 0 {
                let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if code == libc::ENODATA {
                    return Ok(None);
                }
                return Err(code);
            }
            buffer.truncate(got as usize);
            Ok(Some(buffer))
        }
        const UNDEF: u32 = 0xffff_ffff;
        fn default_blob() -> Vec<u8> {
            let mut blob = Vec::new();
            blob.extend_from_slice(&2u32.to_le_bytes());
            for (tag, perm, id) in [
                (1u16, 7u16, UNDEF),
                (2u16, 4u16, 65534u32),
                (4u16, 4u16, UNDEF),
                (16u16, 4u16, UNDEF),
                (32u16, 0u16, UNDEF),
            ] {
                blob.extend_from_slice(&tag.to_le_bytes());
                blob.extend_from_slice(&perm.to_le_bytes());
                blob.extend_from_slice(&id.to_le_bytes());
            }
            blob
        }
        let root = unique_dir("clear-inherited-acl");
        let source = root.join("source");
        let parent = root.join("target/backup-id");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(&parent).expect("backup dir");
        let parent_c = CString::new(parent.as_os_str().as_bytes()).expect("parent cstring");
        let default_name = CString::new("system.posix_acl_default").expect("default name");
        let blob = default_blob();
        let applied = unsafe {
            libc::setxattr(
                parent_c.as_ptr(),
                default_name.as_ptr(),
                blob.as_ptr().cast(),
                blob.len(),
                0,
            )
        };
        if applied != 0 {
            let code = std::io::Error::last_os_error().raw_os_error();
            if code == Some(libc::ENOTSUP)
                || code == Some(libc::ENOSYS)
                || code == Some(libc::EPERM)
                || code == Some(libc::EOPNOTSUPP)
            {
                cleanup(&root);
                return;
            }
            panic!(
                "setxattr for default ACL fixture failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let object = parent.join("realms.json");
        std::fs::write(&object, b"old body").expect("existing object");
        std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600))
            .expect("restrict existing mode");
        let object_c = CString::new(object.as_os_str().as_bytes()).expect("object cstring");
        let access_name = CString::new("system.posix_acl_access").expect("access name");
        let removed = unsafe { libc::removexattr(object_c.as_ptr(), access_name.as_ptr()) };
        if removed != 0 {
            let code = std::io::Error::last_os_error().raw_os_error();
            if code != Some(libc::ENODATA)
                && code != Some(libc::ENOTSUP)
                && code != Some(libc::ENOSYS)
                && code != Some(libc::EOPNOTSUPP)
            {
                panic!(
                    "removexattr for incumbent ACL fixture failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        match get_access_acl(&object) {
            Ok(None) => {}
            Ok(Some(_)) => panic!("incumbent fixture must have no access ACL"),
            Err(code) => {
                if code == libc::ENOTSUP || code == libc::ENOSYS || code == libc::EOPNOTSUPP {
                    cleanup(&root);
                    return;
                }
                panic!("getxattr for incumbent fixture failed: {code}");
            }
        }
        let mut store = LocalRestoreStore::new(source, root.join("target"));
        store
            .write_restore_object("backup-id/realms.json", b"restored body", true)
            .expect("overwrite with no incumbent ACL succeeds");
        assert_eq!(
            std::fs::read(&object).expect("updated object"),
            b"restored body"
        );
        assert_eq!(
            std::fs::metadata(&object)
                .expect("target metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(
            matches!(get_access_acl(&object), Ok(None)),
            "stage must not retain inherited access ACL when incumbent has none"
        );
        cleanup(&root);
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    #[test]
    fn overwrite_fails_closed_on_unhandled_unix_acl_platforms() {
        let root = unique_dir("unsupported-unix-acl");
        let target = root.join("target");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        std::fs::write(&object, b"old body").expect("existing object");
        let mut store = LocalRestoreStore::new(root.join("source"), target);
        let err = store
            .write_restore_object("backup-id/realms.json", b"replacement", true)
            .expect_err("unsupported ACL platform must fail closed");
        assert!(err.message().contains("unsupported"));
        assert_eq!(
            std::fs::read(&object).expect("incumbent intact"),
            b"old body"
        );
        cleanup(&root);
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn overwrite_preserves_macos_acl() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::process::Command;
        let root = unique_dir("preserve-macos-acl");
        let source = root.join("source");
        let target = root.join("target");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        std::fs::write(&object, b"old body").expect("existing object");
        std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o640))
            .expect("restrict existing mode");
        // This ACL is observable without denying the delete right needed by
        // atomic replacement; deny-delete behavior is covered separately.
        let chmod_status = Command::new("chmod")
            .args([
                "+a",
                "everyone deny readextattr",
                object.to_string_lossy().as_ref(),
            ])
            .status()
            .expect("macOS chmod must run");
        assert!(
            chmod_status.success(),
            "macOS ACL fixture must be installed"
        );
        let acl_before = macos_acl_entries(&object);
        assert!(!acl_before.is_empty(), "macOS ACL fixture must be visible");
        let mut store = LocalRestoreStore::new(source, target);
        store
            .write_restore_object("backup-id/realms.json", b"restored body", true)
            .expect("overwrite succeeds");
        assert_eq!(
            std::fs::read(&object).expect("updated object"),
            b"restored body"
        );
        assert_eq!(
            std::fs::metadata(&object)
                .expect("target metadata")
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        assert_eq!(
            macos_acl_entries(&object),
            acl_before,
            "macOS ACL entries must survive the staged replacement"
        );
        clear_macos_acl(&object);
        cleanup(&root);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn overwrite_respects_macos_deny_delete_and_cleans_stage() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::process::Command;
        let root = unique_dir("deny-delete-macos-acl");
        let source = root.join("source");
        let target = root.join("target");
        let backup_dir = target.join("backup-id");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(&backup_dir).expect("backup dir");
        let object = backup_dir.join("realms.json");
        std::fs::write(&object, b"incumbent body").expect("existing object");
        std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o640))
            .expect("restrict existing mode");
        let chmod_status = Command::new("chmod")
            .args([
                "+a",
                "everyone deny delete",
                object.to_string_lossy().as_ref(),
            ])
            .status()
            .expect("macOS chmod must run");
        assert!(
            chmod_status.success(),
            "macOS ACL fixture must be installed"
        );
        let acl_before = macos_acl_entries(&object);
        assert!(!acl_before.is_empty(), "macOS ACL fixture must be visible");

        let mut store = LocalRestoreStore::new(source, target);
        let error = store
            .write_restore_object("backup-id/realms.json", b"replacement body", true)
            .expect_err("an ACL denying delete must refuse atomic replacement");
        assert!(
            error.message().contains("failed to replace restore object"),
            "replacement should fail at the ACL-protected rename: {}",
            error.message()
        );
        assert_eq!(
            std::fs::read(&object).expect("incumbent remains readable"),
            b"incumbent body"
        );
        assert_eq!(
            std::fs::metadata(&object)
                .expect("target metadata")
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        assert_eq!(macos_acl_entries(&object), acl_before);
        let remaining = std::fs::read_dir(&backup_dir)
            .expect("backup directory")
            .map(|entry| {
                entry
                    .expect("directory entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect::<Vec<_>>();
        assert_eq!(remaining, vec!["realms.json".to_string()]);
        clear_macos_acl(&object);
        cleanup(&root);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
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
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn overwrite_preserves_ownership_where_supported() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let root = unique_dir("preserve-ownership");
        let source = root.join("source");
        let target = root.join("target");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        std::fs::write(&object, b"old body").expect("existing object");
        std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600))
            .expect("restrict existing mode");
        let before = std::fs::metadata(&object).expect("before meta");
        let (uid, gid) = (before.uid(), before.gid());
        let mut store = LocalRestoreStore::new(source, target);
        store
            .write_restore_object("backup-id/realms.json", b"restored body", true)
            .expect("overwrite succeeds");
        let after = std::fs::metadata(&object).expect("after meta");
        assert_eq!((after.uid(), after.gid()), (uid, gid));
        assert_eq!(after.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::read(&object).expect("updated object"),
            b"restored body"
        );
        cleanup(&root);
    }
    #[cfg(windows)]
    #[test]
    fn overwrite_preserves_protected_windows_dacl() {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
        use windows_sys::Win32::Security::Authorization::{
            GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
        };
        use windows_sys::Win32::Security::{
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl,
            PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
        };

        fn wide(path: &std::path::Path) -> Vec<u16> {
            path.as_os_str().encode_wide().chain(Some(0)).collect()
        }
        fn dacl_snapshot(path: &std::path::Path) -> (Vec<u8>, bool) {
            let name = wide(path);
            let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
            let mut descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR =
                std::ptr::null_mut();
            let status = unsafe {
                GetNamedSecurityInfoW(
                    name.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut dacl,
                    std::ptr::null_mut(),
                    &mut descriptor,
                )
            };
            assert_eq!(status, ERROR_SUCCESS, "query DACL");
            let mut control = 0u16;
            let mut revision = 0u32;
            let control_ok =
                unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) };
            assert_ne!(control_ok, 0, "query DACL protection state");
            let acl_bytes = if dacl.is_null() {
                Vec::new()
            } else {
                let size = unsafe { usize::from((*dacl).AclSize) };
                unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), size) }.to_vec()
            };
            unsafe {
                LocalFree(descriptor as _);
            }
            (acl_bytes, control & SE_DACL_PROTECTED != 0)
        }

        let root = unique_dir("preserve-protected-dacl");
        let source = root.join("source");
        let target = root.join("target");
        std::fs::create_dir_all(&source).expect("source dir");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        std::fs::write(&object, b"old body").expect("existing object");

        let object_wide = wide(&object);
        let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
        let mut descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR =
            std::ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                object_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(status, ERROR_SUCCESS, "query incumbent DACL");
        let status = unsafe {
            SetNamedSecurityInfoW(
                object_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        };
        unsafe {
            LocalFree(descriptor as _);
        }
        assert_eq!(status, ERROR_SUCCESS, "protect incumbent DACL");
        let before = dacl_snapshot(&object);
        assert!(before.1, "fixture DACL must be protected");

        let mut store = LocalRestoreStore::new(source, target);
        store
            .write_restore_object("backup-id/realms.json", b"restored body", true)
            .expect("overwrite with protected DACL succeeds");
        assert_eq!(
            std::fs::read(&object).expect("updated object"),
            b"restored body"
        );
        let after = dacl_snapshot(&object);
        assert!(after.1, "replacement must retain DACL protection");
        assert_eq!(after.0, before.0, "replacement must retain the DACL");
        cleanup(&root);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn create_partial_write_leaves_no_target_and_retry_succeeds() {
        // Deterministic injected stage-write failure: no process-global
        // limits or signals, so this test is safe to run in parallel with
        // other tests. The hook fails after a partial staged write,
        // exercising the same cleanup path production uses for real write
        // errors.
        let root = unique_dir("create-partial-write");
        let target = root.join("target");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        assert!(!object.exists());
        let err =
            super::create_new_with_hook(&object, b"new body that must not land", |file, body| {
                use std::io::Write as _;
                file.write_all(&body[..8])?;
                Err(std::io::Error::other("injected stage write failure"))
            })
            .expect_err("injected write must fail");
        assert!(
            err.message().contains("failed to write restore object"),
            "unexpected error: {}",
            err.message()
        );
        assert!(
            !object.exists(),
            "partial staged write must leave no final path"
        );
        let parent = object.parent().expect("parent");
        let leftovers: Vec<_> = std::fs::read_dir(parent)
            .expect("read parent")
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .filter(|name| name.to_string_lossy().starts_with(".qid-restore-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "staged file must be removed: {leftovers:?}"
        );
        // A retry through the public restore path succeeds after the
        // staged failure leaves no final path.
        let mut store = LocalRestoreStore::new(root.join("source"), target.clone());
        store
            .write_restore_object(
                "backup-id/realms.json",
                b"new body that must not land",
                false,
            )
            .expect("retry after staged failure succeeds");
        assert_eq!(
            std::fs::read(&object).expect("restored file"),
            b"new body that must not land"
        );
        let leftovers: Vec<_> = std::fs::read_dir(parent)
            .expect("read parent")
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .filter(|name| name.to_string_lossy().starts_with(".qid-restore-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "no stage must remain after retry: {leftovers:?}"
        );
        cleanup(&root);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn create_competing_target_before_commit_keeps_competitor() {
        // Deterministic injected race: the competitor appears after staging
        // but before the no-clobber commit, exercising the same publication
        // path production uses for a real late arrival.
        let root = unique_dir("create-competing-target");
        let target = root.join("target");
        std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
        let object = target.join("backup-id/realms.json");
        assert!(!object.exists());
        let competitor = object.clone();
        let err = super::create_new_with_hook(&object, b"staged body", |file, body| {
            use std::io::Write as _;
            file.write_all(body)?;
            std::fs::write(&competitor, b"competitor body")?;
            Ok(())
        })
        .expect_err("late competitor must refuse publication");
        assert!(
            err.message()
                .contains("target object appeared during restore"),
            "unexpected error: {}",
            err.message()
        );
        assert_eq!(
            std::fs::read(&object).expect("competitor intact"),
            b"competitor body",
            "publication must never replace the competing target"
        );
        let parent = object.parent().expect("parent");
        let leftovers: Vec<_> = std::fs::read_dir(parent)
            .expect("read parent")
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .filter(|name| name.to_string_lossy().starts_with(".qid-restore-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "staged file must be removed: {leftovers:?}"
        );
        // Only the expected entries remain: the competitor and no stage.
        let mut names: Vec<String> = std::fs::read_dir(parent)
            .expect("read parent")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["realms.json".to_string()]);
        cleanup(&root);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn create_stage_cleanup_failure_is_reported() {
        // Deterministic cleanup-failure coverage without permissions or
        // races: a directory can never be unlinked via `remove_file`, so a
        // directory staging path forces the cleanup error the create path
        // must report instead of discarding.
        use std::os::unix::fs::PermissionsExt as _;
        let root = unique_dir("create-cleanup-failure");
        let stage_dir = std::fs::File::open(&root).expect("stage directory handle");
        // A directory cannot be unlinked with `remove_file`, forcing the same
        // cleanup-error path without changing a separate fixture file.
        let err = super::unix_overwrite_failure(
            stage_dir,
            &root,
            "failed to write restore object: injected".to_string(),
        );
        assert!(
            err.message()
                .contains("failed to write restore object: injected"),
            "original error must be kept: {}",
            err.message()
        );
        assert!(
            err.message()
                .contains("failed to remove staged restore object"),
            "cleanup error must be reported: {}",
            err.message()
        );
        // macOS cleanup restricts the disposable inode before its retry;
        // restore the fixture directory mode so test teardown can traverse it.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("restore test directory mode");
        cleanup(&root);
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn create_stage_cleanup_failure_is_reported() {
        // Same deterministic directory-as-stage trick for the
        // close-before-cleanup path: only the disposable stage is removed,
        // and its failure is appended instead of discarded.
        let root = unique_dir("create-cleanup-failure");
        let dir_stage = root.join("stage-dir");
        std::fs::create_dir_all(&dir_stage).expect("stage dir");
        let cleanup_err = super::remove_create_staging_file(&dir_stage)
            .expect_err("directory staging removal must fail");
        assert!(
            cleanup_err.contains("failed to remove staged restore object"),
            "unexpected cleanup error: {cleanup_err}"
        );
        let message = super::append_create_stage_cleanup(
            &dir_stage,
            "failed to write restore object: injected".to_string(),
        );
        assert!(
            message.contains("failed to write restore object: injected"),
            "original error must be kept: {message}"
        );
        assert!(
            message.contains("failed to remove staged restore object"),
            "cleanup error must be reported: {message}"
        );
        super::remove_create_staging_file(&root.join("no-such-stage.tmp"))
            .expect("missing stage is not a cleanup failure");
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
