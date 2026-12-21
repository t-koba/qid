use anyhow::Context;
use qid_core::config::QidConfig;
use qid_ops::{
    BackupObject, CacheBackendConfig, CacheBackendKind, RestoreObjectStore, verify_backup_manifest,
};
use std::path::PathBuf;

mod confinement;
use confinement::*;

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
#[cfg(test)]
mod restore_confinement_tests;
