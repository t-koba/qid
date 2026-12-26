use super::*;

/// Create a new store or stage file with owner-only access on Unix. File
/// stores contain credentials and identity data; never let the process umask
/// accidentally publish them to other local users. Other platforms inherit
/// their normal filesystem access controls at creation.
pub(super) fn create_private_store_file(path: &std::path::Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        File::create_new(path)
    }
}

/// Refuse store paths inside the reserved staging namespace.
///
/// Every file store owns the sibling `<store>.stage/` directory and its
/// fixed writer artifact `<store>.stage/current.tmp`. A second repository
/// whose main file is exactly that artifact (or anywhere under a `*.stage`
/// directory) would lose committed data when the owning store recovers its
/// stage on open. The namespace is therefore reserved: no store may open
/// with a main file inside it. Only `Normal` parent components ending in
/// `.stage` are refused, so a file literally named `x.stage` in a normal
/// directory stays allowed.
pub(super) fn validate_store_path_not_in_stage_namespace(path: &std::path::Path) -> QidResult<()> {
    let refused = || QidError::Config {
        message: format!(
            "store path {path:?} is inside a reserved staging namespace (*.stage); <store>.stage/current.tmp is owned by the file store's writer"
        ),
    };
    let parent_contains_stage = |parent: &std::path::Path| -> bool {
        parent.components().any(|component| {
            matches!(
                component,
                std::path::Component::Normal(part) if part.to_string_lossy().ends_with(".stage")
            )
        })
    };
    if let Some(parent) = path.parent() {
        if parent_contains_stage(parent) {
            return Err(refused());
        }
        // Lexical components alone miss `alias/current.tmp` where `alias`
        // is a symlink to `a.json.stage`. Resolve symlinks for the existing
        // portion of the parent path: climb to the longest existing
        // ancestor, canonicalize it, re-append the remaining lexical tail,
        // and re-check the resolved parent. Missing ancestors contribute
        // only lexical components, already checked above.
        let mut ancestor = parent.to_path_buf();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        loop {
            if ancestor.exists() {
                break;
            }
            match (
                ancestor.file_name().map(|name| name.to_os_string()),
                ancestor.parent(),
            ) {
                (Some(name), Some(next)) => {
                    tail.push(name);
                    ancestor = next.to_path_buf();
                }
                _ => break,
            }
        }
        if ancestor.exists()
            && let Ok(canonical) = std::fs::canonicalize(&ancestor)
        {
            let mut resolved = canonical;
            for part in tail.iter().rev() {
                resolved.push(part);
            }
            if parent_contains_stage(&resolved) {
                return Err(refused());
            }
        }
    }
    Ok(())
}

/// Versioned ownership marker content for `<store>.stage/owner`.
///
/// The magic prefix distinguishes markers written by this protocol from any
/// predecessor data. The writer and recovery attribution share this helper
/// so they cannot drift.
fn stage_owner_marker_content(expected_owner: &std::ffi::OsStr) -> String {
    format!(
        "qid-file-store-stage-owner:v1\n{}\n",
        expected_owner.to_string_lossy()
    )
}

fn ambiguous_stage(stage_dir: &std::path::Path) -> String {
    format!(
        "ambiguous store stage '{}': cannot verify ownership of '{}'; stop writers, verify the main store, move the entire stage directory aside intact and retry",
        stage_dir.display(),
        stage_dir.join("current.tmp").display()
    )
}

#[cfg(unix)]
fn open_owner(dir: &File) -> std::io::Result<File> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
    let stat = statat(dir, "owner", AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(openat(
        dir,
        "owner",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into())
}

#[cfg(not(unix))]
fn open_owner(dir: &std::path::Path) -> std::io::Result<File> {
    let path = dir.join("owner");
    if !std::fs::symlink_metadata(&path)?.is_file() {
        return Err(ErrorKind::InvalidData.into());
    }
    File::open(path)
}

fn owner_matches(file: std::io::Result<File>, expected: &str) -> bool {
    use std::io::Read;
    let Ok(file) = file else { return false };
    let mut bytes = Vec::new();
    file.metadata().is_ok_and(|m| m.is_file())
        && file
            .take(expected.len() as u64 + 1)
            .read_to_end(&mut bytes)
            .is_ok()
        && bytes == expected.as_bytes()
}

// Only exclusive directory creation authorizes marker initialization. A crash
// before it completes leaves an unclaimed directory for operator inspection.
fn prepare_stage(dir: &std::path::Path, owner: &std::ffi::OsStr) -> std::io::Result<()> {
    use std::io::Write;
    let expected = stage_owner_marker_content(owner);
    match std::fs::create_dir(dir) {
        Ok(()) => {
            let mut marker = File::create_new(dir.join("owner"))?;
            marker.write_all(expected.as_bytes())?;
            marker.sync_all()?;
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            #[cfg(unix)]
            let marker = open_stage_dir(dir)
                .map_err(std::io::Error::from)
                .and_then(|fd| open_owner(&fd));
            #[cfg(not(unix))]
            let marker = std::fs::symlink_metadata(dir).and_then(|meta| {
                if meta.is_dir() {
                    open_owner(dir)
                } else {
                    Err(ErrorKind::InvalidData.into())
                }
            });
            if !owner_matches(marker, &expected) {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    ambiguous_stage(dir),
                ));
            }
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

#[cfg(unix)]
fn open_stage_dir(dir: &std::path::Path) -> rustix::io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
}

// Pin the directory across inspection and unlink so a swapped stage symlink
// cannot redirect recovery. Never parse or publish staged bytes.
#[cfg(unix)]
pub(super) fn recover_owned_stage(
    stage_dir: &std::path::Path,
    expected_owner: Option<&std::ffi::OsStr>,
) -> QidResult<()> {
    use rustix::fs::{AtFlags, FileType};
    use rustix::io::Errno;

    let stage_tmp = stage_dir.join("current.tmp");
    let dirfd = match open_stage_dir(stage_dir) {
        Ok(dirfd) => dirfd,
        Err(e) if e == Errno::NOENT || e == Errno::LOOP || e == Errno::NOTDIR => {
            return Ok(());
        }
        Err(e) => {
            return Err(QidError::Internal {
                message: format!(
                    "failed to inspect store stage directory '{}': {e}",
                    stage_dir.display()
                ),
            });
        }
    };
    let file_type = match rustix::fs::statat(&dirfd, "current.tmp", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => FileType::from_raw_mode(stat.st_mode),
        Err(e) if e == Errno::NOENT => return Ok(()),
        Err(e) => {
            return Err(QidError::Internal {
                message: format!(
                    "failed to inspect store stage file '{}': {e}",
                    stage_tmp.display()
                ),
            });
        }
    };
    if file_type != FileType::RegularFile {
        // Symlink, directory or other non-regular entry at the exact stage
        // name: unproven, never deleted, never fails open.
        return Ok(());
    }
    if expected_owner
        .is_some_and(|name| owner_matches(open_owner(&dirfd), &stage_owner_marker_content(name)))
    {
        match rustix::fs::unlinkat(&dirfd, "current.tmp", AtFlags::empty()) {
            Ok(()) => Ok(()),
            Err(e) if e == Errno::NOENT => Ok(()),
            Err(e) => Err(QidError::Internal {
                message: format!(
                    "failed to remove abandoned store stage file '{}': {e}",
                    stage_tmp.display()
                ),
            }),
        }
    } else {
        Err(QidError::Internal {
            message: ambiguous_stage(stage_dir),
        })
    }
}

#[cfg(not(unix))]
pub(super) fn recover_owned_stage(
    stage_dir: &std::path::Path,
    expected_owner: Option<&std::ffi::OsStr>,
) -> QidResult<()> {
    // A symlinked stage directory is foreign: following it would let
    // recovery delete a `current.tmp` in someone else's directory. Only
    // a real directory (lstat says dir, not symlink) at the stage path
    // is ours to recover from; anything else is left untouched.
    let owned_stage_dir = match std::fs::symlink_metadata(stage_dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => {
            return Err(QidError::Internal {
                message: format!(
                    "failed to inspect store stage directory '{}': {e}",
                    stage_dir.display()
                ),
            });
        }
        Ok(meta) => meta.file_type().is_dir(),
    };
    if owned_stage_dir {
        let stage_tmp = stage_dir.join("current.tmp");
        match std::fs::symlink_metadata(&stage_tmp) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(QidError::Internal {
                    message: format!(
                        "failed to inspect store stage file '{}': {e}",
                        stage_tmp.display()
                    ),
                });
            }
            Ok(meta) if meta.file_type().is_file() => {
                if expected_owner.is_some_and(|name| {
                    owner_matches(open_owner(stage_dir), &stage_owner_marker_content(name))
                }) {
                    if let Err(e) = std::fs::remove_file(&stage_tmp)
                        && e.kind() != ErrorKind::NotFound
                    {
                        return Err(QidError::Internal {
                            message: format!(
                                "failed to remove abandoned store stage file '{}': {e}",
                                stage_tmp.display()
                            ),
                        });
                    }
                } else {
                    return Err(QidError::Internal {
                        message: ambiguous_stage(stage_dir),
                    });
                }
            }
            Ok(_) => {
                // Symlink, directory or other non-regular entry at the
                // exact stage name: unproven, never deleted, never
                // fails open.
            }
        }
    }
    Ok(())
}

impl FileRepository {
    pub(super) async fn write_store_content_locked<G: Sync>(
        &self,
        _save_guard: &G,
        content: &str,
    ) -> QidResult<()> {
        self.write_store_unless_cancelled(_save_guard, content, || false)
            .await
    }

    pub(super) async fn write_store_unless_cancelled<G: Sync>(
        &self,
        _save_guard: &G,
        content: &str,
        cancelled: impl FnOnce() -> bool,
    ) -> QidResult<()> {
        if self.read_only {
            return Err(QidError::Internal {
                message: "read-only file repository cannot persist".into(),
            });
        }
        // Only clean up a file we created. Keep ownership with blocking I/O so
        // dropping the future cannot strand a stage or race an in-flight rename.
        struct Stage {
            path: PathBuf,
            renamed: bool,
        }
        impl Drop for Stage {
            fn drop(&mut self) {
                if !self.renamed {
                    let _ = std::fs::remove_file(&self.path);
                }
            }
        }

        let stage_dir = self.path.with_added_extension("stage");
        let stage_path = stage_dir.join("current.tmp");
        let owner_name = self.path.file_name().map(|name| name.to_owned());
        let stage_dir_for_error = stage_dir.clone();
        let bytes = content.as_bytes().to_owned();
        let mut stage = tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let owner = owner_name.ok_or(ErrorKind::InvalidData)?;
            prepare_stage(&stage_dir, &owner)?;
            // Persist the marker entry before staging, best effort as for
            // the parent directory after rename below.
            if let Ok(dir) = File::open(&stage_dir) {
                let _ = dir.sync_all();
            }
            let mut file = create_private_store_file(&stage_path)?;
            let stage = Stage {
                path: stage_path,
                renamed: false,
            };
            let result = file.write_all(&bytes).and_then(|()| file.sync_all());
            drop(file);
            result.map(|()| stage)
        })
        .await
        .map_err(std::io::Error::other)
        .and_then(|result| result)
        .map_err(|e| QidError::Internal {
            message: format!(
                "failed to stage store file '{}': {e}",
                stage_dir_for_error.display()
            ),
        })?;
        #[cfg(test)]
        self.run_write_hook(false).await?;
        // Once rename starts, the writer must finish even if its caller leaves.
        if cancelled() {
            return Err(QidError::Internal {
                message: "store write cancelled".into(),
            });
        }
        let destination = self.path.clone();
        tokio::task::spawn_blocking(move || {
            std::fs::rename(&stage.path, destination)?;
            stage.renamed = true;
            drop(stage);
            Ok(())
        })
        .await
        .map_err(std::io::Error::other)
        .and_then(|result| result)
        .map_err(|e| QidError::Internal {
            message: format!("failed to rename store file: {e}"),
        })?;
        #[cfg(test)]
        self.run_write_hook(true).await?;
        // Best-effort parent fsync: some platforms forbid it, so only file data and
        // rename are guaranteed, not power-loss durability of the directory entry.
        if let Some(parent) = self.path.parent()
            && let Ok(dir) = tokio::fs::File::open(parent).await
        {
            let _ = dir.sync_all().await;
        }
        Ok(())
    }
}
