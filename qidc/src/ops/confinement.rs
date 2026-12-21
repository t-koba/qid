//! Confinement of restore paths inside their configured base directories.
//!
//! Every path handed to the restore store is joined to its base and checked
//! for traversal, symlink escapes and canonical containment before it is read
//! or written.

use std::path::PathBuf;

pub(super) fn safe_join(base: &std::path::Path, relative: &str) -> Result<PathBuf, String> {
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

pub(super) fn check_no_symlink_component(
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

pub(super) fn check_canonical_containment(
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

pub(super) fn validate_read_confined(
    base: &std::path::Path,
    joined: &std::path::Path,
) -> Result<(), String> {
    check_no_symlink_component(base, joined)?;
    check_canonical_containment(base, joined)?;
    Ok(())
}

pub(super) fn create_parent_dirs_confined(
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
