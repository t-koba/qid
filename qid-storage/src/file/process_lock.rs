use super::*;

#[derive(Debug)]
pub(super) struct ProcessLock {
    _file: File,
    lock_path: PathBuf,
}

impl Drop for ProcessLock {
    fn drop(&mut self) {
        if let Ok(mut held) = process_lock_registry().lock() {
            held.remove(&self.lock_path);
        }
    }
}

fn process_lock_registry() -> &'static std::sync::Mutex<HashSet<PathBuf>> {
    static REGISTRY: std::sync::OnceLock<std::sync::Mutex<HashSet<PathBuf>>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| std::sync::Mutex::new(HashSet::new()))
}

fn normalized_lock_path(path: &std::path::Path) -> PathBuf {
    let lock_path = path.with_extension("lock");
    std::path::absolute(&lock_path).unwrap_or(lock_path)
}

fn claim_in_process_lock(lock_path: &PathBuf) -> QidResult<bool> {
    process_lock_registry()
        .lock()
        .map(|mut held| {
            if held.contains(lock_path) {
                false
            } else {
                held.insert(lock_path.clone());
                true
            }
        })
        .map_err(|_| QidError::Internal {
            message: "file storage lock registry poisoned".into(),
        })
}

fn release_in_process_lock(lock_path: &PathBuf) {
    if let Ok(mut held) = process_lock_registry().lock() {
        held.remove(lock_path);
    }
}

fn already_locked_message(error: impl std::fmt::Display) -> QidError {
    QidError::Internal {
        message: format!(
            "file storage is already locked by another process; use SQL storage for multi-process deployments: {error}"
        ),
    }
}

pub(super) fn acquire_process_lock(path: &std::path::Path) -> QidResult<ProcessLock> {
    let lock_path = normalized_lock_path(path);
    // `flock` does not exclude holders in the same process, so track live
    // repositories here too before touching the OS lock.
    if !claim_in_process_lock(&lock_path)? {
        return Err(already_locked_message("held by this process"));
    }
    let file = acquire_process_lock_file(&lock_path);
    match file {
        Ok(file) => Ok(ProcessLock {
            _file: file,
            lock_path,
        }),
        Err(error) => {
            release_in_process_lock(&lock_path);
            Err(error)
        }
    }
}

#[cfg(windows)]
fn acquire_process_lock_file(lock_path: &std::path::Path) -> QidResult<File> {
    use std::os::windows::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .share_mode(0)
        .open(lock_path)
        .map_err(already_locked_message)
}

#[cfg(not(windows))]
fn acquire_process_lock_file(lock_path: &std::path::Path) -> QidResult<File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|e| QidError::Internal {
            message: format!("failed to open store lock file: {e}"),
        })?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(already_locked_message)?;
    Ok(file)
}
