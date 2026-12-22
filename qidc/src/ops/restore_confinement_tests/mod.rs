use super::*;
use qid_ops::{
    BackupObject, RestoreExecutionConfig, RestoreExecutionStatus, build_backup_manifest,
};

mod hardlinks;
mod overwrite_acls;
mod overwrite_failures;
mod overwrite_modes;
mod paths;
mod symlinks;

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
