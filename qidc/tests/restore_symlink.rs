#![allow(clippy::expect_used)]
//! Regression coverage for symlink escape in `qidc ops restore-execute`.
//!
//! Reproduces `target_dir/<backup_id>` as a pre-existing symlink to a
//! directory outside `--target-dir`: restore must fail without writing there.
use qid_ops::{BackupObject, build_backup_manifest, sha256_hex};
use std::{
    path::Path,
    process::{Command, Output},
};

#[cfg(unix)]
fn symlink_dir(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn symlink_dir(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_dir(target, link)
}

fn write_config(dir: &Path, storage_url: &str) -> std::path::PathBuf {
    let config_path = dir.join("qid.yaml");
    let config = serde_json::json!({
        "server": {
            "listen": "127.0.0.1:0",
            "public_base_url": "https://id.example.com"
        },
        "storage": {
            "primary": {
                "type": "file",
                "url": storage_url
            }
        },
        "realms": [{
            "id": "corp",
            "issuer": "https://id.example.com/realms/corp"
        }]
    });
    std::fs::write(&config_path, config.to_string()).expect("restore symlink fixture");
    config_path
}

fn invoke(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qidc"))
        .args(args)
        .output()
        .expect("restore symlink fixture")
}

fn unique_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("qidc-restore-cli-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).expect("restore symlink fixture");
    dir
}

#[test]
fn restore_execute_rejects_target_backup_dir_symlink() {
    let root = unique_dir();
    let source_dir = root.join("source");
    let target_dir = root.join("target");
    let outside_dir = root.join("outside");
    std::fs::create_dir_all(&source_dir).expect("restore symlink fixture");
    std::fs::create_dir_all(&target_dir).expect("restore symlink fixture");
    std::fs::create_dir_all(&outside_dir).expect("restore symlink fixture");
    let body = b"restore symlink body".to_vec();
    std::fs::write(source_dir.join("realms.json"), &body).expect("restore symlink fixture");
    let manifest = build_backup_manifest(
        "source",
        "1",
        1,
        vec![BackupObject {
            path: "realms.json".to_string(),
            sha256: sha256_hex(&body),
            bytes: body.len() as u64,
        }],
    )
    .expect("restore symlink fixture");
    let manifest_path = root.join("manifest.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_string(&manifest).expect("restore symlink fixture"),
    )
    .expect("restore symlink fixture");
    symlink_dir(&outside_dir, &target_dir.join(&manifest.backup_id))
        .expect("restore symlink fixture");
    let config = write_config(
        &root,
        root.join("store.json")
            .to_str()
            .expect("restore symlink fixture"),
    );
    let output = invoke(&[
        "--config",
        config.to_str().expect("restore symlink fixture"),
        "ops",
        "restore-execute",
        "--manifest",
        manifest_path.to_str().expect("restore symlink fixture"),
        "--target-cluster-id",
        "target",
        "--current-migration-version",
        "1",
        "--read-only",
        "--source-dir",
        source_dir.to_str().expect("restore symlink fixture"),
        "--target-dir",
        target_dir.to_str().expect("restore symlink fixture"),
    ]);
    assert!(
        !output.status.success(),
        "symlink escape must fail: {output:?}"
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("restore symlink fixture report");
    assert_eq!(report["status"], "failed");
    assert!(
        report["reasons"].as_array().is_some_and(|reasons| reasons
            .iter()
            .any(|reason| reason.as_str().unwrap_or_default().contains("symlink"))),
        "reasons should mention symlink: {report}"
    );
    assert!(!outside_dir.join("realms.json").exists());
    let _ = std::fs::remove_dir_all(&root);
}
