use super::*;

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
