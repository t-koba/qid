use super::*;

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
