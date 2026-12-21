use super::*;
use crate::sha256_hex;
use std::collections::BTreeMap;

#[derive(Default)]
struct MemoryRestoreStore {
    backup: BTreeMap<String, Vec<u8>>,
    restored: BTreeMap<String, Vec<u8>>,
    fail_write_paths: Vec<String>,
}

impl RestoreObjectStore for MemoryRestoreStore {
    fn read_backup_object(&self, path: &str) -> Result<Vec<u8>, qid_core::QidError> {
        self.backup
            .get(path)
            .cloned()
            .ok_or_else(|| qid_core::QidError::NotFound {
                resource: format!("backup object {path}"),
            })
    }

    fn write_restore_object(
        &mut self,
        path: &str,
        body: &[u8],
        allow_overwrite: bool,
    ) -> Result<String, qid_core::QidError> {
        if self.fail_write_paths.iter().any(|blocked| blocked == path) {
            return Err(qid_core::QidError::BadRequest {
                message: "configured write failure".to_string(),
            });
        }
        if !allow_overwrite && self.restored.contains_key(path) {
            return Err(qid_core::QidError::BadRequest {
                message: format!("restore object already exists: {path}"),
            });
        }
        self.restored.insert(path.to_string(), body.to_vec());
        Ok(format!("memory://restore/{path}"))
    }
}

#[test]
fn backup_manifest_verifies_and_restore_requires_read_only_mode() {
    let manifest = build_backup_manifest(
        "cluster-a",
        "20250618000007",
        100,
        vec![BackupObject {
            path: "db/main.sqlite".to_string(),
            sha256: "abc123".to_string(),
            bytes: 42,
        }],
    )
    .unwrap();

    assert!(verify_backup_manifest(&manifest));

    let rejected = plan_restore(&manifest, "cluster-b", "20250618000007", false);
    assert_eq!(rejected.status, RestorePlanStatus::Rejected);
    assert!(
        rejected
            .reasons
            .contains(&"read_only_mode_required".to_string())
    );

    let ready = plan_restore(&manifest, "cluster-b", "20250618000007", true);
    assert_eq!(ready.status, RestorePlanStatus::Ready);
}

#[test]
fn restore_execution_verifies_hash_and_writes_objects() {
    let body = b"backup body".to_vec();
    let object = BackupObject {
        path: "db/main.sqlite".to_string(),
        sha256: sha256_hex(&body),
        bytes: body.len() as u64,
    };
    let manifest =
        build_backup_manifest("cluster-a", "20250618000007", 100, vec![object.clone()]).unwrap();
    let mut store = MemoryRestoreStore::default();
    store.backup.insert(object.path.clone(), body.clone());

    let report = run_restore_execution(
        &mut store,
        &manifest,
        RestoreExecutionConfig {
            target_cluster_id: "cluster-b".to_string(),
            current_migration_version: "20250618000007".to_string(),
            read_only_enabled: true,
            allow_overwrite: false,
            dry_run: false,
        },
    )
    .unwrap();

    assert_eq!(report.status, RestoreExecutionStatus::Restored);
    assert_eq!(report.restored_objects.len(), 1);
    assert_eq!(
        store
            .restored
            .get(&format!("{}/db/main.sqlite", manifest.backup_id))
            .unwrap(),
        &body
    );
}

#[test]
fn restore_execution_dry_run_verifies_without_writing_objects() {
    let body = b"backup body".to_vec();
    let object = BackupObject {
        path: "db/main.sqlite".to_string(),
        sha256: sha256_hex(&body),
        bytes: body.len() as u64,
    };
    let manifest =
        build_backup_manifest("cluster-a", "20250618000007", 100, vec![object.clone()]).unwrap();
    let mut store = MemoryRestoreStore::default();
    store.backup.insert(object.path.clone(), body);

    let report = run_restore_execution(
        &mut store,
        &manifest,
        RestoreExecutionConfig {
            target_cluster_id: "cluster-b".to_string(),
            current_migration_version: "20250618000007".to_string(),
            read_only_enabled: true,
            allow_overwrite: false,
            dry_run: true,
        },
    )
    .unwrap();

    assert_eq!(report.status, RestoreExecutionStatus::DryRunVerified);
    assert_eq!(report.restored_objects.len(), 1);
    assert!(
        report.restored_objects[0]
            .location
            .starts_with("dry-run://")
    );
    assert!(store.restored.is_empty());
}

#[test]
fn restore_failure_reports_partial_objects_for_rollback_plan() {
    let first = b"first backup body".to_vec();
    let second = b"second backup body".to_vec();
    let first_object = BackupObject {
        path: "db/first.sqlite".to_string(),
        sha256: sha256_hex(&first),
        bytes: first.len() as u64,
    };
    let second_object = BackupObject {
        path: "db/second.sqlite".to_string(),
        sha256: sha256_hex(&second),
        bytes: second.len() as u64,
    };
    let manifest = build_backup_manifest(
        "cluster-a",
        "20250618000007",
        100,
        vec![first_object.clone(), second_object.clone()],
    )
    .unwrap();
    let mut store = MemoryRestoreStore::default();
    store.backup.insert(first_object.path.clone(), first);
    store.backup.insert(second_object.path.clone(), second);
    let blocked_path = format!("{}/db/second.sqlite", manifest.backup_id);
    store.fail_write_paths.push(blocked_path.clone());

    let report = run_restore_execution(
        &mut store,
        &manifest,
        RestoreExecutionConfig {
            target_cluster_id: "cluster-b".to_string(),
            current_migration_version: "20250618000007".to_string(),
            read_only_enabled: true,
            allow_overwrite: false,
            dry_run: false,
        },
    )
    .unwrap();

    assert_eq!(report.status, RestoreExecutionStatus::Failed);
    assert_eq!(report.restored_objects.len(), 1);
    assert_eq!(report.reasons.len(), 1,);
    assert!(report.reasons[0].contains("object_write_failed"));
    assert!(report.reasons[0].contains("configured write failure"));
    let rollback = plan_restore_rollback(&report);
    assert_eq!(rollback.status, RestoreRollbackStatus::Ready);
    assert!(rollback.required);
    assert_eq!(rollback.actions.len(), 1);
    assert_eq!(report.rollback, rollback);
    assert_eq!(rollback.actions[0].action, "delete_restored_object");
    assert_eq!(
        rollback.actions[0].path,
        format!("{}/db/first.sqlite", manifest.backup_id)
    );
}

#[test]
fn restore_execution_rejects_unsafe_object_path_and_hash_mismatch() {
    let manifest = build_backup_manifest(
        "cluster-a",
        "20250618000007",
        100,
        vec![BackupObject {
            path: "../db/main.sqlite".to_string(),
            sha256: sha256_hex(b"backup body"),
            bytes: 11,
        }],
    )
    .unwrap();
    let mut store = MemoryRestoreStore::default();
    let err = run_restore_execution(
        &mut store,
        &manifest,
        RestoreExecutionConfig {
            target_cluster_id: "cluster-b".to_string(),
            current_migration_version: "20250618000007".to_string(),
            read_only_enabled: true,
            allow_overwrite: false,
            dry_run: false,
        },
    )
    .unwrap_err();
    assert!(err.message().contains("parent components"));

    let object = BackupObject {
        path: "db/main.sqlite".to_string(),
        sha256: sha256_hex(b"expected"),
        bytes: 6,
    };
    let manifest = build_backup_manifest("cluster-a", "20250618000007", 100, vec![object]).unwrap();
    store
        .backup
        .insert("db/main.sqlite".to_string(), b"actual".to_vec());
    let report = run_restore_execution(
        &mut store,
        &manifest,
        RestoreExecutionConfig {
            target_cluster_id: "cluster-b".to_string(),
            current_migration_version: "20250618000007".to_string(),
            read_only_enabled: true,
            allow_overwrite: false,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(report.status, RestoreExecutionStatus::Failed);
    assert_eq!(report.reasons, vec!["object_hash_mismatch:db/main.sqlite"]);
}
