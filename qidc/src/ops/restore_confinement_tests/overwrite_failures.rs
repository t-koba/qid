use super::*;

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
    let err = super::create_new_with_hook(&object, b"new body that must not land", |file, body| {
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
