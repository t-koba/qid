use super::*;

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn overwrite_supports_read_only_targets() {
    use std::os::unix::fs::PermissionsExt as _;
    if unsafe { libc::geteuid() } == 0 {
        // A privileged process can also open mode-0444 files writable, so
        // verify this compatibility behavior as an ordinary user.
        return;
    }
    let root = unique_dir("read-only-target");
    let source = root.join("source");
    let target = root.join("target");
    std::fs::create_dir_all(&source).expect("source dir");
    std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
    let object = target.join("backup-id/realms.json");
    std::fs::write(&object, b"old body").expect("existing object");
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o444))
        .expect("remove write permission");

    let mut store = LocalRestoreStore::new(source, target);
    store
        .write_restore_object("backup-id/realms.json", b"restored body", true)
        .expect("read-only incumbent remains replaceable through its parent");
    assert_eq!(
        std::fs::metadata(&object)
            .expect("target metadata")
            .permissions()
            .mode()
            & 0o777,
        0o444,
        "replacement preserves the read-only mode"
    );
    assert_eq!(
        std::fs::read(&object).expect("updated object"),
        b"restored body"
    );
    cleanup(&root);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn overwrite_clears_setuid_setgid_mode_bits() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let root = unique_dir("clear-setid-mode");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
        .expect("restrict test directory");
    let source = root.join("source");
    let target = root.join("target");
    std::fs::create_dir_all(&source).expect("source dir");
    std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
    let object = target.join("backup-id/realms.json");
    std::fs::write(&object, b"old body").expect("existing object");
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o6750))
        .expect("set special mode bits");
    let fixture_mode = std::fs::metadata(&object)
        .expect("fixture metadata")
        .permissions()
        .mode()
        & 0o7777;
    if fixture_mode & 0o6000 == 0 {
        // Filesystem did not retain the set-ID fixture (for example a
        // nosuid mount); there is nothing to clear.
        cleanup(&root);
        return;
    }
    assert_eq!(
        fixture_mode & 0o777,
        0o750,
        "fixture must carry the ordinary rwx bits under test"
    );
    let (uid_before, gid_before) = {
        let meta = std::fs::metadata(&object).expect("fixture ownership");
        (meta.uid(), meta.gid())
    };

    let mut store = LocalRestoreStore::new(source, target);
    store
        .write_restore_object("backup-id/realms.json", b"restored body", true)
        .expect("overwrite succeeds while clearing set-ID bits");
    let after_mode = std::fs::metadata(&object)
        .expect("target metadata")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(
        after_mode & 0o6000,
        0,
        "restore must not preserve incumbent setuid/setgid bits"
    );
    assert_eq!(
        after_mode & 0o777,
        0o750,
        "ordinary rwx bits must survive the staged replacement"
    );
    let after_meta = std::fs::metadata(&object).expect("after metadata");
    assert_eq!(
        (after_meta.uid(), after_meta.gid()),
        (uid_before, gid_before),
        "ownership must survive the staged replacement"
    );
    assert_eq!(
        std::fs::read(&object).expect("updated object"),
        b"restored body"
    );
    cleanup(&root);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn overwrite_supports_write_only_targets() {
    use std::os::unix::fs::PermissionsExt as _;
    if unsafe { libc::geteuid() } == 0 {
        // A privileged process can read mode-0222 files regardless of the
        // descriptor flags, so this regression is meaningful only as an
        // ordinary user (as on the supported CI runners).
        return;
    }
    let root = unique_dir("write-only-target");
    let source = root.join("source");
    let target = root.join("target");
    std::fs::create_dir_all(&source).expect("source dir");
    std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
    let object = target.join("backup-id/realms.json");
    std::fs::write(&object, b"old body").expect("existing object");
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o222))
        .expect("remove read permission");

    let mut store = LocalRestoreStore::new(source, target);
    store
        .write_restore_object("backup-id/realms.json", b"restored body", true)
        .expect("write-only incumbent remains overwritable");
    assert_eq!(
        std::fs::metadata(&object)
            .expect("target metadata")
            .permissions()
            .mode()
            & 0o777,
        0o222,
        "replacement preserves the write-only mode"
    );
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600))
        .expect("temporarily restore read permission for content assertion");
    assert_eq!(
        std::fs::read(&object).expect("updated object"),
        b"restored body"
    );
    cleanup(&root);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn overwrite_preserves_ownership_where_supported() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let root = unique_dir("preserve-ownership");
    let source = root.join("source");
    let target = root.join("target");
    std::fs::create_dir_all(&source).expect("source dir");
    std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
    let object = target.join("backup-id/realms.json");
    std::fs::write(&object, b"old body").expect("existing object");
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600))
        .expect("restrict existing mode");
    let before = std::fs::metadata(&object).expect("before meta");
    let (uid, gid) = (before.uid(), before.gid());
    let mut store = LocalRestoreStore::new(source, target);
    store
        .write_restore_object("backup-id/realms.json", b"restored body", true)
        .expect("overwrite succeeds");
    let after = std::fs::metadata(&object).expect("after meta");
    assert_eq!((after.uid(), after.gid()), (uid, gid));
    assert_eq!(after.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::read(&object).expect("updated object"),
        b"restored body"
    );
    cleanup(&root);
}
