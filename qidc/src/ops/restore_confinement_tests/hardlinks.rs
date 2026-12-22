use super::*;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn overwrite_breaks_hardlink_without_touching_outside_inode() {
    let root = unique_dir("hardlink-overwrite");
    let source = root.join("source");
    let target = root.join("target");
    std::fs::create_dir_all(&source).expect("source dir");
    std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
    let outside = root.join("outside-secret");
    std::fs::write(&outside, b"outside original").expect("outside file");
    let linked = target.join("backup-id/realms.json");
    if let Err(e) = std::fs::hard_link(&outside, &linked) {
        // Skip only when the platform or filesystem genuinely cannot
        // create hard links; any other failure is a real test failure.
        if e.kind() == std::io::ErrorKind::Unsupported {
            cleanup(&root);
            return;
        }
        panic!("hard_link failed: {e}");
    }
    let mut store = LocalRestoreStore::new(source, target);
    store
        .write_restore_object("backup-id/realms.json", b"restored body", true)
        .expect("overwrite over a hard link succeeds by replacing the entry");
    // The restore path carries the new bytes while the outside link keeps
    // the old bytes byte-for-byte: the staged rename breaks the link
    // instead of writing through the shared inode.
    assert_eq!(
        std::fs::read(&linked).expect("target restored"),
        b"restored body"
    );
    assert_eq!(
        std::fs::read(&outside).expect("outside intact"),
        b"outside original"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let outside_ino = std::fs::metadata(&outside).expect("outside meta").ino();
        let linked_ino = std::fs::metadata(&linked).expect("linked meta").ino();
        assert_ne!(
            outside_ino, linked_ino,
            "staged replace must break the hard link"
        );
    }
    cleanup(&root);
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn overwrite_single_link_target_preserves_existing_permissions() {
    let root = unique_dir("preserve-target-mode");
    let source = root.join("source");
    let target = root.join("target");
    std::fs::create_dir_all(&source).expect("source dir");
    std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
    let object = target.join("backup-id/realms.json");
    std::fs::write(&object, b"old body").expect("existing object");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600))
            .expect("restrict existing mode");
    }
    let mut store = LocalRestoreStore::new(source, target);
    store
        .write_restore_object("backup-id/realms.json", b"restored body", true)
        .expect("ordinary overwrite succeeds");
    assert_eq!(
        std::fs::read(&object).expect("updated object"),
        b"restored body"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&object)
                .expect("target metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    cleanup(&root);
}
