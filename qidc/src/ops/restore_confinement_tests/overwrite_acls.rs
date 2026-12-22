use super::*;

#[cfg(all(unix, target_os = "linux"))]
#[test]
fn overwrite_preserves_posix_acl_xattr_where_supported() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::PermissionsExt as _;
    fn get_acl(path: &std::path::Path) -> Option<Vec<u8>> {
        let path_c = CString::new(path.as_os_str().as_bytes()).ok()?;
        let name = CString::new("system.posix_acl_access").ok()?;
        let size =
            unsafe { libc::getxattr(path_c.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
        if size < 0 {
            return None;
        }
        if size == 0 {
            return Some(Vec::new());
        }
        let mut buffer = vec![0u8; size as usize];
        let got = unsafe {
            libc::getxattr(
                path_c.as_ptr(),
                name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if got < 0 {
            return None;
        }
        buffer.truncate(got as usize);
        Some(buffer)
    }
    let root = unique_dir("preserve-posix-acl");
    let source = root.join("source");
    let target = root.join("target");
    std::fs::create_dir_all(&source).expect("source dir");
    std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
    let object = target.join("backup-id/realms.json");
    std::fs::write(&object, b"old body").expect("existing object");
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o640))
        .expect("restrict existing mode");
    const UNDEF: u32 = 0xffff_ffff;
    fn acl_blob() -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&2u32.to_le_bytes());
        for (tag, perm, id) in [
            (1u16, 6u16, UNDEF),
            (2u16, 4u16, 65534u32),
            (4u16, 4u16, UNDEF),
            (16u16, 4u16, UNDEF),
            (32u16, 0u16, UNDEF),
        ] {
            blob.extend_from_slice(&tag.to_le_bytes());
            blob.extend_from_slice(&perm.to_le_bytes());
            blob.extend_from_slice(&id.to_le_bytes());
        }
        blob
    }
    let object_c = CString::new(object.as_os_str().as_bytes()).expect("object cstring");
    let name = CString::new("system.posix_acl_access").expect("acl name");
    let blob = acl_blob();
    let applied = unsafe {
        libc::setxattr(
            object_c.as_ptr(),
            name.as_ptr(),
            blob.as_ptr().cast(),
            blob.len(),
            0,
        )
    };
    if applied != 0 {
        let code = std::io::Error::last_os_error().raw_os_error();
        if code == Some(libc::ENOTSUP)
            || code == Some(libc::ENOSYS)
            || code == Some(libc::EPERM)
            || code == Some(libc::EOPNOTSUPP)
        {
            cleanup(&root);
            return;
        }
        panic!(
            "setxattr for POSIX ACL fixture failed: {}",
            std::io::Error::last_os_error()
        );
    }
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o222))
        .expect("make ACL fixture write-only");
    let before = get_acl(&object).expect("ACL fixture must be readable");
    let mut store = LocalRestoreStore::new(source, target);
    store
        .write_restore_object("backup-id/realms.json", b"restored body", true)
        .expect("overwrite with extended ACL succeeds");
    assert_eq!(
        std::fs::metadata(&object)
            .expect("target metadata")
            .permissions()
            .mode()
            & 0o777,
        0o222,
        "write-only mode must survive the staged replacement"
    );
    assert_eq!(
        get_acl(&object).expect("ACL must remain readable"),
        before,
        "POSIX ACL xattr must survive a write-only staged replacement"
    );
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600))
        .expect("temporarily restore read permission for content assertion");
    assert_eq!(
        std::fs::read(&object).expect("updated object"),
        b"restored body"
    );
    cleanup(&root);
}

#[cfg(all(unix, target_os = "linux"))]
#[test]
fn overwrite_clears_inherited_default_acl_when_incumbent_has_none() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::PermissionsExt as _;
    fn get_access_acl(path: &std::path::Path) -> Result<Option<Vec<u8>>, i32> {
        let path_c = CString::new(path.as_os_str().as_bytes()).expect("path cstring");
        let name = CString::new("system.posix_acl_access").expect("acl name");
        let size =
            unsafe { libc::getxattr(path_c.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
        if size < 0 {
            let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if code == libc::ENODATA {
                return Ok(None);
            }
            return Err(code);
        }
        if size == 0 {
            return Ok(None);
        }
        let mut buffer = vec![0u8; size as usize];
        let got = unsafe {
            libc::getxattr(
                path_c.as_ptr(),
                name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if got < 0 {
            let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if code == libc::ENODATA {
                return Ok(None);
            }
            return Err(code);
        }
        buffer.truncate(got as usize);
        Ok(Some(buffer))
    }
    const UNDEF: u32 = 0xffff_ffff;
    fn default_blob() -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&2u32.to_le_bytes());
        for (tag, perm, id) in [
            (1u16, 7u16, UNDEF),
            (2u16, 4u16, 65534u32),
            (4u16, 4u16, UNDEF),
            (16u16, 4u16, UNDEF),
            (32u16, 0u16, UNDEF),
        ] {
            blob.extend_from_slice(&tag.to_le_bytes());
            blob.extend_from_slice(&perm.to_le_bytes());
            blob.extend_from_slice(&id.to_le_bytes());
        }
        blob
    }
    let root = unique_dir("clear-inherited-acl");
    let source = root.join("source");
    let parent = root.join("target/backup-id");
    std::fs::create_dir_all(&source).expect("source dir");
    std::fs::create_dir_all(&parent).expect("backup dir");
    let parent_c = CString::new(parent.as_os_str().as_bytes()).expect("parent cstring");
    let default_name = CString::new("system.posix_acl_default").expect("default name");
    let blob = default_blob();
    let applied = unsafe {
        libc::setxattr(
            parent_c.as_ptr(),
            default_name.as_ptr(),
            blob.as_ptr().cast(),
            blob.len(),
            0,
        )
    };
    if applied != 0 {
        let code = std::io::Error::last_os_error().raw_os_error();
        if code == Some(libc::ENOTSUP)
            || code == Some(libc::ENOSYS)
            || code == Some(libc::EPERM)
            || code == Some(libc::EOPNOTSUPP)
        {
            cleanup(&root);
            return;
        }
        panic!(
            "setxattr for default ACL fixture failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let object = parent.join("realms.json");
    std::fs::write(&object, b"old body").expect("existing object");
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600))
        .expect("restrict existing mode");
    let object_c = CString::new(object.as_os_str().as_bytes()).expect("object cstring");
    let access_name = CString::new("system.posix_acl_access").expect("access name");
    let removed = unsafe { libc::removexattr(object_c.as_ptr(), access_name.as_ptr()) };
    if removed != 0 {
        let code = std::io::Error::last_os_error().raw_os_error();
        if code != Some(libc::ENODATA)
            && code != Some(libc::ENOTSUP)
            && code != Some(libc::ENOSYS)
            && code != Some(libc::EOPNOTSUPP)
        {
            panic!(
                "removexattr for incumbent ACL fixture failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    match get_access_acl(&object) {
        Ok(None) => {}
        Ok(Some(_)) => panic!("incumbent fixture must have no access ACL"),
        Err(code) => {
            if code == libc::ENOTSUP || code == libc::ENOSYS || code == libc::EOPNOTSUPP {
                cleanup(&root);
                return;
            }
            panic!("getxattr for incumbent fixture failed: {code}");
        }
    }
    let mut store = LocalRestoreStore::new(source, root.join("target"));
    store
        .write_restore_object("backup-id/realms.json", b"restored body", true)
        .expect("overwrite with no incumbent ACL succeeds");
    assert_eq!(
        std::fs::read(&object).expect("updated object"),
        b"restored body"
    );
    assert_eq!(
        std::fs::metadata(&object)
            .expect("target metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(
        matches!(get_access_acl(&object), Ok(None)),
        "stage must not retain inherited access ACL when incumbent has none"
    );
    cleanup(&root);
}

#[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
#[test]
fn overwrite_fails_closed_on_unhandled_unix_acl_platforms() {
    let root = unique_dir("unsupported-unix-acl");
    let target = root.join("target");
    std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
    let object = target.join("backup-id/realms.json");
    std::fs::write(&object, b"old body").expect("existing object");
    let mut store = LocalRestoreStore::new(root.join("source"), target);
    let err = store
        .write_restore_object("backup-id/realms.json", b"replacement", true)
        .expect_err("unsupported ACL platform must fail closed");
    assert!(err.message().contains("unsupported"));
    assert_eq!(
        std::fs::read(&object).expect("incumbent intact"),
        b"old body"
    );
    cleanup(&root);
}

#[cfg(target_os = "macos")]
#[test]
fn overwrite_preserves_macos_acl() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;
    let root = unique_dir("preserve-macos-acl");
    let source = root.join("source");
    let target = root.join("target");
    std::fs::create_dir_all(&source).expect("source dir");
    std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
    let object = target.join("backup-id/realms.json");
    std::fs::write(&object, b"old body").expect("existing object");
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o640))
        .expect("restrict existing mode");
    // This ACL is observable without denying the delete right needed by
    // atomic replacement; deny-delete behavior is covered separately.
    let chmod_status = Command::new("chmod")
        .args([
            "+a",
            "everyone deny readextattr",
            object.to_string_lossy().as_ref(),
        ])
        .status()
        .expect("macOS chmod must run");
    assert!(
        chmod_status.success(),
        "macOS ACL fixture must be installed"
    );
    let acl_before = macos_acl_entries(&object);
    assert!(!acl_before.is_empty(), "macOS ACL fixture must be visible");
    let mut store = LocalRestoreStore::new(source, target);
    store
        .write_restore_object("backup-id/realms.json", b"restored body", true)
        .expect("overwrite succeeds");
    assert_eq!(
        std::fs::read(&object).expect("updated object"),
        b"restored body"
    );
    assert_eq!(
        std::fs::metadata(&object)
            .expect("target metadata")
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(
        macos_acl_entries(&object),
        acl_before,
        "macOS ACL entries must survive the staged replacement"
    );
    clear_macos_acl(&object);
    cleanup(&root);
}

#[cfg(target_os = "macos")]
#[test]
fn overwrite_respects_macos_deny_delete_and_cleans_stage() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;
    let root = unique_dir("deny-delete-macos-acl");
    let source = root.join("source");
    let target = root.join("target");
    let backup_dir = target.join("backup-id");
    std::fs::create_dir_all(&source).expect("source dir");
    std::fs::create_dir_all(&backup_dir).expect("backup dir");
    let object = backup_dir.join("realms.json");
    std::fs::write(&object, b"incumbent body").expect("existing object");
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o640))
        .expect("restrict existing mode");
    let chmod_status = Command::new("chmod")
        .args([
            "+a",
            "everyone deny delete",
            object.to_string_lossy().as_ref(),
        ])
        .status()
        .expect("macOS chmod must run");
    assert!(
        chmod_status.success(),
        "macOS ACL fixture must be installed"
    );
    let acl_before = macos_acl_entries(&object);
    assert!(!acl_before.is_empty(), "macOS ACL fixture must be visible");

    let mut store = LocalRestoreStore::new(source, target);
    let error = store
        .write_restore_object("backup-id/realms.json", b"replacement body", true)
        .expect_err("an ACL denying delete must refuse atomic replacement");
    assert!(
        error.message().contains("failed to replace restore object"),
        "replacement should fail at the ACL-protected rename: {}",
        error.message()
    );
    assert_eq!(
        std::fs::read(&object).expect("incumbent remains readable"),
        b"incumbent body"
    );
    assert_eq!(
        std::fs::metadata(&object)
            .expect("target metadata")
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(macos_acl_entries(&object), acl_before);
    let remaining = std::fs::read_dir(&backup_dir)
        .expect("backup directory")
        .map(|entry| {
            entry
                .expect("directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(remaining, vec!["realms.json".to_string()]);
    clear_macos_acl(&object);
    cleanup(&root);
}

#[cfg(windows)]
#[test]
fn overwrite_preserves_protected_windows_dacl() {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl,
        PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
    };

    fn wide(path: &std::path::Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }
    fn dacl_snapshot(path: &std::path::Path) -> (Vec<u8>, bool) {
        let name = wide(path);
        let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
        let mut descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR =
            std::ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(status, ERROR_SUCCESS, "query DACL");
        let mut control = 0u16;
        let mut revision = 0u32;
        let control_ok =
            unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) };
        assert_ne!(control_ok, 0, "query DACL protection state");
        let acl_bytes = if dacl.is_null() {
            Vec::new()
        } else {
            let size = unsafe { usize::from((*dacl).AclSize) };
            unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), size) }.to_vec()
        };
        unsafe {
            LocalFree(descriptor as _);
        }
        (acl_bytes, control & SE_DACL_PROTECTED != 0)
    }

    let root = unique_dir("preserve-protected-dacl");
    let source = root.join("source");
    let target = root.join("target");
    std::fs::create_dir_all(&source).expect("source dir");
    std::fs::create_dir_all(target.join("backup-id")).expect("backup dir");
    let object = target.join("backup-id/realms.json");
    std::fs::write(&object, b"old body").expect("existing object");

    let object_wide = wide(&object);
    let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
    let mut descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            object_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    assert_eq!(status, ERROR_SUCCESS, "query incumbent DACL");
    let status = unsafe {
        SetNamedSecurityInfoW(
            object_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    unsafe {
        LocalFree(descriptor as _);
    }
    assert_eq!(status, ERROR_SUCCESS, "protect incumbent DACL");
    let before = dacl_snapshot(&object);
    assert!(before.1, "fixture DACL must be protected");

    let mut store = LocalRestoreStore::new(source, target);
    store
        .write_restore_object("backup-id/realms.json", b"restored body", true)
        .expect("overwrite with protected DACL succeeds");
    assert_eq!(
        std::fs::read(&object).expect("updated object"),
        b"restored body"
    );
    let after = dacl_snapshot(&object);
    assert!(after.1, "replacement must retain DACL protection");
    assert_eq!(after.0, before.0, "replacement must retain the DACL");
    cleanup(&root);
}
