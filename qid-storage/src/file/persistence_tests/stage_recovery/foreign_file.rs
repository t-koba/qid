use super::super::support::*;
use super::*;

#[cfg(unix)]
#[tokio::test]
async fn stage_recovery_leaves_symlinked_stage_dir_foreign_file_alone() {
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("kept", "h", Some(200)))
        .await
        .unwrap();
    drop(repo);
    // Foreign directory holding a regular current.tmp, reached through a
    // symlink at this store's stage path. Recovery must not follow the
    // symlink and delete the foreign file.
    let foreign_dir = file.0.parent().unwrap().join("foreign-stage");
    std::fs::create_dir_all(&foreign_dir).unwrap();
    let foreign_tmp = foreign_dir.join("current.tmp");
    std::fs::write(&foreign_tmp, b"foreign-stage-bytes").unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let _ = std::fs::remove_dir_all(&stage_dir);
    std::os::unix::fs::symlink(&foreign_dir, &stage_dir).unwrap();
    let repo = file.reopen().await;
    assert_family(&repo, "kept", "h", Some(200)).await;
    let error = repo.save().await.unwrap_err();
    assert!(error.to_string().contains(&stage_dir.display().to_string()));
    assert_eq!(
        std::fs::read(&foreign_tmp).unwrap(),
        b"foreign-stage-bytes",
        "foreign current.tmp behind a symlinked stage dir must survive"
    );
    assert!(
        std::fs::symlink_metadata(&stage_dir)
            .unwrap()
            .file_type()
            .is_symlink(),
        "stage symlink itself must be untouched"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn stage_recovery_concurrent_swap_leaves_foreign_file_alone() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("kept", "h", Some(200)))
        .await
        .unwrap();
    drop(repo);
    // Foreign directory holding a sentinel `current.tmp`, written ONCE
    // before any swapping starts and never written again. A background
    // thread alternates the stage pathname between the owned real
    // directory and a symlink to the foreign directory using renames only
    // (no pathname writes through the stage path while it may be a
    // symlink — that would truncate the sentinel through the link and
    // make the test fail even with correct recovery). The owned artifact
    // is replanted through a pinned dirfd to the owned directory inode,
    // which stays valid across renames. Recovery pins its own dirfd at
    // open, so the foreign sentinel must survive every interleaving.
    let parent = file.0.parent().unwrap().to_path_buf();
    let foreign_dir = parent.join("foreign-stage-swap");
    std::fs::create_dir_all(&foreign_dir).unwrap();
    let foreign_tmp = foreign_dir.join("current.tmp");
    std::fs::write(&foreign_tmp, b"foreign-sentinel").unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owned_home = parent.join("owned-stage-home");
    std::fs::rename(&stage_dir, &owned_home).unwrap();
    let link_tmp = parent.join("stage-link");
    // Pinned handle to the owned directory inode, held across renames.
    let owned_fd = rustix::fs::open(
        &owned_home,
        rustix::fs::OFlags::RDONLY,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let replant = |fd: &rustix::fd::OwnedFd| {
        let f = rustix::fs::openat(
            fd,
            "current.tmp",
            rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::CREATE | rustix::fs::OFlags::TRUNC,
            rustix::fs::Mode::RUSR
                | rustix::fs::Mode::WUSR
                | rustix::fs::Mode::RGRP
                | rustix::fs::Mode::WGRP,
        )
        .unwrap();
        std::io::Write::write_all(&mut std::fs::File::from(f), b"abandoned").unwrap();
    };
    replant(&owned_fd);

    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let swap_stop = stop.clone();
    let swap_stage = stage_dir.clone();
    let swap_owned_home = owned_home.clone();
    let swap_link_tmp = link_tmp.clone();
    let swap_foreign = foreign_dir.clone();
    let swapper = std::thread::spawn(move || {
        use std::os::unix::fs::symlink;
        while !swap_stop.load(Ordering::Relaxed) {
            // Move whatever is at the stage path aside (rename of the
            // entry itself; never followed, never written through).
            match std::fs::symlink_metadata(&swap_stage) {
                Ok(meta) if meta.file_type().is_dir() => {
                    let _ = std::fs::rename(&swap_stage, &swap_owned_home);
                }
                Ok(_) => {
                    let _ = std::fs::remove_file(&swap_stage);
                }
                Err(_) => {}
            }
            // Install a symlink to the foreign directory at the stage path.
            let _ = symlink(&swap_foreign, &swap_link_tmp);
            let _ = std::fs::rename(&swap_link_tmp, &swap_stage);
            std::thread::yield_now();
            // Move the symlink aside and put the real directory back.
            let _ = std::fs::rename(&swap_stage, &swap_link_tmp);
            let _ = std::fs::rename(&swap_owned_home, &swap_stage);
            std::thread::yield_now();
        }
    });

    for _ in 0..50 {
        replant(&owned_fd);
        let repo = file.reopen().await;
        assert_family(&repo, "kept", "h", Some(200)).await;
        drop(repo);
        assert_eq!(
            std::fs::read(&foreign_tmp).unwrap(),
            b"foreign-sentinel",
            "foreign current.tmp must survive each reopen under swap"
        );
    }

    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    assert_eq!(
        std::fs::read(&foreign_tmp).unwrap(),
        b"foreign-sentinel",
        "foreign current.tmp must survive every swap interleaving"
    );
}
