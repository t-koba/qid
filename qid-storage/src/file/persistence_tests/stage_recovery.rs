use super::super::*;
use super::support::*;

#[tokio::test]
async fn abandoned_stage_file_is_removed_on_open_without_publish() {
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("kept", "h", Some(200)))
        .await
        .unwrap();
    drop(repo);
    // Genuine interrupted save: partial bytes inside the owned stage
    // directory, never valid store JSON.
    let stage_dir = file.0.with_added_extension("stage");
    let stage_file = stage_dir.join("current.tmp");
    assert_eq!(
        std::fs::read(stage_dir.join("owner")).unwrap(),
        b"qid-file-store-stage-owner:v1\nstore.json\n"
    );
    std::fs::write(&stage_file, b"garbage-not-json").unwrap();
    // Legacy `<store>.tmp` residue and unrelated unlocked files are unproven:
    // left untouched, never read or published.
    let legacy = file.0.with_added_extension("tmp");
    std::fs::write(&legacy, b"legacy-garbage").unwrap();
    // A peer repository configured INSIDE the stage directory is foreign:
    // the directory name proves ownership of nothing but the writer's exact
    // `current.tmp` artifact. Plant a peer main file and a nested file;
    // both must survive recovery byte-for-byte.
    let peer_main = stage_dir.join("peer.json");
    std::fs::write(&peer_main, b"peer-main-bytes").unwrap();
    let peer_nested = stage_dir.join("peer-data").join("nested.txt");
    std::fs::create_dir_all(peer_nested.parent().unwrap()).unwrap();
    std::fs::write(&peer_nested, b"peer-nested-bytes").unwrap();
    // Reopen clears only the exact owned stage artifact without reading it.
    let repo = file.reopen().await;
    assert_family(&repo, "kept", "h", Some(200)).await;
    assert!(!stage_file.exists(), "abandoned stage must be gone");
    assert_eq!(
        std::fs::read(&peer_main).unwrap(),
        b"peer-main-bytes",
        "peer main file inside stage dir must be preserved"
    );
    assert_eq!(
        std::fs::read(&peer_nested).unwrap(),
        b"peer-nested-bytes",
        "peer nested file inside stage dir must be preserved"
    );
    assert_eq!(
        std::fs::read(&legacy).unwrap(),
        b"legacy-garbage",
        "legacy tmp must be preserved byte-for-byte"
    );
    // A new save succeeds and persists through another reopen.
    repo.create_token_family(&family("next", "h2", None))
        .await
        .unwrap();
    assert!(!stage_file.exists());
    assert_eq!(std::fs::read(&legacy).unwrap(), b"legacy-garbage");
    drop(repo);
    let reopened = file.reopen().await;
    assert_family(&reopened, "kept", "h", Some(200)).await;
    assert_family(&reopened, "next", "h2", None).await;
    assert!(!stage_file.exists());
    assert_eq!(std::fs::read(&legacy).unwrap(), b"legacy-garbage");
    drop(reopened);
    // A blocking regular file at the stage path is foreign (e.g. a peer's
    // main file): open succeeds leaving it untouched, save fails closed
    // naming only the path without deleting it.
    std::fs::remove_dir_all(&stage_dir).unwrap();
    std::fs::write(&stage_dir, b"foreign-main").unwrap();
    let repo = file.reopen().await;
    assert_eq!(
        std::fs::read(&stage_dir).unwrap(),
        b"foreign-main",
        "blocking file must survive open"
    );
    assert_family(&repo, "kept", "h", Some(200)).await;
    let error = repo
        .create_token_family(&family("blocked", "h3", None))
        .await
        .unwrap_err();
    assert!(
        matches!(error, QidError::Internal { .. }),
        "expected internal error, got {error:?}"
    );
    assert!(
        error.to_string().contains(&stage_dir.display().to_string()),
        "error must name the stage path: {error}"
    );
    assert_eq!(
        std::fs::read(&stage_dir).unwrap(),
        b"foreign-main",
        "failed save must never delete the blocking file"
    );
    drop(repo);
    std::fs::remove_file(&stage_dir).unwrap();
    std::fs::remove_file(&legacy).unwrap();
    let repo = file.reopen().await;
    assert_family(&repo, "kept", "h", Some(200)).await;
    assert_family(&repo, "next", "h2", None).await;
}

#[tokio::test]
async fn stage_cleanup_leaves_live_peer_store_alone() {
    // Ownership-backed staging: A's recovery only touches `store.stage/`,
    // so B whose main file is A's legacy `<store>.tmp` path is structurally
    // isolated (distinct main path, stage dir and locks).
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("store.json");
    let path_b = path_a.with_added_extension("tmp");
    // Persist A, then persist peer B at A's old stage path and close it.
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
    {
        let repo_b = family_repo(&path_b).await;
        repo_b
            .create_token_family(&family("b-kept", "h-b", Some(200)))
            .await
            .unwrap();
    }
    assert!(path_b.exists(), "B's store must exist before A opens");
    let before = std::fs::read(&path_b).unwrap();
    // Plant genuine interrupted residue for A: cleared on open, never published.
    let a_stage_dir = path_a.with_added_extension("stage");
    let a_stage_file = a_stage_dir.join("current.tmp");
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    std::fs::write(&a_stage_file, b"partial-a").unwrap();
    // B's own stage path stays distinct; A must not touch it either.
    let b_stage_file = path_b.with_added_extension("stage").join("current.tmp");
    assert!(!b_stage_file.exists());

    // Opening A clears only its own stage and leaves the closed peer intact.
    let repo_a = FileRepository::new(path_a.to_str().unwrap()).await.unwrap();
    assert!(
        path_b.exists(),
        "opening A must not delete B's persisted main file"
    );
    assert_eq!(
        std::fs::read(&path_b).unwrap(),
        before,
        "B's data must survive A opening byte-for-byte"
    );
    assert!(
        !a_stage_file.exists(),
        "A's interrupted stage must be cleared on open"
    );
    assert!(!b_stage_file.exists());
    // The persisted peer still opens as peer data.
    {
        let repo_b = FileRepository::new(path_b.to_str().unwrap()).await.unwrap();
        assert_family(&repo_b, "b-kept", "h-b", Some(200)).await;
    }
    assert_eq!(
        std::fs::read(&path_b).unwrap(),
        before,
        "reopening B must preserve its data"
    );
    // Live peer: B stays usable while A is open; only its own stage comes
    // and goes, and A's saves no longer collide with B's live file.
    let repo_b = family_repo(&path_b).await;
    repo_b
        .create_token_family(&family("b-next", "h-b2", None))
        .await
        .unwrap();
    assert_family(&repo_b, "b-kept", "h-b", Some(200)).await;
    assert_family(&repo_b, "b-next", "h-b2", None).await;
    assert!(path_b.exists());
    assert!(!b_stage_file.exists());
    repo_a
        .create_token_family(&family("a-next", "h-a2", None))
        .await
        .unwrap();
    assert_family(&repo_a, "a-kept", "h-a", Some(200)).await;
    assert_family(&repo_a, "a-next", "h-a2", None).await;
    assert!(!a_stage_file.exists());
    assert!(!b_stage_file.exists());
    let persisted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path_b).unwrap()).unwrap();
    assert!(persisted["store"]["token_families"]["b-kept"].is_object());
    assert!(persisted["store"]["token_families"]["b-next"].is_object());
    // Unrelated unlocked file at the legacy path is also preserved: rewrite
    // B's main file tested above; an extra garbage file never touched.
    let unrelated = path_a.with_added_extension("tmp-unrelated");
    std::fs::write(&unrelated, b"unrelated").unwrap();
    drop(repo_a);
    let _repo_a = FileRepository::new(path_a.to_str().unwrap()).await.unwrap();
    assert_eq!(std::fs::read(&unrelated).unwrap(), b"unrelated");
}

#[tokio::test]
async fn store_path_inside_stage_namespace_is_refused() {
    // Exact collision (seq833): `<store>.stage/current.tmp` is the owning
    // store's writer artifact. A second repository whose main file is
    // exactly that path must be refused before any lock, recovery or write,
    // so the bytes are preserved byte-for-byte.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
    // Committed bytes a second store would hold: persist a real peer store
    // elsewhere and copy its exact file bytes into A's stage artifact slot.
    let seed_path = dir.path().join("seed.json");
    {
        let seed = family_repo(&seed_path).await;
        seed.create_token_family(&family("b-kept", "h-b", Some(200)))
            .await
            .unwrap();
    }
    let seed_bytes = std::fs::read(&seed_path).unwrap();
    let a_stage_dir = path_a.with_added_extension("stage");
    let a_stage_file = a_stage_dir.join("current.tmp");
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    std::fs::write(&a_stage_file, &seed_bytes).unwrap();
    // Simulate predecessor-owned bytes at this slot: no `owner` marker may
    // name A, otherwise the planted tmp would be misattributed to this store
    // and deleted. Remove the marker left by A's own earlier save.
    let _ = std::fs::remove_file(a_stage_dir.join("owner"));
    let before = std::fs::read(&a_stage_file).unwrap();

    // Opening the stage artifact itself is refused and preserves the bytes.
    let error = FileRepository::new(a_stage_file.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("reserved staging namespace"),
        "refusal must name the reserved namespace, got {error:?}"
    );
    assert!(
        error.to_string().contains(".stage"),
        "refusal must name the stage namespace, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        before,
        "refused stage-namespace open must preserve the file before any writes"
    );

    // Opening A with unattributable bytes at the stage slot must fail
    // closed: the bytes may be a predecessor peer's committed store, and no
    // marker calling this slot A exists to prove otherwise.
    let error = FileRepository::new(path_a.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&a_stage_file.display().to_string()),
        "refusal must name the ambiguous stage file, got {error:?}"
    );
    assert!(
        error
            .to_string()
            .contains("move the entire stage directory aside"),
        "refusal must instruct the operator to move the directory aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        before,
        "unattributable bytes must survive the refused open byte-for-byte"
    );

    // The operator moves the ambiguous directory aside; the open then succeeds,
    // the moved bytes stay intact, and further saves work.
    let moved_dir = dir.path().join("moved-aside");
    std::fs::rename(&a_stage_dir, &moved_dir).unwrap();
    let moved_aside = moved_dir.join("current.tmp");
    let repo_a = FileRepository::new(path_a.to_str().unwrap()).await.unwrap();
    assert_family(&repo_a, "a-kept", "h-a", Some(200)).await;
    assert_eq!(
        std::fs::read(&moved_aside).unwrap(),
        seed_bytes,
        "moved-aside bytes must survive byte-for-byte"
    );
    repo_a
        .create_token_family(&family("a-next", "h-a2", None))
        .await
        .unwrap();
    assert_family(&repo_a, "a-next", "h-a2", None).await;
    assert!(!a_stage_file.exists());
    assert_eq!(
        std::fs::read(&moved_aside).unwrap(),
        seed_bytes,
        "moved-aside bytes must survive a further save"
    );
    drop(repo_a);
    let reopened_a = FileRepository::new(path_a.to_str().unwrap()).await.unwrap();
    assert_family(&reopened_a, "a-kept", "h-a", Some(200)).await;
    assert_family(&reopened_a, "a-next", "h-a2", None).await;
    assert_eq!(
        std::fs::read(&moved_aside).unwrap(),
        seed_bytes,
        "moved-aside bytes must survive reopen"
    );
    drop(reopened_a);

    // No false positives: a normal nested path and a file literally named
    // `x.stage` in a normal directory (parent has no `*.stage` component)
    // still open fine.
    let normal_path = dir.path().join("normal").join("b.json");
    let repo_normal = family_repo(&normal_path).await;
    repo_normal
        .create_token_family(&family("n-kept", "h-n", Some(200)))
        .await
        .unwrap();
    assert_family(&repo_normal, "n-kept", "h-n", Some(200)).await;
    drop(repo_normal);
    let reopened = FileRepository::new(normal_path.to_str().unwrap())
        .await
        .unwrap();
    assert_family(&reopened, "n-kept", "h-n", Some(200)).await;
    drop(reopened);

    let dot_stage_file = dir.path().join("normal").join("x.stage");
    let repo_dot = family_repo(&dot_stage_file).await;
    repo_dot
        .create_token_family(&family("x-kept", "h-x", Some(200)))
        .await
        .unwrap();
    assert_family(&repo_dot, "x-kept", "h-x", Some(200)).await;
    drop(repo_dot);
    let repo_dot_reopen = FileRepository::new(dot_stage_file.to_str().unwrap())
        .await
        .unwrap();
    assert_family(&repo_dot_reopen, "x-kept", "h-x", Some(200)).await;
}

#[tokio::test]
async fn ambiguous_stage_is_never_claimed_or_reclaimed() {
    for marker in [
        None,
        Some("store.json"),
        Some("qid-file-store-stage-owner:v1\nother.json\n"),
        Some("qid-file-store-stage-owner:v1\nstore.json\n "),
    ] {
        let (file, repo) = TestFile::new().await;
        let dir = file.0.with_added_extension("stage");
        std::fs::create_dir(&dir).unwrap();
        let owner = dir.join("owner");
        let slot = dir.join("current.tmp");
        if let Some(bytes) = marker {
            std::fs::write(&owner, bytes).unwrap();
        }
        let err = repo
            .create_token_family(&family("blocked", "h", None))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("move the entire stage directory aside")
        );
        assert!(!slot.exists());
        drop(repo);
        std::fs::write(&slot, b"preserve").unwrap();
        assert!(FileRepository::new(file.0.to_str().unwrap()).await.is_err());
        assert_eq!(std::fs::read(slot).unwrap(), b"preserve");
        assert_eq!(std::fs::read_to_string(owner).ok().as_deref(), marker);
    }
}

#[tokio::test]
async fn nonregular_owner_and_slot_are_not_replaced() {
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("kept", "h", None))
        .await
        .unwrap();
    drop(repo);
    let dir = file.0.with_added_extension("stage");
    let slot = dir.join("current.tmp");
    let owner = dir.join("owner");
    std::fs::create_dir(&slot).unwrap();
    let repo = file.reopen().await;
    assert!(
        repo.create_token_family(&family("blocked", "h2", None))
            .await
            .is_err()
    );
    drop(repo);
    std::fs::remove_dir(&slot).unwrap();
    std::fs::write(&slot, b"preserve").unwrap();
    std::fs::rename(&owner, dir.join("original")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("original", &owner).unwrap();
    #[cfg(not(unix))]
    std::fs::create_dir(&owner).unwrap();
    assert!(FileRepository::new(file.0.to_str().unwrap()).await.is_err());
    assert_eq!(std::fs::read(slot).unwrap(), b"preserve");
}

#[cfg(unix)]
#[tokio::test]
async fn store_path_symlink_into_stage_namespace_is_refused() {
    // seq841/843: `alias` is a symlink to `a.json.stage`, so the lexical
    // parent `alias` hides that `alias/current.tmp` is exactly
    // `a.json.stage/current.tmp`. Opening through the symlink must be
    // refused before any lock, recovery or write, preserving the bytes.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
    // Committed bytes a second store would hold: persist a real peer store
    // elsewhere and copy its exact file bytes into A's stage artifact slot
    // through the real stage path.
    let seed_path = dir.path().join("seed.json");
    {
        let seed = family_repo(&seed_path).await;
        seed.create_token_family(&family("b-kept", "h-b", Some(200)))
            .await
            .unwrap();
    }
    let seed_bytes = std::fs::read(&seed_path).unwrap();
    let a_stage_dir = path_a.with_added_extension("stage");
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    let a_stage_file = a_stage_dir.join("current.tmp");
    std::fs::write(&a_stage_file, &seed_bytes).unwrap();
    // Simulate predecessor-owned bytes: no `owner` marker may name A.
    let _ = std::fs::remove_file(a_stage_dir.join("owner"));
    let before = std::fs::read(&a_stage_file).unwrap();
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&a_stage_dir, &alias).unwrap();
    let alias_file = alias.join("current.tmp");

    // Opening the stage artifact through the symlink is refused and
    // preserves the bytes.
    let error = FileRepository::new(alias_file.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("reserved staging namespace"),
        "refusal must name the reserved namespace, got {error:?}"
    );
    assert!(
        error.to_string().contains(".stage"),
        "refusal must name the stage namespace, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        before,
        "refused symlink stage-namespace open must preserve the file before any writes"
    );
    assert_eq!(
        std::fs::read(&alias_file).unwrap(),
        before,
        "symlink view must see the same preserved bytes"
    );

    std::fs::remove_file(&alias).unwrap();

    // No false positives: a symlink to a normal directory (canonical
    // components have no `.stage`) still opens and writes fine.
    let normal_dir = dir.path().join("normal-data");
    std::fs::create_dir_all(&normal_dir).unwrap();
    let alias2 = dir.path().join("alias2");
    std::os::unix::fs::symlink(&normal_dir, &alias2).unwrap();
    let alias2_path = alias2.join("b.json");
    let repo_alias = family_repo(&alias2_path).await;
    repo_alias
        .create_token_family(&family("alias-kept", "h-alias", Some(200)))
        .await
        .unwrap();
    assert_family(&repo_alias, "alias-kept", "h-alias", Some(200)).await;
    drop(repo_alias);
    let reopened = FileRepository::new(alias2_path.to_str().unwrap())
        .await
        .unwrap();
    assert_family(&reopened, "alias-kept", "h-alias", Some(200)).await;
    drop(reopened);
    std::fs::remove_file(&alias2).unwrap();
}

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
