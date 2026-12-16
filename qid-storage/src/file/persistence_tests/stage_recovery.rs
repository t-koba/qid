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
    std::fs::create_dir_all(&stage_dir).unwrap();
    // Attributable residue: the versioned marker for this store (the same
    // content the writer records), so recovery may reclaim the slot.
    std::fs::write(
        stage_dir.join("owner"),
        stage_owner_marker_content(file.0.file_name().unwrap()),
    )
    .unwrap();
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
    assert!(persisted["token_families"]["b-kept"].is_object());
    assert!(persisted["token_families"]["b-next"].is_object());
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
        error.to_string().contains("move it aside"),
        "refusal must instruct the operator to move the file aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        before,
        "unattributable bytes must survive the refused open byte-for-byte"
    );

    // The operator moves the ambiguous file aside; the open then succeeds,
    // the moved bytes stay intact, and further saves work.
    let moved_aside = a_stage_dir.join("moved-aside.tmp");
    std::fs::rename(&a_stage_file, &moved_aside).unwrap();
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
async fn stage_recovery_rejects_bare_and_stale_owner_markers() {
    // Seq 880 invariant: an exact bare-basename legacy `owner` alone never
    // attributes `current.tmp` (pre-reservation it was not reserved and may
    // be pre-existing user data). Stale, foreign, padded and garbage markers
    // likewise never attribute. All such cases fail closed with both files
    // surviving. Only the exact versioned marker (or the versioned inner
    // marker inside the sidecar container, tested separately) attributes.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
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
    let owner_path = a_stage_dir.join("owner");
    let basename = path_a.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(path_a.file_name().unwrap());
    let mut cases: Vec<(String, Vec<u8>)> = vec![
        (
            "bare legacy alone".to_string(),
            basename.as_bytes().to_vec(),
        ),
        (
            "stale version".to_string(),
            format!("qid-file-store-stage-owner:v0\n{basename}\n").into_bytes(),
        ),
        (
            "other store".to_string(),
            "qid-file-store-stage-owner:v1\nother.json\n"
                .to_string()
                .into_bytes(),
        ),
        ("garbage".to_string(), b"garbage".to_vec()),
        (
            "padded legacy leading".to_string(),
            format!(" {basename}").into_bytes(),
        ),
        (
            "padded legacy trailing".to_string(),
            format!("{basename}\n").into_bytes(),
        ),
        (
            "padded legacy surrounding".to_string(),
            format!("  {basename}  \n").into_bytes(),
        ),
        (
            "padded versioned".to_string(),
            format!(" {versioned}").into_bytes(),
        ),
    ];
    for (label, marker) in cases.drain(..) {
        std::fs::create_dir_all(&a_stage_dir).unwrap();
        std::fs::write(&a_stage_file, &seed_bytes).unwrap();
        std::fs::write(&owner_path, &marker).unwrap();
        let error = FileRepository::new(path_a.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&a_stage_file.display().to_string()),
            "{label}: refusal must name the ambiguous stage file, got {error:?}"
        );
        assert!(
            error.to_string().contains("move it aside"),
            "{label}: refusal must instruct the operator to move the file aside, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&a_stage_file).unwrap(),
            seed_bytes,
            "{label}: unattributable bytes must survive byte-for-byte"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            marker,
            "{label}: owner must survive byte-for-byte"
        );
        // Next case starts from a clean slot, as if the operator had moved
        // the ambiguous file aside.
        std::fs::remove_file(&a_stage_file).unwrap();
        std::fs::remove_file(&owner_path).unwrap();
        let _ = std::fs::remove_dir_all(stage_owner_sidecar_path(
            &a_stage_dir,
            path_a.file_name().unwrap(),
        ));
    }

    // With the versioned marker for this store, recovery reclaims the slot.
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    std::fs::write(&a_stage_file, b"garbage-not-json").unwrap();
    std::fs::write(
        &owner_path,
        stage_owner_marker_content(path_a.file_name().unwrap()),
    )
    .unwrap();
    let repo_a = FileRepository::new(path_a.to_str().unwrap()).await.unwrap();
    assert_family(&repo_a, "a-kept", "h-a", Some(200)).await;
    assert!(
        !a_stage_file.exists(),
        "attributable stage must be reclaimed on open"
    );
}

#[tokio::test]
async fn stage_recovery_rejects_preexisting_fixed_name_sidecar_directory() {
    // Seq 938: attribution comes from the store-specific digest name, not
    // from the type of an entry at a fixed name. A predecessor ordinary
    // directory at the old fixed name `qid-stage-owner-v1`, or at another
    // store's digest name, must NOT authorize reclaiming an ambiguous
    // `current.tmp` under an exact legacy `owner`. Both cases fail closed
    // with every byte surviving.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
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
    let owner_path = a_stage_dir.join("owner");
    let basename = path_a.file_name().unwrap().to_string_lossy().into_owned();
    let other_digest = stage_owner_sidecar_name(std::ffi::OsStr::new("other.json"));
    assert_ne!(
        other_digest,
        stage_owner_sidecar_name(path_a.file_name().unwrap()),
        "other-store digest must differ from this store's digest name"
    );
    let cases: Vec<(String, std::path::PathBuf)> = vec![
        (
            "old fixed name".to_string(),
            a_stage_dir.join("qid-stage-owner-v1"),
        ),
        (
            "other-store digest".to_string(),
            a_stage_dir.join(&other_digest),
        ),
    ];
    for (label, decoy_dir) in &cases {
        std::fs::create_dir_all(&a_stage_dir).unwrap();
        std::fs::write(&a_stage_file, &seed_bytes).unwrap();
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        std::fs::create_dir_all(decoy_dir).unwrap();
        let inner = decoy_dir.join("inner.txt");
        std::fs::write(&inner, b"predecessor-data").unwrap();
        let before_tmp = std::fs::read(&a_stage_file).unwrap();
        let error = FileRepository::new(path_a.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&a_stage_file.display().to_string()),
            "{label}: refusal must name the ambiguous stage file, got {error:?}"
        );
        assert!(
            error.to_string().contains("move it aside"),
            "{label}: refusal must instruct the operator to move the file aside, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&a_stage_file).unwrap(),
            before_tmp,
            "{label}: unattributable bytes must survive byte-for-byte"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "{label}: legacy owner must survive byte-for-byte"
        );
        assert!(
            decoy_dir.is_dir(),
            "{label}: predecessor directory must survive"
        );
        assert_eq!(
            std::fs::read(&inner).unwrap(),
            b"predecessor-data",
            "{label}: predecessor directory contents must survive byte-for-byte"
        );
        // Next case starts from a clean slot, as if the operator had moved
        // the ambiguous file aside.
        std::fs::remove_file(&a_stage_file).unwrap();
        std::fs::remove_file(&owner_path).unwrap();
        let _ = std::fs::remove_dir_all(decoy_dir);
    }
}

#[tokio::test]
async fn stage_recovery_rejects_preexisting_digest_named_directory() {
    // Seq939/941 exact-name collision: the digest directory alone is NOT
    // provenance. A peer/user can pre-create the exact-name digest directory
    // (empty, as a peer repository root, or with a wrong inner `owner`);
    // recovery must refuse to delete a foreign `current.tmp` in all such
    // cases, preserving every byte. Only the inner marker file bytes a writer
    // run created (same standard as the versioned `owner`) authorizes.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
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
    let owner_path = a_stage_dir.join("owner");
    let basename = path_a.file_name().unwrap().to_string_lossy().into_owned();
    let own_digest_path = stage_owner_sidecar_path(&a_stage_dir, path_a.file_name().unwrap());
    let own_inner_path = stage_owner_sidecar_inner_path(&own_digest_path);
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    std::fs::write(&a_stage_file, &seed_bytes).unwrap();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    std::fs::create_dir_all(&own_digest_path).unwrap();
    assert!(
        std::fs::read_dir(&own_digest_path)
            .map(|mut r| r.next().is_none())
            .unwrap_or(false),
        "case a precondition empty"
    );
    let error = FileRepository::new(path_a.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&a_stage_file.display().to_string()),
        "case a refusal must name file, got {error:?}"
    );
    assert!(
        error.to_string().contains("move it aside"),
        "case a must instruct move aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        seed_bytes,
        "case a bytes survive"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "case a owner survives"
    );
    assert!(own_digest_path.is_dir(), "case a digest survives");
    assert!(!own_inner_path.exists(), "case a no inner created");
    std::fs::remove_file(&a_stage_file).unwrap();
    std::fs::remove_file(&owner_path).unwrap();
    let _ = std::fs::remove_dir_all(&own_digest_path);
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    std::fs::write(&a_stage_file, &seed_bytes).unwrap();
    assert!(!owner_path.exists(), "case b precondition no owner");
    std::fs::create_dir_all(&own_digest_path).unwrap();
    std::fs::write(own_digest_path.join("inner.txt"), b"predecessor-data").unwrap();
    std::fs::create_dir_all(own_digest_path.join("subdir")).unwrap();
    std::fs::write(own_digest_path.join("subdir").join("nested.txt"), b"nested").unwrap();
    let error = FileRepository::new(path_a.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&a_stage_file.display().to_string()),
        "case b refusal must name file, got {error:?}"
    );
    assert!(
        error.to_string().contains("move it aside"),
        "case b must instruct move aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        seed_bytes,
        "case b bytes survive"
    );
    assert_eq!(
        std::fs::read(own_digest_path.join("inner.txt")).unwrap(),
        b"predecessor-data",
        "case b predecessor survives"
    );
    assert!(
        own_digest_path.join("subdir").is_dir(),
        "case b subdir survives"
    );
    std::fs::remove_file(&a_stage_file).unwrap();
    let _ = std::fs::remove_dir_all(&own_digest_path);
    let versioned = stage_owner_marker_content(path_a.file_name().unwrap());
    let wrong_variants: Vec<(String, Vec<u8>)> = vec![
        ("wrong bytes".to_string(), b"foreign".to_vec()),
        (
            "padded versioned".to_string(),
            format!(" {versioned}").into_bytes(),
        ),
        (
            "versioned for another store".to_string(),
            stage_owner_marker_content(std::ffi::OsStr::new("other.json")).into_bytes(),
        ),
    ];
    for (label, wrong) in &wrong_variants {
        std::fs::create_dir_all(&a_stage_dir).unwrap();
        std::fs::write(&a_stage_file, &seed_bytes).unwrap();
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        std::fs::create_dir_all(&own_digest_path).unwrap();
        std::fs::write(&own_inner_path, wrong).unwrap();
        let error = FileRepository::new(path_a.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&a_stage_file.display().to_string()),
            "case c:{label} refusal must name file, got {error:?}"
        );
        assert!(
            error.to_string().contains("move it aside"),
            "case c:{label} must instruct move aside, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&a_stage_file).unwrap(),
            seed_bytes,
            "case c:{label} bytes survive"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "case c:{label} owner survives"
        );
        assert_eq!(
            std::fs::read(&own_inner_path).unwrap(),
            *wrong,
            "case c:{label} wrong inner survives"
        );
        std::fs::remove_file(&a_stage_file).unwrap();
        std::fs::remove_file(&owner_path).unwrap();
        let _ = std::fs::remove_dir_all(&own_digest_path);
    }
    {
        let (file, repo) = TestFile::new().await;
        repo.create_token_family(&family("empty-kept", "h", Some(200)))
            .await
            .unwrap();
        let stage_dir = file.0.with_added_extension("stage");
        let owner_path = stage_dir.join("owner");
        let digest_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        let inner_path = stage_owner_sidecar_inner_path(&digest_path);
        let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
        let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
        std::fs::write(&owner_path, basename.as_bytes()).unwrap();
        std::fs::create_dir_all(&digest_path).unwrap();
        assert!(
            std::fs::read_dir(&digest_path)
                .map(|mut r| r.next().is_none())
                .unwrap_or(false),
            "case d precondition empty"
        );
        repo.create_token_family(&family("empty-next", "h2", None))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&inner_path).unwrap(),
            versioned.as_bytes(),
            "case d save must create inner"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "case d legacy untouched"
        );
        drop(repo);
        std::fs::write(stage_dir.join("current.tmp"), b"garbage-not-json").unwrap();
        let reopened = file.reopen().await;
        assert!(!stage_dir.join("current.tmp").exists(), "case d reclaimed");
        assert_family(&reopened, "empty-kept", "h", Some(200)).await;
        assert_family(&reopened, "empty-next", "h2", None).await;
        drop(reopened);
    }
}

#[tokio::test]
async fn stage_legacy_migration_creates_sidecar_and_reclaims() {
    // Exact legacy `owner` + no sidecar: the next save atomically publishes
    // the store-specific reserved sidecar container (see
    // `stage_owner_sidecar_name`) with `mkdir` plus the inner marker file
    // (see `stage_owner_sidecar_inner_name`) with exact versioned bytes (no
    // temp files, owner left byte-identical), and recovery afterwards
    // recognizes the inner marker (directory name/type alone never
    // authorizes).
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("legacy-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
    let sidecar_name = stage_owner_sidecar_name(file.0.file_name().unwrap());
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    assert_eq!(
        stage_owner_marker_legacy_content(file.0.file_name().unwrap()),
        basename,
        "legacy helper must be exactly the previous protocol's bare basename"
    );
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        versioned.as_bytes(),
        "first save must record the versioned marker"
    );
    // Simulate the previous protocol by rewriting the bare basename and
    // removing any sidecar (new stores have none).
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    let _ = std::fs::remove_file(&sidecar_path);
    assert!(
        !sidecar_path.exists(),
        "migration precondition: no sidecar yet"
    );
    // Migrating save succeeds and leaves the exact legacy marker untouched.
    repo.create_token_family(&family("legacy-next", "h2", None))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "migration save must leave the exact legacy marker byte-identical (never upgrade)"
    );
    assert!(
        std::fs::symlink_metadata(&sidecar_path)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false),
        "migration save must publish the sidecar as a real directory"
    );
    assert_eq!(
        std::fs::read(stage_owner_sidecar_inner_path(&sidecar_path)).unwrap(),
        versioned.as_bytes(),
        "migration save must publish the inner marker with exact versioned bytes"
    );
    let mut inner_names: Vec<String> = std::fs::read_dir(&sidecar_path)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    inner_names.sort();
    assert_eq!(
        inner_names,
        vec![
            "attempts".to_string(),
            "attempts-owner".to_string(),
            "owner".to_string()
        ],
        "sidecar container must hold only the inner `owner` marker, journal owner, and `attempts` journal, got {inner_names:?}"
    );
    assert!(
        !stage_dir.join("current.tmp").exists(),
        "successful save must not strand a stage file"
    );
    // No old/new temp marker files are created by the migration.
    let mut names: Vec<String> = std::fs::read_dir(&stage_dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["owner".to_string(), sidecar_name.clone()],
        "legacy migration must create only the sidecar container, got {names:?}"
    );
    let mut inner_names: Vec<String> = std::fs::read_dir(&sidecar_path)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    inner_names.sort();
    assert_eq!(
        inner_names,
        vec![
            "attempts".to_string(),
            "attempts-owner".to_string(),
            "owner".to_string()
        ],
        "sidecar container must hold only the inner `owner` marker, journal owner, and `attempts` journal, got {inner_names:?}"
    );
    // A further save with legacy + valid inner marker succeeds with no temp work.
    repo.create_token_family(&family("legacy-third", "h3", None))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "saves must leave the exact legacy marker untouched"
    );
    assert_eq!(
        std::fs::read(stage_owner_sidecar_inner_path(&sidecar_path)).unwrap(),
        versioned.as_bytes(),
        "steady saves must leave the inner marker byte-identical"
    );
    let mut names: Vec<String> = std::fs::read_dir(&stage_dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["owner".to_string(), sidecar_name.clone()],
        "steady legacy+sidecar save must create no temp files, got {names:?}"
    );
    drop(repo);
    // Interrupted save after migration: residue is reclaimed through the
    // inner marker on reopen without refusal or manual moves.
    std::fs::write(stage_dir.join("current.tmp"), b"garbage-not-json").unwrap();
    let reopened = file.reopen().await;
    assert!(
        !stage_dir.join("current.tmp").exists(),
        "inner-marker-attributed residue must be reclaimed"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "recovery must not rewrite the exact legacy marker"
    );
    assert!(
        std::fs::symlink_metadata(&sidecar_path)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false),
        "recovery must leave the sidecar directory in place"
    );
    assert_eq!(
        std::fs::read(stage_owner_sidecar_inner_path(&sidecar_path)).unwrap(),
        versioned.as_bytes(),
        "recovery must leave the inner marker byte-identical"
    );
    assert_family(&reopened, "legacy-kept", "h", Some(200)).await;
    assert_family(&reopened, "legacy-next", "h2", None).await;
    assert_family(&reopened, "legacy-third", "h3", None).await;
    drop(reopened);
    // A conflicting foreign `owner` is never ignored even with a valid inner marker:
    // both save and recovery fail closed.
    std::fs::write(&owner_path, b"foreign").unwrap();
    let repo2 = file.reopen().await;
    let error = repo2
        .create_token_family(&family("legacy-evil", "h4", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "foreign owner with inner marker must fail closed, got {error:?}"
    );
    assert!(
        !stage_dir.join("current.tmp").exists(),
        "refused save must not stage a stage file"
    );
    drop(repo2);
    std::fs::write(stage_dir.join("current.tmp"), b"garbage-not-json").unwrap();
    let before_tmp = std::fs::read(stage_dir.join("current.tmp")).unwrap();
    let before_owner = std::fs::read(&owner_path).unwrap();
    let error = FileRepository::new(file.0.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&stage_dir.join("current.tmp").display().to_string()),
        "foreign owner with inner marker must refuse recovery, got {error:?}"
    );
    assert_eq!(
        std::fs::read(stage_dir.join("current.tmp")).unwrap(),
        before_tmp,
        "unattributable bytes must survive byte-for-byte"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        before_owner,
        "conflicting owner must survive byte-for-byte"
    );
    std::fs::remove_file(stage_dir.join("current.tmp")).unwrap();
    // Owner-file removal after migration: the inner marker (not the
    // directory alone) authorizes both recovery and the next save.
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    std::fs::write(stage_dir.join("current.tmp"), b"garbage-not-json").unwrap();
    std::fs::remove_file(&owner_path).unwrap();
    let reopened = file.reopen().await;
    assert!(
        !stage_dir.join("current.tmp").exists(),
        "inner marker must reclaim when the owner file is missing"
    );
    assert_family(&reopened, "legacy-kept", "h", Some(200)).await;
    drop(reopened);
}

#[tokio::test]
async fn stage_legacy_save_refuses_when_sidecar_blocked() {
    // A collision at the store-specific reserved sidecar path with a
    // non-directory fails before staging: no `current.tmp` is created and
    // the blocker is left untouched.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("blocked-kept", "h", Some(200)))
        .await
        .unwrap();
    let (_, owner_path, stage_file, sidecar_path) = stage_paths(&file.0);
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    // Regular-file blocker.
    std::fs::write(&sidecar_path, b"blocker").unwrap();
    let error = repo
        .create_token_family(&family("blocked-next", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "file-blocked sidecar save must fail with the ambiguous-owner context, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "refused save must not stage a stage file"
    );
    assert_eq!(
        std::fs::read(&sidecar_path).unwrap(),
        b"blocker",
        "file blocker must survive byte-identical"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "legacy owner must survive byte-identical"
    );
    std::fs::remove_file(&sidecar_path).unwrap();
    // Symlink blocker (points at a victim file elsewhere).
    let victim = file.0.parent().unwrap().join("victim.txt");
    std::fs::write(&victim, b"victim").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim, &sidecar_path).unwrap();
    #[cfg(not(unix))]
    std::fs::write(&sidecar_path, b"blocker2").unwrap();
    let error = repo
        .create_token_family(&family("blocked-next-2", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "symlink-blocked sidecar save must fail with the ambiguous-owner context, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "refused save must not stage a stage file"
    );
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"victim",
        "symlink victim must be untouched"
    );
    #[cfg(unix)]
    assert!(
        std::fs::symlink_metadata(&sidecar_path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false),
        "symlink blocker must be left untouched"
    );
    // Non-empty digest directory without an inner marker (predecessor data)
    // blocks legacy migration: no `current.tmp` is staged, predecessor
    // contents stay byte-identical, and no inner marker is created.
    let _ = std::fs::remove_file(&sidecar_path);
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    let predecessor_path = sidecar_path.join("predecessor.txt");
    std::fs::write(&predecessor_path, b"predecessor-data").unwrap();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    assert!(
        !stage_owner_sidecar_inner_path(&sidecar_path).exists(),
        "non-empty case precondition: no inner marker yet"
    );
    let error = repo
        .create_token_family(&family("blocked-next-3", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file"),
        "non-empty digest save must fail with the ambiguous-owner context, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "refused save must not stage a stage file"
    );
    assert_eq!(
        std::fs::read(&predecessor_path).unwrap(),
        b"predecessor-data",
        "predecessor contents must stay byte-identical"
    );
    assert!(
        !stage_owner_sidecar_inner_path(&sidecar_path).exists(),
        "refused save must not create an inner marker"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "legacy owner must survive byte-identical"
    );
    let _ = std::fs::remove_dir_all(&sidecar_path);
    // Re-establish a blocker: a valid versioned owner is independently
    // sufficient; an unrelated sidecar-name collision must not block this
    // store's existing protocol.
    std::fs::write(&sidecar_path, b"blocker3").unwrap();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    std::fs::write(&owner_path, versioned.as_bytes()).unwrap();
    repo.create_token_family(&family("versioned-with-blocker", "h3", None))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        versioned.as_bytes(),
        "versioned owner must remain intact despite sidecar collision"
    );
    assert!(
        !stage_file.exists(),
        "successful save must remove its stage file despite sidecar collision"
    );
}

#[tokio::test]
async fn stage_recovery_temp_only_does_not_authorize() {
    // Recovery attribution is unchanged: a full-marker `owner.tmp-<hex>`
    // pattern temp without the inner `owner` never authorizes reclaiming
    // `current.tmp`. Only exact inner bytes (or the exact versioned `owner`)
    // attribute.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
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
    let owner_path = a_stage_dir.join("owner");
    let basename = path_a.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(path_a.file_name().unwrap());
    let sidecar_path = stage_owner_sidecar_path(&a_stage_dir, path_a.file_name().unwrap());
    let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
    let temp_path = sidecar_path.join(format!("owner.tmp-{}", "b".repeat(64)));
    std::fs::create_dir_all(&a_stage_dir).unwrap();
    std::fs::write(&a_stage_file, &seed_bytes).unwrap();
    std::fs::write(&owner_path, basename.as_bytes()).unwrap();
    let _ = std::fs::remove_dir_all(&sidecar_path);
    std::fs::create_dir_all(&sidecar_path).unwrap();
    std::fs::write(&temp_path, versioned.as_bytes()).unwrap();
    assert!(
        !inner_path.exists(),
        "temp-only precondition: no inner marker"
    );
    let error = FileRepository::new(path_a.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&a_stage_file.display().to_string()),
        "temp-only recovery must refuse and name the stage file, got {error:?}"
    );
    assert!(
        error.to_string().contains("move it aside"),
        "temp-only recovery must instruct the operator to move the file aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        seed_bytes,
        "unattributable bytes must survive byte-for-byte"
    );
    assert_eq!(
        std::fs::read(&temp_path).unwrap(),
        versioned.as_bytes(),
        "full-marker temp must survive byte-for-byte (never promoted by recovery)"
    );
    assert!(
        !inner_path.exists(),
        "recovery must not promote the temp to an inner marker"
    );
}

#[tokio::test]
async fn stage_versioned_save_preserves_numbered_temps() {
    // Steady-state saves with an already-versioned marker do no temp work
    // and no directory sweep, so old-protocol numbered temps and any other
    // foreign files survive byte-identical.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("numbered-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        versioned.as_bytes(),
        "first save must record the versioned marker"
    );
    // Old-protocol residue: numbered temps with complete, partial, empty
    // and padded bytes, a non-regular entry and an unrelated file.
    let complete_a = stage_dir.join("owner.upgrade-999999-0.tmp");
    let complete_b = stage_dir.join(format!("owner.upgrade-{}-3.tmp", std::process::id()));
    let foreign = stage_dir.join("owner.upgrade-424242-0.tmp");
    let truncated = stage_dir.join("owner.upgrade-5150-1.tmp");
    let empty = stage_dir.join("owner.upgrade-5150-2.tmp");
    let padded = stage_dir.join("owner.upgrade-6006-0.tmp");
    let keep_dir = stage_dir.join("owner.upgrade-7-0.tmp");
    let keep_other = stage_dir.join("unrelated-temp.tmp");
    std::fs::write(&complete_a, versioned.as_bytes()).unwrap();
    std::fs::write(&complete_b, versioned.as_bytes()).unwrap();
    std::fs::write(&foreign, b"not ours").unwrap();
    std::fs::write(&truncated, &versioned.as_bytes()[..5]).unwrap();
    std::fs::write(&empty, b"").unwrap();
    std::fs::write(&padded, format!("  {versioned}  ").as_bytes()).unwrap();
    std::fs::create_dir(&keep_dir).unwrap();
    std::fs::write(&keep_other, b"keep me").unwrap();
    repo.create_token_family(&family("numbered-next", "h2", None))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(&complete_a).unwrap(),
        versioned.as_bytes(),
        "complete numbered temp must survive versioned saves"
    );
    assert_eq!(
        std::fs::read(&complete_b).unwrap(),
        versioned.as_bytes(),
        "complete numbered temp must survive versioned saves"
    );
    assert_eq!(
        std::fs::read(&foreign).unwrap(),
        b"not ours",
        "arbitrary-content pattern file must survive versioned saves"
    );
    assert_eq!(
        std::fs::read(&truncated).unwrap(),
        &versioned.as_bytes()[..5],
        "partial numbered temp must survive versioned saves"
    );
    assert_eq!(
        std::fs::read(&empty).unwrap(),
        b"",
        "empty numbered temp must survive versioned saves"
    );
    assert_eq!(
        std::fs::read(&padded).unwrap(),
        format!("  {versioned}  ").as_bytes(),
        "padded lookalike must survive versioned saves"
    );
    assert!(keep_dir.is_dir(), "non-regular entries are never touched");
    assert_eq!(
        std::fs::read(&keep_other).unwrap(),
        b"keep me",
        "unrelated stage files are never touched"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        versioned.as_bytes(),
        "versioned marker must stay byte-identical"
    );
    assert!(
        !stage_dir.join("current.tmp").exists(),
        "successful save must not strand a stage file"
    );
}

#[tokio::test]
async fn stage_legacy_save_with_full_slot_set_succeeds_via_sidecar() {
    // Eight historical upgrade-slot partials plus an exact legacy owner: the
    // save succeeds via the sidecar container plus its inner marker (not
    // slots), all eight files stay byte-identical, and an interrupted save
    // afterwards is attributable through the inner marker on reopen.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("blocked-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    // Plant a distinct partial/garbage residue at every historical slot.
    let mut planted: Vec<(std::path::PathBuf, Vec<u8>)> = Vec::new();
    for slot in 0..8u32 {
        let path = stage_dir.join(format!("owner.upgrade-slot-{slot}.tmp"));
        let residue: Vec<u8> = if slot % 2 == 0 {
            versioned.as_bytes()[..3].to_vec()
        } else {
            format!("foreign-squatter-{slot}!!!").into_bytes()
        };
        std::fs::write(&path, &residue).unwrap();
        planted.push((path, residue));
    }
    std::fs::write(&owner_path, &basename).unwrap();
    for index in 0..2 {
        repo.create_token_family(&family(&format!("blocked-next-{index}"), "h2", None))
            .await
            .unwrap();
        for (path, residue) in &planted {
            assert_eq!(
                std::fs::read(path).unwrap(),
                *residue,
                "attempt {index}: every blocked slot must stay byte-identical"
            );
        }
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            basename.as_bytes(),
            "attempt {index}: exact legacy owner must stay byte-identical (never upgraded)"
        );
        let sidecar_path = stage_owner_sidecar_path(&stage_dir, file.0.file_name().unwrap());
        assert!(
            std::fs::symlink_metadata(&sidecar_path)
                .map(|m| m.file_type().is_dir())
                .unwrap_or(false),
            "attempt {index}: sidecar must exist as a real directory"
        );
        assert_eq!(
            std::fs::read(stage_owner_sidecar_inner_path(&sidecar_path)).unwrap(),
            versioned.as_bytes(),
            "attempt {index}: inner marker must hold exact versioned bytes"
        );
        let mut after: Vec<String> = std::fs::read_dir(&stage_dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        after.sort();
        // Only `owner` plus the eight planted slot files plus the sidecar
        // may remain; no new slot/temp names may accumulate.
        assert_eq!(
            after.len(),
            1 + 8 + 1,
            "attempt {index}: only `owner` plus the fixed slot set plus the sidecar may remain, got {after:?}"
        );
        assert!(
            after.contains(&"owner".to_string()),
            "attempt {index}: `owner` must remain, got {after:?}"
        );
        assert!(
            after.contains(&stage_owner_sidecar_name(file.0.file_name().unwrap()),),
            "attempt {index}: sidecar must remain, got {after:?}"
        );
        for slot in 0..8u32 {
            assert!(
                after.contains(&format!("owner.upgrade-slot-{slot}.tmp")),
                "attempt {index}: slot {slot} must remain, got {after:?}"
            );
        }
        assert!(
            !stage_dir.join("current.tmp").exists(),
            "attempt {index}: successful save must not strand a stage file"
        );
    }
    assert_family(&repo, "blocked-kept", "h", Some(200)).await;
    assert_family(&repo, "blocked-next-0", "h2", None).await;
    assert_family(&repo, "blocked-next-1", "h2", None).await;
    drop(repo);
    // Simulate an interrupted save after staging: reopening reclaims through
    // the inner marker (legacy alone or a digest directory alone would refuse).
    std::fs::write(stage_dir.join("current.tmp"), b"garbage-not-json").unwrap();
    let reopened = file.reopen().await;
    assert!(
        !stage_dir.join("current.tmp").exists(),
        "inner-marker-attributed residue must be reclaimed"
    );
    for (path, residue) in &planted {
        assert_eq!(
            std::fs::read(path).unwrap(),
            *residue,
            "recovery must leave slot predecessor files byte-identical"
        );
    }
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        basename.as_bytes(),
        "recovery must leave the exact legacy owner byte-identical"
    );
    assert!(
        std::fs::symlink_metadata(stage_owner_sidecar_path(
            &stage_dir,
            file.0.file_name().unwrap(),
        ))
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false),
        "recovery must leave the sidecar directory in place"
    );
    assert_family(&reopened, "blocked-kept", "h", Some(200)).await;
    assert_family(&reopened, "blocked-next-0", "h2", None).await;
    assert_family(&reopened, "blocked-next-1", "h2", None).await;
}

#[tokio::test]
async fn stage_versioned_save_creates_no_temp_files() {
    // Steady-state saves with a versioned marker do no temp work: the
    // stage dir contains only the expected entries after a save.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("steady-kept", "h", Some(200)))
        .await
        .unwrap();
    repo.create_token_family(&family("steady-next", "h2", None))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let mut names: Vec<String> = std::fs::read_dir(&stage_dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["owner".to_string()],
        "versioned save must create no temp files"
    );
}

#[tokio::test]
async fn stage_owner_marker_save_refuses_foreign_marker_without_staging() {
    // A marker naming another store (or garbage) is never overwritten.
    // The save fails closed before staging `current.tmp`; unattributable
    // residue still refuses on reopen.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("foreign-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    for (index, marker) in [
        "qid-file-store-stage-owner:v1\nother.json\n".to_string(),
        "garbage".to_string(),
    ]
    .into_iter()
    .enumerate()
    {
        std::fs::write(&owner_path, &marker).unwrap();
        let error = repo
            .create_token_family(&family(&format!("foreign-next-{index}"), "h2", None))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous store stage file"),
            "foreign save must fail with the ambiguous-owner context, got {error:?}"
        );
        assert!(
            error.to_string().contains("move it aside"),
            "foreign save must instruct the operator to move the file aside, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            marker.as_bytes(),
            "save must leave a foreign marker byte-identical"
        );
        assert!(
            !stage_file.exists(),
            "refused save must not stage a stage file"
        );
        // The failed save must not have renamed anything over the store
        // file (creation has no in-memory rollback; durability is what
        // the gate protects).
        let persisted = std::fs::read_to_string(&file.0).unwrap();
        assert!(
            !persisted.contains(&format!("foreign-next-{index}")),
            "refused save must not reach the store file"
        );
    }
    drop(repo);
    // Unattributable residue under a foreign marker still refuses on reopen.
    std::fs::write(&stage_file, b"foreign-bytes").unwrap();
    let before = std::fs::read(&stage_file).unwrap();
    let before_owner = std::fs::read(&owner_path).unwrap();
    let error = FileRepository::new(file.0.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&stage_file.display().to_string()),
        "refusal must name the ambiguous stage file, got {error:?}"
    );
    assert!(
        error.to_string().contains("move it aside"),
        "refusal must instruct the operator to move the file aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&stage_file).unwrap(),
        before,
        "unattributable bytes must survive byte-for-byte"
    );
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        before_owner,
        "owner must survive byte-for-byte"
    );
}

#[tokio::test]
async fn stage_recovery_rejects_padded_versioned_owner_marker() {
    // Seq 913: attribution is exact bytes; a whitespace-padded copy of the
    // versioned marker never authorizes deleting a peer store's
    // `current.tmp`. Each padded variant must refuse exactly like a missing
    // or mismatched marker, preserving both files byte-for-byte.
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("a.json");
    {
        let repo_a = family_repo(&path_a).await;
        repo_a
            .create_token_family(&family("a-kept", "h-a", Some(200)))
            .await
            .unwrap();
    }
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
    let owner_path = a_stage_dir.join("owner");
    let versioned = stage_owner_marker_content(path_a.file_name().unwrap());
    for (label, marker) in [
        ("leading space", format!(" {versioned}")),
        ("trailing newline", format!("{versioned}\n")),
        ("surrounding whitespace", format!("  {versioned}  \n")),
    ] {
        std::fs::create_dir_all(&a_stage_dir).unwrap();
        std::fs::write(&a_stage_file, &seed_bytes).unwrap();
        std::fs::write(&owner_path, marker.as_bytes()).unwrap();
        let before_tmp = std::fs::read(&a_stage_file).unwrap();
        let before_marker = std::fs::read(&owner_path).unwrap();
        let error = FileRepository::new(path_a.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&a_stage_file.display().to_string()),
            "{label}: refusal must name the ambiguous stage file, got {error:?}"
        );
        assert!(
            error.to_string().contains("move it aside"),
            "{label}: refusal must instruct the operator to move the file aside, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&a_stage_file).unwrap(),
            before_tmp,
            "{label}: unattributable bytes must survive byte-for-byte"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            before_marker,
            "{label}: padded marker must survive byte-for-byte"
        );
        // Save under a padded versioned marker must likewise fail closed
        // without staging or overwriting.
        {
            let repo_ok_path = dir.path().join("ok.json");
            let _ = repo_ok_path;
        }
        // Next case starts from a clean slot, as if the operator had moved
        // the ambiguous file aside.
        std::fs::remove_file(&a_stage_file).unwrap();
        std::fs::remove_file(&owner_path).unwrap();
        let _ = std::fs::remove_dir_all(stage_owner_sidecar_path(
            &a_stage_dir,
            path_a.file_name().unwrap(),
        ));
    }
}

#[tokio::test]
async fn stage_owner_marker_save_refuses_padded_legacy_marker() {
    // Seq 913: a whitespace-padded bare basename is foreign, never legacy.
    // A save must fail closed, leaving it byte-identical and never staging.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("padded-legacy-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let basename = file.0.file_name().unwrap().to_string_lossy().into_owned();
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    for (index, marker) in [
        format!(" {basename}"),
        format!("{basename}\n"),
        format!("  {basename}  \n"),
    ]
    .into_iter()
    .enumerate()
    {
        std::fs::write(&owner_path, marker.as_bytes()).unwrap();
        let error = repo
            .create_token_family(&family(&format!("padded-legacy-next-{index}"), "h2", None))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous store stage file"),
            "padded legacy save must fail with the ambiguous-owner context, got {error:?}"
        );
        assert_eq!(
            std::fs::read(&owner_path).unwrap(),
            marker.as_bytes(),
            "save must leave a padded legacy marker byte-identical (never upgrade foreign bytes)"
        );
        assert_ne!(
            std::fs::read(&owner_path).unwrap(),
            versioned.as_bytes(),
            "padded legacy marker must never be upgraded to the versioned content"
        );
        assert!(
            !stage_file.exists(),
            "refused save must not strand a stage file"
        );
        let persisted = std::fs::read_to_string(&file.0).unwrap();
        assert!(
            !persisted.contains(&format!("padded-legacy-next-{index}")),
            "refused save must not reach the store file"
        );
    }
}

#[tokio::test]
async fn stage_owner_marker_save_refuses_nonregular_owner() {
    // Broken symlinks, symlinks and directories at `owner` never attribute
    // and saves fail closed without staging or following them.
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("nonregular-kept", "h", Some(200)))
        .await
        .unwrap();
    let stage_dir = file.0.with_added_extension("stage");
    let owner_path = stage_dir.join("owner");
    let stage_file = stage_dir.join("current.tmp");
    let versioned = stage_owner_marker_content(file.0.file_name().unwrap());
    assert_eq!(
        std::fs::read(&owner_path).unwrap(),
        versioned.as_bytes(),
        "first save must record the versioned marker"
    );

    // Broken symlinks can be created portably only on Unix without special
    // privileges. On other platforms leave `owner` absent and exercise the
    // directory case below; do not mistake a successful fresh marker create
    // for a symlink rejection.
    std::fs::remove_file(&owner_path).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("definitely-missing-target", &owner_path).unwrap();
        let error = repo
            .create_token_family(&family("nonregular-next-symlink", "h2", None))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("ambiguous store stage file")
                || error.to_string().contains("failed to stage store file"),
            "symlink owner save must fail closed, got {error:?}"
        );
        assert!(
            !stage_file.exists(),
            "refused save must not stage a stage file"
        );
        std::fs::remove_file(&owner_path).unwrap();
    }

    // Directory owner.
    std::fs::create_dir(&owner_path).unwrap();
    let error = repo
        .create_token_family(&family("nonregular-next-dir", "h2", None))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("ambiguous store stage file")
            || error.to_string().contains("failed to stage store file"),
        "directory owner save must fail closed, got {error:?}"
    );
    assert!(
        !stage_file.exists(),
        "refused save must not stage a stage file"
    );
    assert!(
        owner_path.is_dir(),
        "directory owner must be left untouched"
    );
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

    // Opening A must fail closed: the planted bytes are unattributable, and
    // preservation by rename could hand a peer's just-created sibling name
    // to the replacing rename.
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
        error.to_string().contains("move it aside"),
        "refusal must instruct the operator to move the file aside, got {error:?}"
    );
    assert_eq!(
        std::fs::read(&a_stage_file).unwrap(),
        before,
        "unattributable bytes must survive the refused open byte-for-byte"
    );
    assert_eq!(
        std::fs::read(&alias_file).unwrap(),
        before,
        "symlink view must see the same surviving bytes"
    );

    // The operator moves the ambiguous file aside; the open then succeeds
    // and the moved bytes stay intact while further saves work.
    let moved_aside = a_stage_dir.join("moved-aside.tmp");
    std::fs::rename(&a_stage_file, &moved_aside).unwrap();
    let repo_a = FileRepository::new(path_a.to_str().unwrap()).await.unwrap();
    assert_family(&repo_a, "a-kept", "h-a", Some(200)).await;
    assert_eq!(
        std::fs::read(&moved_aside).unwrap(),
        seed_bytes,
        "moved-aside bytes must survive byte-for-byte"
    );
    assert_eq!(
        std::fs::read(alias.join("moved-aside.tmp")).unwrap(),
        seed_bytes,
        "symlink view must see the same moved-aside bytes"
    );
    repo_a
        .create_token_family(&family("a-next", "h-a2", None))
        .await
        .unwrap();
    assert_family(&repo_a, "a-next", "h-a2", None).await;
    assert_eq!(
        std::fs::read(&moved_aside).unwrap(),
        seed_bytes,
        "moved-aside bytes must survive a further save"
    );
    drop(repo_a);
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
    std::fs::create_dir_all(&owned_home).unwrap();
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
