use super::super::support::*;
use super::*;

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
