use super::super::support::*;
use super::*;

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
