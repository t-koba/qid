use super::super::support::*;
use super::*;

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
