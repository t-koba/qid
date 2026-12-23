use super::super::support::*;
use super::*;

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
