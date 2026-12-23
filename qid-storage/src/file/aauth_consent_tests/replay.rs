use super::*;

#[tokio::test]
async fn file_and_sqlite_aauth_replay_signatures() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    for url in [
        path.display().to_string(),
        format!("sqlite:{}", dir.path().join("store.db").display()),
    ] {
        let repo = AnyRepository::connect(&url).await.unwrap();
        seed(&repo).await;
        let thumb = thumbprint();
        let digest = [7u8; 32];
        // Fresh record accepts.
        assert!(
            repo.record_aauth_replay_signature("r", ISSUER, &thumb, &digest, 1060, 1000)
                .await
                .unwrap()
        );
        // Same tuple replays.
        assert!(
            !repo
                .record_aauth_replay_signature("r", ISSUER, &thumb, &digest, 1060, 1000)
                .await
                .unwrap()
        );
        // After expiry the same tuple records again (expired rows prune).
        assert!(
            repo.record_aauth_replay_signature("r", ISSUER, &thumb, &digest, 1121, 1061)
                .await
                .unwrap()
        );
        // Each scope is independent.
        assert!(
            repo.record_aauth_replay_signature("peer", ISSUER, &thumb, &digest, 1060, 1000)
                .await
                .unwrap()
        );
        assert!(
            repo.record_aauth_replay_signature(
                "r",
                "https://other.example.com",
                &thumb,
                &digest,
                1060,
                1000
            )
            .await
            .unwrap()
        );
        assert!(
            repo.record_aauth_replay_signature(
                "r",
                ISSUER,
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                &digest,
                1060,
                1000
            )
            .await
            .unwrap()
        );
        assert!(
            repo.record_aauth_replay_signature("r", ISSUER, &thumb, &[8u8; 32], 1060, 1000)
                .await
                .unwrap()
        );
        // Unrepresentable timestamps fail instead of recording.
        assert!(
            repo.record_aauth_replay_signature("r", ISSUER, &thumb, &digest, u64::MAX, 1000)
                .await
                .is_err()
        );
    }
}
