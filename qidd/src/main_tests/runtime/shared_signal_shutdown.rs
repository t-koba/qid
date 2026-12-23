use super::*;

#[tokio::test]
async fn shared_signal_shutdown_releases_repository_before_close() {
    use qid_crypto::LocalSigner;

    let (_state_dir, repo) = test_repo("shared-signal-shutdown").await;
    let mut config = minimal_config();
    config.profile = DeploymentProfile::EdgePep;
    assert!(optional_protocol_route_surfaces(&config).ssf);
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret"));
    let state: AppState = Arc::new(
        SharedState::new(config.clone(), repo.clone(), signer, json!({}))
            .expect("state should initialize"),
    );
    let publishers = install_shared_signal_publishers(&config, &state);
    assert_eq!(publishers.len(), 2);
    drop(state);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(RUNTIME_SHUTDOWN_TIMEOUT_SECS);
    for publisher in publishers {
        publisher.shutdown_until(deadline).await;
    }

    assert_eq!(
        Arc::strong_count(&repo),
        1,
        "publishers must release AppState"
    );
    let repo = Arc::try_unwrap(repo).unwrap_or_else(|_| panic!("repository is still referenced"));
    repo.close().await.expect("storage should close cleanly");
}
