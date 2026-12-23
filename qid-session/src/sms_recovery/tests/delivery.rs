use super::*;

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn delivery_acceptance_and_provider_failure_never_recover_or_leak() {
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.clone())
        .finish();
    async {
        let dir = tempfile::tempdir().unwrap();
        let repo = Arc::new(
            FileRepository::new(dir.path().join("store.json").to_str().unwrap())
                .await
                .unwrap(),
        );
        let f = Fixture::new(repo, config()).await;
        for fail in [false, true] {
            f.delivery.fail.store(fail, Ordering::Relaxed);
            let (browser, credential) = f.issue().await;
            let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
            for secret in [
                PHONE,
                credential["code"].as_str().unwrap(),
                browser.split_once('=').unwrap().1,
                "provider diagnostic",
            ] {
                assert!(!text.contains(secret));
            }
            assert!(
                f.record(&credential)
                    .await
                    .consumed_at_epoch_seconds
                    .is_none()
            );
            assert!(
                f.state
                    .repo
                    .list_sessions("test", None)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        assert!(
            String::from_utf8(logs.0.lock().unwrap().clone())
                .unwrap()
                .contains("SMS recovery delivery failed")
        );
    }
    .with_subscriber(subscriber)
    .await;
}

#[tokio::test]
async fn session_failure_does_not_revive_recovery_code() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("store.db").display());
    let repo = Arc::new(SqlRepository::connect(&url).await.unwrap());
    repo.migrate().await.unwrap();
    let f = Fixture::new(repo.clone(), config()).await;
    let (browser, credential) = f.issue().await;
    let pool = sqlx::AnyPool::connect(&url).await.unwrap();
    sqlx::query("CREATE TRIGGER fail_session BEFORE INSERT ON sessions BEGIN SELECT RAISE(FAIL, 'rejected'); END").execute(&pool).await.unwrap();
    f.reject("test", Some(&browser), credential.clone()).await;
    let spent = f.record(&credential).await;
    assert!(spent.consumed_at_epoch_seconds.is_some());
    sqlx::query("DROP TRIGGER fail_session")
        .execute(&pool)
        .await
        .unwrap();
    f.reject("test", Some(&browser), credential.clone()).await;
    assert_eq!(f.record(&credential).await, spent);
    assert!(repo.list_sessions("test", None).await.unwrap().is_empty());
    pool.close().await;
    drop(f);
    Arc::try_unwrap(repo).ok().unwrap().close().await;
}
