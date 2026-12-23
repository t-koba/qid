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
async fn delivery_failure_is_not_authentication_and_does_not_leak_secrets_in_logs() {
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.clone())
        .finish();
    async {
        for outcome in [0, 202, 500] {
            let f = Fixture::new(|_| {}, true).await;
            f.delivery.outcome.store(outcome, Ordering::Relaxed);
            let (_, credential, _) = f.issue(None).await;
            assert!(
                f.state
                    .repo
                    .list_sessions("test", None)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(
                row(&*f.state.repo, &credential)
                    .await
                    .consumed_at_epoch_seconds
                    .is_none()
            );
            assert!(
                f.state
                    .repo
                    .list_audit_events(None, 100)
                    .await
                    .unwrap()
                    .is_empty()
            );
            let captured = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
            for secret in [
                credential["token"].as_str().unwrap(),
                credential["challenge_id"].as_str().unwrap(),
                user().email.as_deref().unwrap(),
                "untrusted adapter error",
                "provider_message_id",
            ] {
                assert!(!captured.contains(secret));
            }
            assert!(captured.contains("email magic link delivery failed"));
        }
    }
    .with_subscriber(subscriber)
    .await;
}
