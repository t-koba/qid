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
async fn enrollment_and_delivery_errors_never_log_nonce_proof_destination_or_diagnostics() {
    use tracing::instrument::WithSubscriber;
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.clone())
        .finish();
    async {
        for failed_delivery in [false, true] {
            let f = fixture(true, true, failed_delivery).await;
            let cookie = password_cookie(&f).await;
            let key = device_key();
            let response = post(&f, START, Some(&cookie), start_body(&key)).await;
            let d = f.delivery.requests.lock().unwrap().last().unwrap().clone();
            let nonce = d.data_json["nonce"].as_str().unwrap();
            let id = d.data_json["registration_id"].as_str().unwrap();
            let c = f
                .state
                .repo
                .get_push_registration(&"corp".into(), "user-1", id)
                .await
                .unwrap()
                .unwrap();
            let mut req = finish_body(&c, nonce, &key);
            let proof = req["proof"].as_str().unwrap().to_owned();
            if failed_delivery {
                rejected(response, Some(nonce)).await;
            } else {
                assert_eq!(response.status(), StatusCode::ACCEPTED);
                req["nonce"] = json!("!invalid!");
                rejected(post(&f, FINISH, Some(&cookie), req).await, Some(nonce)).await;
                assert_eq!(
                    post(&f, FINISH, Some(&cookie), finish_body(&c, nonce, &key))
                        .await
                        .status(),
                    StatusCode::NO_CONTENT
                );
            }
            let captured = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
            for secret in [
                DEST,
                nonce,
                proof.as_str(),
                "sensitive provider diagnostic",
                cookie.split_once('=').unwrap().1,
            ] {
                assert!(!captured.contains(secret), "secret found in logs");
            }
        }
    }
    .with_subscriber(subscriber)
    .await;
}
