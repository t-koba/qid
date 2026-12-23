use super::*;

#[tokio::test]
async fn delivery_failures_timeout_disabled_and_unconfigured_never_activate_or_leak() {
    for (enabled, provider, fail, hang) in [
        (false, true, false, false),
        (true, false, false, false),
        (true, true, true, false),
        (true, true, false, true),
    ] {
        let f = fixture_with_options(enabled, provider, fail, hang).await;
        let cookie = password_cookie(&f).await;
        let response = post(&f, START, Some(&cookie), start_body(&device_key())).await;
        let nonce = f
            .delivery
            .requests
            .lock()
            .unwrap()
            .last()
            .map(|r| r.data_json["nonce"].as_str().unwrap().to_owned());
        rejected(response, nonce.as_deref()).await;
        assert!(
            f.state
                .repo
                .list_push_authenticators(&"corp".into(), "user-1")
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn concurrency_admission_and_owner_wide_issuance_budget_precede_delivery() {
    let f = fixture(true, true, false).await;
    let cookie = password_cookie(&f).await;
    let key = device_key();
    let permit = f
        .state
        .notification_delivery_slots
        .clone()
        .try_acquire_owned()
        .unwrap();
    rejected(post(&f, START, Some(&cookie), start_body(&key)).await, None).await;
    assert!(f.delivery.requests.lock().unwrap().is_empty());
    drop(permit);
    for _ in 0..5 {
        begin(&f, &cookie, &key).await;
    }
    rejected(post(&f, START, Some(&cookie), start_body(&key)).await, None).await;
    assert_eq!(f.delivery.requests.lock().unwrap().len(), 5);
}
