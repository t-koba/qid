use super::*;

#[tokio::test]
async fn disabled_or_missing_or_failed_delivery_fails_closed_for_registered_accounts() {
    for (enabled, provider, fail) in [
        (false, true, false),
        (true, false, false),
        (true, true, true),
    ] {
        let f = fixture(enabled, provider, fail).await;
        enroll(&f).await;
        let response = login(&f).await;
        refused(&response);
        let json = body(response).await.to_string();
        assert!(!json.contains("sensitive provider diagnostic"));
        assert!(!json.contains("nonce"));
        no_sessions(&f).await;
    }
}

#[tokio::test]
async fn configured_notification_without_a_runtime_transport_is_not_a_password_fallback() {
    let mut f = fixture(true, true, false).await;
    enroll(&f).await;
    reconfigure(&mut f, |_| {}, false);
    refused(&login(&f).await);
    assert!(f.delivery.requests.lock().unwrap().is_empty());
    no_sessions(&f).await;
}

#[tokio::test]
async fn direct_push_uses_durable_issuance_limits_after_password_success() {
    let f = fixture(true, true, false).await;
    enroll(&f).await;
    for _ in 0..5 {
        pending(&f).await;
    }
    refused(&login(&f).await);
    assert_eq!(f.delivery.requests.lock().unwrap().len(), 5);
    no_sessions(&f).await;
}

#[tokio::test]
async fn failed_resend_rotates_durably_and_spends_the_unified_send_budget() {
    let f = fixture_policy(true, true, false, false, 5, 2, 1).await;
    let key = enroll(&f).await;
    let (cookie, old) = pending(&f).await;
    let old_proof = decision_body(&f, &key, &old, PushDecision::Approve).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    f.delivery
        .fail
        .store(true, std::sync::atomic::Ordering::SeqCst);
    refused(&resend(&f, Some(&cookie), &old).await);
    assert_eq!(f.delivery.requests.lock().unwrap().len(), 2);
    let c = challenge(&f, &old).await;
    assert_eq!(c.resend_admitted_at.len(), 1);
    assert_ne!(
        c.nonce_verifier,
        util::sha256_hex(old.data_json["nonce"].as_str().unwrap().as_bytes())
    );
    refused(&post(&f, &format!("{BASE}/push/decision"), None, old_proof).await);
    f.delivery
        .fail
        .store(false, std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    refused(&resend(&f, Some(&cookie), &old).await);
    refused(&login(&f).await); // initial sends use the same exhausted quota
    assert_eq!(f.delivery.requests.lock().unwrap().len(), 2);
    no_sessions(&f).await;
}
