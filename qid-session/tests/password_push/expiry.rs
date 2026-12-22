use super::*;

#[tokio::test]
async fn expired_approved_challenge_is_rejected_without_sleeping() {
    let f = fixture(true, true, false).await;
    let key = enroll(&f).await;
    let (cookie, d) = pending(&f).await;
    assert_eq!(
        decide(&f, &key, &d, PushDecision::Approve).await.status(),
        StatusCode::NO_CONTENT
    );
    // Move an otherwise-valid approved record and its SQL lifecycle metadata
    // into the past. Exercise expiry, not corrupt/mismatched-record rejection.
    let mut c = challenge(&f, &d).await;
    c.created_at -= 1000;
    c.expires_at -= 1000;
    c.decided_at = c.decided_at.map(|t| t - 1000);
    let pool = sqlx::AnyPool::connect(&f.url).await.unwrap();
    sqlx::query("UPDATE push_login_challenges SET issued_at = issued_at - 1000, expires_at = $1, record_json = $2 WHERE id = $3")
        .bind(c.expires_at as i64).bind(serde_json::to_string(&c).unwrap()).bind(&c.id).execute(&pool).await.unwrap();
    pool.close().await;
    assert_eq!(challenge(&f, &d).await, c);
    assert!(util::now_seconds() >= c.expires_at);
    refused(&finish(&f, Some(&cookie), &d).await);
    refused(&resend(&f, Some(&cookie), &d).await);
    no_sessions(&f).await;
}

#[tokio::test]
async fn expired_pending_challenge_cannot_be_resent() {
    let f = fixture(true, true, false).await;
    enroll(&f).await;
    let (cookie, delivery) = pending(&f).await;
    let mut c = challenge(&f, &delivery).await;
    let mut a = f
        .state
        .repo
        .get_push_authenticator(&"corp".into(), "user-1", "device")
        .await
        .unwrap()
        .unwrap();
    // Move both trusted timestamps together so ownership remains valid while
    // the pending challenge is expired without adding wall-clock test delay.
    c.created_at -= 1000;
    c.expires_at = c.created_at + 300;
    a.created_at -= 1000;
    let pool = sqlx::AnyPool::connect(&f.url).await.unwrap();
    sqlx::query("UPDATE push_authenticators SET issued_at = issued_at - 1000, record_json = $1 WHERE id = $2")
        .bind(serde_json::to_string(&PushAuthenticatorRecord::Enrolled(a)).unwrap())
        .bind("device")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE push_login_challenges SET issued_at = issued_at - 1000, expires_at = $1, record_json = $2 WHERE id = $3")
        .bind(c.expires_at as i64)
        .bind(serde_json::to_string(&c).unwrap())
        .bind(&c.id)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    assert!(util::now_seconds() >= c.expires_at);
    refused(&resend(&f, Some(&cookie), &delivery).await);
    assert_eq!(challenge(&f, &delivery).await, c);
    assert_eq!(f.delivery.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn resend_cooldown_refuses_without_sending_or_mutating() {
    let f = fixture_policy(true, true, false, false, 5, 5, 600).await;
    enroll(&f).await;
    let (cookie, d) = pending(&f).await;
    let before = challenge(&f, &d).await;
    refused(&resend(&f, Some(&cookie), &d).await);
    assert_eq!(challenge(&f, &d).await, before);
    assert_eq!(f.delivery.requests.lock().unwrap().len(), 1);
}
