use super::*;

#[tokio::test]
async fn expiry_is_checked_atomically_without_sleeping() {
    let f = fixture(true, true, false).await;
    let cookie = password_cookie(&f).await;
    let key = device_key();
    let (mut c, nonce) = begin(&f, &cookie, &key).await;
    let now = util::now_seconds();
    c.authenticator.created_at = now - 20;
    c.expires_at = now - 1;
    let pool = sqlx::SqlitePool::connect(&f.url).await.unwrap();
    sqlx::query("UPDATE push_authenticators SET issued_at = ?, pending_expires_at = ?, record_json = ? WHERE id = ?")
        .bind((now-20) as i64).bind(c.expires_at as i64)
        .bind(serde_json::to_string(&PushAuthenticatorRecord::Pending(c.clone())).unwrap())
        .bind(&c.authenticator.id).execute(&pool).await.unwrap();
    pool.close().await;
    rejected(
        post(&f, FINISH, Some(&cookie), finish_body(&c, &nonce, &key)).await,
        Some(&nonce),
    )
    .await;
    assert_eq!(attempts(&f, &c).await, 0);
}
