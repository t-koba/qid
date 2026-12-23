use super::*;

async fn passkey(f: &Fixture) {
    f.state
        .repo
        .store_webauthn_credential(&WebAuthnCredential {
            id: "passkey".into(),
            user_id: "user-1".into(),
            credential_id: vec![1],
            public_key: vec![2],
            counter: 0,
            aaguid: vec![],
            device_name: None,
            created_at: util::now_seconds() - 1000,
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn start_requires_active_recent_same_realm_account_authentication() {
    let f = fixture(true, true, false).await;
    let key = device_key();
    rejected(post(&f, START, None, start_body(&key)).await, None).await;
    for (methods, age, realm, user) in [
        (vec!["pwd"], 301, "corp", "user-1"),
        (vec!["push"], 0, "corp", "user-1"),
        (vec!["email_magic_link"], 0, "corp", "user-1"),
        (vec!["pwd"], 0, "other", "user-1"),
    ] {
        let cookie = session(&f, user, realm, &methods, age).await;
        rejected(post(&f, START, Some(&cookie), start_body(&key)).await, None).await;
    }
    let cookie = password_cookie(&f).await;
    f.state
        .repo
        .revoke_session(cookie.split_once('=').unwrap().1, None)
        .await
        .unwrap();
    rejected(post(&f, START, Some(&cookie), start_body(&key)).await, None).await;
    assert!(f.delivery.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn finish_rechecks_recent_authentication_not_session_idle_freshness() {
    let f = fixture(true, true, false).await;
    let cookie = password_cookie(&f).await;
    let key = device_key();
    let (c, nonce) = begin(&f, &cookie, &key).await;
    let pool = sqlx::SqlitePool::connect(&f.url).await.unwrap();
    sqlx::query("UPDATE sessions SET auth_time = ? WHERE id = ?")
        .bind((util::now_seconds() - 301) as i64)
        .bind(cookie.split_once('=').unwrap().1)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    rejected(
        post(&f, FINISH, Some(&cookie), finish_body(&c, &nonce, &key)).await,
        Some(&nonce),
    )
    .await;
    assert_eq!(attempts(&f, &c).await, 0);
}

#[tokio::test]
async fn current_stronger_factors_require_recent_matching_trusted_amr_at_start_and_finish() {
    for factor in ["totp", "webauthn"] {
        let f = fixture(true, true, false).await;
        let cookie = password_cookie(&f).await;
        let key = device_key();
        let (c, nonce) = begin(&f, &cookie, &key).await;
        if factor == "totp" {
            totp(&f, true).await;
        } else {
            passkey(&f).await;
        }
        rejected(
            post(&f, FINISH, Some(&cookie), finish_body(&c, &nonce, &key)).await,
            Some(&nonce),
        )
        .await;
        rejected(post(&f, START, Some(&cookie), start_body(&key)).await, None).await;
        let stale = session(&f, "user-1", "corp", &[factor], 301).await;
        rejected(post(&f, START, Some(&stale), start_body(&key)).await, None).await;
        let wrong_method = if factor == "totp" { "webauthn" } else { "totp" };
        let wrong = session(&f, "user-1", "corp", &[wrong_method], 0).await;
        rejected(post(&f, START, Some(&wrong), start_body(&key)).await, None).await;
        let recent = session(&f, "user-1", "corp", &[factor], 0).await;
        let (c, nonce) = begin(&f, &recent, &key).await;
        assert_eq!(
            post(&f, FINISH, Some(&recent), finish_body(&c, &nonce, &key))
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
    }
}

#[tokio::test]
async fn real_totp_authentication_session_can_enroll_without_admin_step_up_policy() {
    let mut f = fixture(true, true, false).await;
    totp(&f, true).await;
    f.app = f
        .app
        .merge(qid_session::totp_api::totp_routes(&f.state.paths).with_state(f.state.clone()));
    let code = qid_crypto::totp::TotpVerifier::default()
        .generate_code("JBSWY3DPEHPK3PXP", util::now_seconds())
        .unwrap();
    let response = post(
        &f,
        "/api/v1/corp/auth/totp/authenticate",
        None,
        json!({"user_id":"user-1", "code": code}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let key = device_key();
    let (c, nonce) = begin(&f, &cookie, &key).await;
    assert_eq!(
        post(&f, FINISH, Some(&cookie), finish_body(&c, &nonce, &key))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        post(
            &f,
            REVOKE,
            Some(&cookie),
            json!({"authenticator_id":c.authenticator.id})
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn unknown_or_future_authentication_and_expired_sessions_fail_closed() {
    let f = fixture(true, true, false).await;
    let key = device_key();
    let cookie = session(&f, "user-1", "corp", &[], 0).await;
    rejected(post(&f, START, Some(&cookie), start_body(&key)).await, None).await;
    for column in ["auth_time", "idle_expires_at", "absolute_expires_at"] {
        let cookie = session(&f, "user-1", "corp", &["pwd"], 0).await;
        let pool = sqlx::SqlitePool::connect(&f.url).await.unwrap();
        let statement = match column {
            "auth_time" => "UPDATE sessions SET auth_time = ? WHERE id = ?",
            "idle_expires_at" => "UPDATE sessions SET idle_expires_at = ? WHERE id = ?",
            _ => "UPDATE sessions SET absolute_expires_at = ? WHERE id = ?",
        };
        let now = util::now_seconds();
        let invalid_time = if column == "auth_time" {
            now + 100
        } else {
            now - 100
        };
        sqlx::query(statement)
            .bind(invalid_time as i64)
            .bind(cookie.split_once('=').unwrap().1)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        rejected(post(&f, START, Some(&cookie), start_body(&key)).await, None).await;
    }
    assert!(f.delivery.requests.lock().unwrap().is_empty());
}
