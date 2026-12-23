use super::*;

#[tokio::test]
async fn password_bootstrap_activates_only_after_device_proof_then_requires_push() {
    let f = fixture(true, true, false).await;
    let cookie = password_cookie(&f).await;
    let key = device_key();
    let (c, nonce) = begin(&f, &cookie, &key).await;
    let req = finish_body(&c, &nonce, &key);
    assert_eq!(
        post(&f, FINISH, Some(&cookie), req.clone()).await.status(),
        StatusCode::NO_CONTENT
    );
    let a = f
        .state
        .repo
        .get_push_authenticator(&"corp".into(), "user-1", &c.authenticator.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.destination, DEST);
    assert!(a.revoked_at.is_none());
    assert!(!format!("{a:?}").contains(DEST));
    assert!(!format!("{c:?}").contains(&nonce));
    // Replay cannot activate again. The newly enrolled factor also prevents the
    // old password-only session enrolling another device.
    rejected(post(&f, FINISH, Some(&cookie), req).await, Some(&nonce)).await;
    rejected(post(&f, START, Some(&cookie), start_body(&key)).await, None).await;
    assert_eq!(login(&f).await.status(), StatusCode::ACCEPTED);
}

#[tokio::test]
async fn finish_rechecks_owner_realm_exact_session_and_revocation_without_spending_attempts() {
    let f = fixture(true, true, false).await;
    let cookie = password_cookie(&f).await;
    let key = device_key();
    let (c, nonce) = begin(&f, &cookie, &key).await;
    let req = finish_body(&c, &nonce, &key);
    let another = session(&f, "user-1", "corp", &["pwd"], 0).await;
    let foreign = session(&f, "someone-else", "corp", &["pwd"], 0).await;
    for wrong in [None, Some(another.as_str()), Some(foreign.as_str())] {
        rejected(post(&f, FINISH, wrong, req.clone()).await, Some(&nonce)).await;
    }
    rejected(
        post(
            &f,
            &FINISH.replace("corp", "other"),
            Some(&cookie),
            req.clone(),
        )
        .await,
        Some(&nonce),
    )
    .await;
    let mut substituted = req.clone();
    substituted["registration_id"] = json!(format!("{}x", c.authenticator.id));
    rejected(
        post(&f, FINISH, Some(&cookie), substituted).await,
        Some(&nonce),
    )
    .await;
    assert_eq!(attempts(&f, &c).await, 0);
    f.state
        .repo
        .revoke_session(cookie.split_once('=').unwrap().1, None)
        .await
        .unwrap();
    rejected(post(&f, FINISH, Some(&cookie), req).await, Some(&nonce)).await;
    assert_eq!(attempts(&f, &c).await, 0);
}

#[tokio::test]
async fn disabled_totp_does_not_prevent_password_bootstrap() {
    let f = fixture(true, true, false).await;
    totp(&f, false).await;
    let cookie = password_cookie(&f).await;
    begin(&f, &cookie, &device_key()).await;
}

#[tokio::test]
async fn activation_is_one_use_under_concurrent_finishes() {
    let f = fixture(true, true, false).await;
    let cookie = password_cookie(&f).await;
    let key = device_key();
    let (c, nonce) = begin(&f, &cookie, &key).await;
    let req = finish_body(&c, &nonce, &key);
    let (a, b) = tokio::join!(
        post(&f, FINISH, Some(&cookie), req.clone()),
        post(&f, FINISH, Some(&cookie), req)
    );
    assert_eq!(
        [a.status(), b.status()]
            .iter()
            .filter(|s| **s == StatusCode::NO_CONTENT)
            .count(),
        1
    );
    assert_eq!(
        f.state
            .repo
            .list_push_authenticators(&"corp".into(), "user-1")
            .await
            .unwrap()
            .len(),
        1
    );
}
