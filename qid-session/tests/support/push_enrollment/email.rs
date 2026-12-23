use super::*;

async fn configure_email_magic_link(f: &mut Fixture, enabled: bool) {
    let mut config = f.state.config.clone();
    config.realms[0].authentication.email_magic_link.enabled = enabled;
    let state = SharedState::new(
        config,
        f.state.repo.clone(),
        f.state.signer.clone(),
        f.state.jwks.clone(),
    )
    .unwrap()
    .with_notification_transport(f.delivery.clone());
    f.state = Arc::new(state);
    f.app = qid_session::auth_routes(&f.state.paths).with_state(f.state.clone());
}

#[tokio::test]
async fn fresh_verified_email_session_is_an_existing_enrollment_method() {
    let mut f = fixture(true, true, false).await;
    configure_email_magic_link(&mut f, true).await;
    let cookie = session(&f, "user-1", "corp", &["email"], 0).await;
    let key = device_key();
    let (c, nonce) = begin(&f, &cookie, &key).await;
    assert_eq!(
        post(&f, FINISH, Some(&cookie), finish_body(&c, &nonce, &key))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn email_enrollment_requires_enabled_recent_verified_identity_without_stronger_factor() {
    let mut f = fixture(true, true, false).await;
    configure_email_magic_link(&mut f, false).await;
    let key = device_key();
    let disabled = session(&f, "user-1", "corp", &["email"], 0).await;
    rejected(
        post(&f, START, Some(&disabled), start_body(&key)).await,
        None,
    )
    .await;
    configure_email_magic_link(&mut f, true).await;
    let stale = session(&f, "user-1", "corp", &["email"], 301).await;
    rejected(post(&f, START, Some(&stale), start_body(&key)).await, None).await;
    let unverified = session(&f, "unverified-user", "corp", &["email"], 0).await;
    rejected(
        post(&f, START, Some(&unverified), start_body(&key)).await,
        None,
    )
    .await;
    totp(&f, true).await;
    let email_only = session(&f, "user-1", "corp", &["email"], 0).await;
    rejected(
        post(&f, START, Some(&email_only), start_body(&key)).await,
        None,
    )
    .await;
    assert!(f.delivery.requests.lock().unwrap().is_empty());
}
