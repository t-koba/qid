use super::*;

#[tokio::test]
async fn revocation_is_owner_only_and_invalidates_password_push_login() {
    let f = fixture(true, true, false).await;
    let cookie = password_cookie(&f).await;
    let key = device_key();
    let (c, nonce) = begin(&f, &cookie, &key).await;
    assert_eq!(
        post(&f, FINISH, Some(&cookie), finish_body(&c, &nonce, &key))
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let foreign = session(&f, "someone-else", "corp", &["pwd"], 0).await;
    let req = json!({"authenticator_id":c.authenticator.id});
    rejected(post(&f, REVOKE, Some(&foreign), req.clone()).await, None).await;
    rejected(
        post(
            &f,
            &REVOKE.replace("corp", "other"),
            Some(&cookie),
            req.clone(),
        )
        .await,
        None,
    )
    .await;
    rejected(post(&f, REVOKE, None, req.clone()).await, None).await;
    // A stale password-only session must not turn revocation into a factor bypass.
    rejected(post(&f, REVOKE, Some(&cookie), req.clone()).await, None).await;
    let stale = session(&f, "user-1", "corp", &["pwd", "push"], 301).await;
    rejected(post(&f, REVOKE, Some(&stale), req.clone()).await, None).await;
    let response = login(&f).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let binding = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let d = f.delivery.requests.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        decide(&f, &key, &d, PushDecision::Approve).await.status(),
        StatusCode::NO_CONTENT
    );
    let response = super::finish(&f, Some(&binding), &d).await;
    assert_eq!(response.status(), StatusCode::OK);
    let sid = body(response).await["session"].as_str().unwrap().to_owned();
    let recent = format!(
        "{}={sid}",
        f.state.plan.realms[0].browser_session.cookie_name
    );
    assert_eq!(
        post(&f, REVOKE, Some(&recent), req).await.status(),
        StatusCode::NO_CONTENT
    );
    assert!(
        f.state
            .repo
            .get_push_authenticator(&"corp".into(), "user-1", &c.authenticator.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert_eq!(login(&f).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn owner_revocation_remains_available_when_delivery_is_disabled_or_unconfigured() {
    let f = fixture(false, false, false).await;
    enroll(&f).await;
    let cookie = session(&f, "user-1", "corp", &["pwd", "push"], 0).await;
    assert_eq!(
        post(
            &f,
            REVOKE,
            Some(&cookie),
            json!({"authenticator_id":"device"})
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
}
