use super::*;

#[tokio::test]
async fn approval_requires_the_same_browser_then_rotates_session_and_is_one_use() {
    let f = fixture(true, true, false).await;
    let key = enroll(&f).await;
    let (cookie, d) = pending(&f).await;
    refused(&finish(&f, Some(&cookie), &d).await);
    assert_eq!(
        decide(&f, &key, &d, PushDecision::Approve).await.status(),
        StatusCode::NO_CONTENT
    );
    no_sessions(&f).await;
    refused(&finish(&f, None, &d).await);
    refused(
        &finish(
            &f,
            Some(&format!(
                "__Host-qid-password-push={}",
                URL_SAFE_NO_PAD.encode([4; 32])
            )),
            &d,
        )
        .await,
    );
    let mut wrong_owner = completion(&d);
    wrong_owner["user_id"] = json!("other-user");
    refused(
        &post(
            &f,
            &format!("{BASE}/push/complete"),
            Some(&cookie),
            wrong_owner,
        )
        .await,
    );
    let manager = qid_session::browser::SessionManager::new(f.state.repo.clone(), 30, 24);
    let old = manager
        .create("corp", "user-1", "urn:qid:acr:password", &["pwd".into()])
        .await
        .unwrap();
    let both = format!(
        "{cookie}; {}={}",
        f.state.plan.realms[0].browser_session.cookie_name, old.id
    );
    let response = finish(&f, Some(&both), &d).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookies: Vec<_> = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    assert_eq!(cookies.len(), 2);
    assert!(
        cookies
            .iter()
            .any(|v| v.starts_with("__Host-qid-password-push=;") && v.contains("Max-Age=0"))
    );
    let json = body(response).await;
    let sid = json["session"].as_str().unwrap();
    assert_ne!(sid, old.id);
    let session = f.state.repo.get_session(sid).await.unwrap().unwrap();
    assert_eq!(session.amr, ["pwd", "push"]);
    assert_eq!(session.acr.as_deref(), Some("urn:qid:acr:password"));
    assert_eq!(session.user_id, "user-1");
    assert!(session.auth_time >= challenge(&f, &d).await.created_at);
    assert!(
        f.state
            .repo
            .get_session(&old.id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        cookies
            .iter()
            .any(|v| v.contains(sid) && v.contains("HttpOnly; Secure; Path=/; SameSite="))
    );
    refused(&finish(&f, Some(&cookie), &d).await);
    refused(&decide(&f, &key, &d, PushDecision::Approve).await);
}

#[tokio::test]
async fn approved_completion_is_atomic_under_concurrency() {
    let f = fixture(true, true, false).await;
    let key = enroll(&f).await;
    let (cookie, d) = pending(&f).await;
    assert_eq!(
        decide(&f, &key, &d, PushDecision::Approve).await.status(),
        StatusCode::NO_CONTENT
    );
    let (a, b) = tokio::join!(finish(&f, Some(&cookie), &d), finish(&f, Some(&cookie), &d));
    assert_eq!(
        usize::from(a.status() == StatusCode::OK) + usize::from(b.status() == StatusCode::OK),
        1
    );
    assert_eq!(
        f.state
            .repo
            .list_sessions("corp", Some("user-1"))
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn browser_and_transaction_substitution_does_not_spend_approval() {
    let f = fixture(true, true, false).await;
    let key = enroll(&f).await;
    let (cookie_a, a) = pending(&f).await;
    let (cookie_b, b) = pending(&f).await;
    assert_eq!(
        decide(&f, &key, &a, PushDecision::Approve).await.status(),
        StatusCode::NO_CONTENT
    );
    refused(&finish(&f, Some(&cookie_b), &a).await);
    refused(&finish(&f, Some(&cookie_a), &b).await);
    // An OIDC-style (undomained) verifier cannot redeem a direct-login challenge.
    let binding = cookie_a.split_once('=').unwrap().1;
    let c = challenge(&f, &a).await;
    assert!(
        qid_session::push::complete_password(&f.state, &c, &util::sha256_hex(binding.as_bytes()))
            .await
            .is_err()
    );
    assert_eq!(
        finish(&f, Some(&cookie_a), &a).await.status(),
        StatusCode::OK
    );
    refused(&finish(&f, Some(&cookie_b), &b).await);
    assert!(challenge(&f, &b).await.consumed_at.is_none());
}

#[tokio::test]
async fn policy_and_provider_are_rechecked_after_signed_approval() {
    for change in 0..3 {
        let mut f = fixture(true, true, false).await;
        let key = enroll(&f).await;
        let (cookie, d) = pending(&f).await;
        assert_eq!(
            decide(&f, &key, &d, PushDecision::Approve).await.status(),
            StatusCode::NO_CONTENT
        );
        reconfigure(
            &mut f,
            |config| match change {
                0 => config.realms[0].authentication.mfa.push.enabled = false,
                1 => config.server.notification = None,
                _ => {}
            },
            change != 2,
        );
        refused(&finish(&f, Some(&cookie), &d).await);
        assert!(challenge(&f, &d).await.consumed_at.is_none());
        no_sessions(&f).await;
    }
}
