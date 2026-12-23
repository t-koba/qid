use super::super::*;
use super::support::*;

#[tokio::test]
async fn session_reuse_rechecks_enrollment_and_trusted_push_amr() {
    let (app, state, _) = fixture(true).await;
    create_browser_session(&state, "before-enrollment").await;
    let uri = authorize_query(&state, "");
    assert_code_issued(&get_uri(app.clone(), &uri, Some("__Host-qid=before-enrollment")).await);
    enroll(&state).await;
    assert_login_challenge(get_uri(app.clone(), &uri, Some("__Host-qid=before-enrollment")).await)
        .await;
    let mut session = state
        .repo
        .get_session("before-enrollment")
        .await
        .unwrap()
        .unwrap();
    session.id = "after-push".into();
    session.amr.push("push".into());
    state.repo.create_session(&session).await.unwrap();
    assert_code_issued(&get_uri(app.clone(), &uri, Some("__Host-qid=after-push")).await);

    // A prior TOTP or WebAuthn proof is already a second factor; push must not
    // become a blanket requirement on sessions that authenticated more strongly.
    for (session_id, factor) in [("after-totp", "totp"), ("after-webauthn", "webauthn")] {
        let mut stronger = session.clone();
        stronger.id = session_id.to_string();
        stronger.amr = vec!["pwd".to_string(), factor.to_string()];
        state.repo.create_session(&stronger).await.unwrap();
        assert_code_issued(
            &get_uri(app.clone(), &uri, Some(&format!("__Host-qid={session_id}"))).await,
        );
    }

    // A password-only session still needs push, and email remains separate
    // rather than being misclassified as an existing second factor.
    let mut password_only = session.clone();
    password_only.id = "password-only-after-enrollment".into();
    password_only.amr = vec!["pwd".to_string()];
    state.repo.create_session(&password_only).await.unwrap();
    assert_login_challenge(
        get_uri(
            app.clone(),
            &uri,
            Some("__Host-qid=password-only-after-enrollment"),
        )
        .await,
    )
    .await;
    let mut email_only = session.clone();
    email_only.id = "email-after-enrollment".into();
    email_only.amr = vec!["email".to_string()];
    state.repo.create_session(&email_only).await.unwrap();
    assert_code_issued(
        &get_uri(app.clone(), &uri, Some("__Host-qid=email-after-enrollment")).await,
    );

    // max_age and prompt still override an otherwise adequate session.
    assert_login_challenge(
        get_uri(
            app.clone(),
            authorize_query(&state, "&max_age=0"),
            Some("__Host-qid=after-push"),
        )
        .await,
    )
    .await;
    assert_login_challenge(
        get_uri(
            app.clone(),
            authorize_query(&state, "&prompt=login"),
            Some("__Host-qid=after-push"),
        )
        .await,
    )
    .await;
    let response = get_uri(
        app,
        authorize_query(&state, "&prompt=none"),
        Some("__Host-qid=before-enrollment"),
    )
    .await;
    assert!(redirect_location(&response).contains("error=login_required"));
}
