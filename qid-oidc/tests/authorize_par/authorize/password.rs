use super::super::*;

#[tokio::test]
async fn authorize_post_refuses_password_login_for_passwordless_realm() {
    let mut config = test_helpers::test_config();
    // A passwordless realm must have passkeys enabled.
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passwordless_only = true;
    let (app, state) = setup_with_config(config).await;

    // The password is correct, but the realm refuses password logins.
    let denied = post_form(app, authorize_query(&state, ""), LOGIN_FORM).await;
    assert_eq!(denied.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&denied);
    assert!(location.contains("error=access_denied"), "{location}");
    assert!(!location.contains("code=ac_"), "{location}");
}

#[tokio::test]
async fn authorize_post_locks_the_account_after_the_realm_attempt_limit() {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.password.max_failed_attempts = 2;
    let (app, state) = setup_with_config(config).await;

    // Two failures are below the realm's limit, so each is a refusal of
    // the password.
    for _ in 0..2 {
        let refused = post_form(
            app.clone(),
            authorize_query(&state, ""),
            "email=par%40example.com&password=wrong-password",
        )
        .await;
        let location = redirect_location(&refused);
        assert!(location.contains("error=access_denied"), "{location}");
        assert!(!location.contains("code=ac_"), "{location}");
    }

    // The second failure locked the account.
    let user = state
        .repo
        .get_user_by_id("par-user")
        .await
        .expect("user lookup failed")
        .expect("the user is missing");
    assert!(
        user.locked_until.is_some(),
        "the account is locked after the realm's limit"
    );

    // The account's admission count is spent with the realm's limit, so
    // the correct password is refused before any credential is verified.
    // The refusal is a temporary condition of the address, so it issues
    // no code and says nothing about the password.
    let refused = post_form(app, authorize_query(&state, ""), LOGIN_FORM).await;
    let location = redirect_location(&refused);
    assert!(
        location.contains("error=temporarily_unavailable"),
        "{location}"
    );
    assert!(!location.contains("code=ac_"), "{location}");
}

#[tokio::test]
async fn authorize_post_refuses_password_logins_once_the_realm_budget_is_spent() {
    let mut config = test_helpers::test_config();
    // The realm accepts two failed logins per window. The account lockout
    // stays at five, so what refuses the third attempt is the budget of
    // the realm rather than the lockout of the account.
    config.realms[0].authentication.password.max_failed_attempts = 5;
    config.realms[0]
        .authentication
        .password
        .max_failed_attempts_per_realm = 2;
    let (app, state) = setup_with_config(config).await;

    for _ in 0..2 {
        let refused = post_form(
            app.clone(),
            authorize_query(&state, ""),
            "email=par%40example.com&password=wrong-password",
        )
        .await;
        let location = redirect_location(&refused);
        assert!(location.contains("error=access_denied"), "{location}");
    }

    // The realm's budget is spent, so the correct password is refused as
    // a temporary condition rather than as a wrong password.
    let refused = post_form(app, authorize_query(&state, ""), LOGIN_FORM).await;
    let location = redirect_location(&refused);
    assert!(
        location.contains("error=temporarily_unavailable"),
        "{location}"
    );
    assert!(!location.contains("code=ac_"), "{location}");
}
