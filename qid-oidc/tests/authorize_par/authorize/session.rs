use super::super::*;

#[tokio::test]
async fn authorize_get_rejects_duplicate_browser_session_cookies() {
    let (app, state) = setup().await;
    // Both values name real sessions: selecting either one would reuse a session.
    create_browser_session(&state, "sid-first").await;
    create_browser_session(&state, "sid-second").await;
    let cookie_name = &state.realm("test").unwrap().browser_session.cookie_name;
    let cookie = format!("{cookie_name}=sid-first; {cookie_name}=sid-second");
    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=duplicate-cookie&nonce=session-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some(&cookie),
    )
    .await;
    assert_login_challenge(response).await;
}

#[tokio::test]
async fn authorize_get_uses_browser_session_cookie_to_issue_code() {
    let (app, state) = setup().await;
    let auth_time = create_browser_session(&state, "sid-authorize").await;
    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid%20profile&state=session-state&nonce=session-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some("__Host-qid=sid-authorize"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(location.starts_with("https://app.example.com/callback?code=ac_"));
    assert!(location.contains("state=session-state"));
    let code = extract_query_param(&location, "code").expect("redirect should include code");
    let code_hash = util::sha256_base64url(&code);
    let stored_code = state
        .repo
        .get_authorization_code(&code_hash)
        .await
        .unwrap()
        .expect("authorization code should be stored");
    assert_eq!(stored_code.user_id, "par-user");
    assert_eq!(stored_code.realm_id, "test");
    assert_eq!(stored_code.client_id, "par-client");
    assert_eq!(stored_code.auth_time, Some(auth_time));
    assert_eq!(
        stored_code.acr.as_deref(),
        Some("urn:qid:acr:phishing-resistant")
    );
    assert_eq!(stored_code.amr, vec!["pwd".to_string(), "hwk".to_string()]);
    assert_eq!(stored_code.nonce.as_deref(), Some("session-nonce"));
}

#[tokio::test]
async fn authorize_get_prompt_login_ignores_browser_session_cookie() {
    let (app, state) = setup().await;
    create_browser_session(&state, "sid-prompt-login").await;
    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=prompt-state&prompt=login&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some("__Host-qid=sid-prompt-login"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let challenge = json_body(response).await;
    assert_eq!(challenge["challenge"], "login_required");
    assert_eq!(challenge["client_id"], "par-client");
    assert_eq!(challenge["state"], "prompt-state");
}

#[tokio::test]
async fn authorize_session_reuse_enforces_essential_acr() {
    let (app, state) = setup().await;
    create_browser_session(&state, "sid-acr").await;

    // Unmet essential values fall back to login: no redirect, no code.
    let unmet = essential_acr_query(&state, "\"values\":[\"urn:qid:acr:password\"]");
    let challenged = get_uri(app.clone(), unmet, Some("__Host-qid=sid-acr")).await;
    assert_login_challenge(challenged).await;

    // Voluntary `acr_values` alone never block reuse.
    let voluntary = authorize_query(&state, "&acr_values=urn:qid:acr:password");
    let reused = get_uri(app, voluntary, Some("__Host-qid=sid-acr")).await;
    assert_code_issued(&reused);
}

#[tokio::test]
async fn authorize_post_enforces_essential_acr_value() {
    let (app, state) = setup().await;

    // An unmet singular essential value fails the login flow without a code.
    let unmet = essential_acr_query(&state, "\"value\":\"urn:qid:acr:phishing-resistant\"");
    let denied = post_form(app.clone(), unmet, LOGIN_FORM).await;
    assert_eq!(denied.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&denied);
    assert!(location.contains("error=unmet_authentication_requirements"));
    assert!(!location.contains("code=ac_"));

    // The password session satisfies its own essential value.
    let matched = essential_acr_query(&state, "\"value\":\"urn:qid:acr:password\"");
    let issued = post_form(app, matched, LOGIN_FORM).await;
    assert_code_issued(&issued);
}

#[tokio::test]
async fn passkey_preference_preserves_session_reuse_and_password_login() {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passkeys.preferred = true;
    let (app, state) = setup_with_config(config).await;
    create_browser_session(&state, "sid-preferred").await;
    let reused = get_uri(
        app.clone(),
        authorize_query(&state, ""),
        Some("__Host-qid=sid-preferred"),
    )
    .await;
    assert_code_issued(&reused);
    let password_login = post_form(app, authorize_query(&state, ""), LOGIN_FORM).await;
    assert_code_issued(&password_login);
}
