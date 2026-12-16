use super::*;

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
async fn authorize_success_appends_query_to_registered_redirect_with_query() {
    let (app, state) = setup().await;
    let registered = "https://app.example.com/callback?tenant=acme";
    register_query_bearing_redirect_uri(&state, registered).await;
    create_browser_session(&state, "sid-query-success").await;

    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=query-state&nonce=query-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode(registered),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some("__Host-qid=sid-query-success"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(
        location.starts_with(&format!("{registered}&")),
        "{location}"
    );
    assert_eq!(location.matches('?').count(), 1, "{location}");
    assert_eq!(
        extract_query_param(&location, "tenant").as_deref(),
        Some("acme")
    );
    let code = extract_query_param(&location, "code").expect("code is a query parameter");
    assert!(code.starts_with("ac_"), "{code}");
    assert_eq!(
        extract_query_param(&location, "iss").as_deref(),
        Some(state.realm("test").unwrap().issuer.as_str())
    );
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("query-state")
    );
}

#[tokio::test]
async fn authorize_error_appends_query_to_registered_redirect_with_query() {
    let (app, state) = setup().await;
    let registered = "https://app.example.com/callback?tenant=acme";
    register_query_bearing_redirect_uri(&state, registered).await;

    // No browser session is available and `prompt=none` forbids showing a
    // login page, so the validated redirect receives an ordinary error.
    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=query-error-state&nonce=query-nonce&prompt=none&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode(registered),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&response);
    assert!(
        location.starts_with(&format!("{registered}&")),
        "{location}"
    );
    assert_eq!(location.matches('?').count(), 1, "{location}");
    assert_eq!(
        extract_query_param(&location, "error").as_deref(),
        Some("login_required")
    );
    assert!(
        extract_query_param(&location, "error_description")
            .unwrap()
            .starts_with("current authentication is required")
    );
    assert_eq!(
        extract_query_param(&location, "iss").as_deref(),
        Some(state.realm("test").unwrap().issuer.as_str())
    );
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("query-error-state")
    );
}

#[tokio::test]
async fn authorize_rejects_reserved_query_name_in_registered_redirect() {
    let (app, state) = setup().await;
    let registered = "https://app.example.com/callback?state=attacker";
    // Storage/import can predate shared validation; the authorize path must
    // re-check the exact registered URI before appending its own parameters.
    register_query_bearing_redirect_uri(&state, registered).await;
    create_browser_session(&state, "sid-reserved-query").await;

    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&state=legit&nonce=reserved-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode(registered),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        Some("__Host-qid=sid-reserved-query"),
    )
    .await;
    assert_ne!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(response.headers().get("location").is_none());
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.contains("not allowed")),
        "{body}"
    );
}

#[tokio::test]
async fn magic_link_session_resumes_oidc_authorization() {
    use qid_core::notification::{
        NotificationRequest, NotificationResponse, NotificationTransport,
    };

    struct Delivery(tokio::sync::mpsc::Sender<String>);
    #[async_trait::async_trait]
    impl NotificationTransport for Delivery {
        async fn send(&self, request: NotificationRequest) -> Result<NotificationResponse, String> {
            self.0
                .send(request.body)
                .await
                .map_err(|_| "capture closed")?;
            Ok(NotificationResponse {
                status: 200,
                sent: true,
                provider_message_id: None,
            })
        }
    }
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.email_magic_link.enabled = true;
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 1,
    });
    let (app, state) = setup_with_config(config).await;
    drop(app);
    let (sent, mut received) = tokio::sync::mpsc::channel(1);
    let state = Arc::new(
        Arc::try_unwrap(state)
            .ok()
            .unwrap()
            .with_notification_transport(Arc::new(Delivery(sent))),
    );
    let app = qid_oidc::routes(&state.paths)
        .merge(qid_session::auth_routes(&state.paths))
        .with_state(state.clone());
    let authorize = authorize_query(&state, "");
    assert_login_challenge(get_uri(app.clone(), &authorize, None).await).await;

    let send = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(
                    state
                        .paths
                        .auth_email_magic_link_send
                        .replace(":realm", "test"),
                )
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"email":"par@example.com"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(send.status(), StatusCode::ACCEPTED);
    let binding = send.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let delivery = tokio::time::timeout(std::time::Duration::from_secs(5), received.recv())
        .await
        .unwrap()
        .unwrap();
    let (_, fragment) = delivery.rsplit_once('#').unwrap();
    let (id, token) = fragment.trim().split_once('.').unwrap();
    let verified = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(
                    state
                        .paths
                        .auth_email_magic_link_verify
                        .replace(":realm", "test"),
                )
                .header("Content-Type", "application/json")
                .header("Cookie", binding)
                .body(Body::from(
                    serde_json::json!({"challenge_id":id,"token":token}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(verified.status(), StatusCode::OK);
    let session_cookie = verified.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let response = get_uri(app.clone(), &authorize, Some(session_cookie)).await;
    assert_code_issued(&response);
    let code = extract_query_param(&redirect_location(&response), "code").unwrap();
    let stored = state
        .repo
        .get_authorization_code(&util::sha256_base64url(&code))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.user_id, "par-user");
    assert_eq!(stored.realm_id, "test");
    assert_eq!(stored.client_id, "par-client");
    assert_eq!(stored.acr.as_deref(), Some("urn:qid:acr:email_magic_link"));
    assert_eq!(stored.amr, vec!["email".to_string()]);
    assert_eq!(stored.nonce.as_deref(), Some("n"));
    assert!(redirect_location(&response).contains("state=s"));
    // A magic-link session is not silently upgraded to satisfy a stronger ACR.
    assert_login_challenge(
        get_uri(
            app,
            essential_acr_query(&state, "\"value\":\"urn:qid:acr:phishing-resistant\""),
            Some(session_cookie),
        )
        .await,
    )
    .await;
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
async fn login_challenge_orders_only_enabled_authentication_methods() {
    for (passkeys, preferred, password, passwordless, expected) in [
        (false, false, true, false, vec!["password"]),
        (false, false, false, false, vec![]),
        (true, false, true, false, vec!["password", "webauthn"]),
        (true, true, true, false, vec!["webauthn", "password"]),
        (true, false, false, false, vec!["webauthn"]),
        (true, true, true, true, vec!["webauthn"]),
    ] {
        let mut config = test_helpers::test_config();
        let auth = &mut config.realms[0].authentication;
        auth.passkeys.enabled = passkeys;
        auth.passkeys.preferred = preferred;
        auth.password.enabled = password;
        auth.passwordless_only = passwordless;
        let (app, state) = setup_with_config(config).await;
        let body = get_json(app, authorize_query(&state, ""), None).await;
        assert_eq!(body["authentication_methods"], serde_json::json!(expected));
        assert_eq!(body["challenge"], "login_required");
        assert_eq!(body["client_id"], "par-client");
        assert_eq!(body["redirect_uri"], "https://app.example.com/callback");
        assert_eq!(body["state"], "s");
    }
}

#[tokio::test]
async fn login_challenge_offers_enabled_email_magic_link_as_primary_authentication() {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.email_magic_link.enabled = true;
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 1,
    });
    let (app, state) = setup_with_config(config).await;
    let body = get_json(app, authorize_query(&state, ""), None).await;
    assert_eq!(
        body["authentication_methods"],
        serde_json::json!(["password", "email_magic_link"])
    );
}

#[tokio::test]
async fn login_challenge_uses_the_validated_clients_realm_not_the_first_realm() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let mut other = config.realms[0].clone();
    other.id = "other".to_string();
    other.issuer = "https://id.example.com/realms/other".to_string();
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passkeys.preferred = true;
    // The first realm offers only password; par-client belongs to the second.
    config.realms.insert(0, other);
    let (app, state) = setup_with_config(config).await;
    let body = get_json(app, authorize_query(&state, ""), None).await;
    assert_eq!(body["client_id"], "par-client");
    assert_eq!(
        body["authentication_methods"],
        serde_json::json!(["webauthn", "password"])
    );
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

#[tokio::test]
async fn authorize_non_jarm_errors_include_discovery_issuer() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passwordless_only = true;
    let (app, state) = setup_with_config(config).await;
    let metadata = get_json(
        app.clone(),
        "/realms/test/.well-known/openid-configuration",
        None,
    )
    .await;
    let issuer = metadata["issuer"].as_str().unwrap();
    assert_ne!(issuer, state.plan.public_base_url);

    for mode in [None, Some("query"), Some("form_post")] {
        for state_param in [None, Some("state +/=?%")] {
            let mut query = authorize_query(&state, "").replace("&state=s", "");
            if let Some(value) = state_param {
                query.push_str(&format!("&state={}", urlencoding::encode(value)));
            }
            if let Some(mode) = mode {
                query.push_str(&format!("&response_mode={mode}"));
            }
            // Valid credentials, but this realm refuses password authentication.
            let response = post_form(app.clone(), query, LOGIN_FORM).await;
            let mut params: Vec<(String, String)> =
                if mode == Some("form_post") {
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(
                        response.headers()["content-type"],
                        "text/html; charset=utf-8"
                    );
                    assert!(!response.headers().contains_key("location"));
                    let body = response.into_body().collect().await.unwrap().to_bytes();
                    let html = String::from_utf8(body.to_vec()).unwrap();
                    assert!(html.contains(
                        r#"<form method="POST" action="https://app.example.com/callback">"#
                    ));
                    html.split(r#"<input type="hidden" name=""#)
                        .skip(1)
                        .map(|field| {
                            let (name, rest) = field.split_once(r#"" value=""#).unwrap();
                            (
                                name.to_string(),
                                rest.split('"').next().unwrap().to_string(),
                            )
                        })
                        .collect()
                } else {
                    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
                    let location = reqwest::Url::parse(&redirect_location(&response)).unwrap();
                    assert_eq!(
                        location.origin().ascii_serialization(),
                        "https://app.example.com"
                    );
                    assert_eq!(location.path(), "/callback");
                    assert_eq!(location.fragment(), None);
                    location.query_pairs().into_owned().collect()
                };
            let mut expected = vec![
                ("error".to_string(), "access_denied".to_string()),
                (
                    "error_description".to_string(),
                    "password authentication is disabled for this realm".to_string(),
                ),
                ("iss".to_string(), issuer.to_string()),
            ];
            if let Some(value) = state_param {
                expected.push(("state".to_string(), value.to_string()));
            }
            params.sort();
            expected.sort();
            assert_eq!(params, expected, "mode={mode:?}, state={state_param:?}");
        }
    }
}

#[tokio::test]
async fn authorize_form_post_error_escapes_caller_state() {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passwordless_only = true;
    let (app, state) = setup_with_config(config).await;

    let hostile = "\"><img src=x onerror=alert(1)>";
    let query = authorize_query(&state, "&response_mode=form_post").replace(
        "&state=s",
        &format!("&state={}", urlencoding::encode(hostile)),
    );
    let response = post_form(app, query, LOGIN_FORM).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        html.contains("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"),
        "{html}"
    );
    assert!(!html.contains("<img"), "{html}");
}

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

#[tokio::test]
async fn authorize_par_preserves_assurance_requirements() {
    let (app, state) = setup().await;
    create_browser_session(&state, "sid-par-acr").await;
    let base_params = |extra: (&str, serde_json::Value)| {
        let mut params = serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "code_challenge": util::sha256_base64url(PKCE_VERIFIER),
            "code_challenge_method": "S256",
        });
        params[extra.0] = extra.1;
        params
    };

    // Essential claims carried only by PAR still gate session reuse.
    let claims_uri = "urn:ietf:params:oauth:request_uri:acr-claims";
    let claims_params = base_params((
        "claims",
        serde_json::json!(
            "{\"id_token\":{\"acr\":{\"essential\":true,\"values\":[\"urn:qid:acr:password\"]}}}"
        ),
    ));
    store_par_request(&state, claims_uri, claims_params).await;
    let challenged = get_par_request(
        app.clone(),
        &state,
        claims_uri,
        Some("__Host-qid=sid-par-acr"),
    )
    .await;
    assert_login_challenge(challenged).await;

    // A PAR-only max_age is honored against the reused session.
    let age_uri = "urn:ietf:params:oauth:request_uri:acr-max-age";
    let age_params = base_params(("max_age", serde_json::json!(1)));
    store_par_request(&state, age_uri, age_params).await;
    let stale = get_par_request(app, &state, age_uri, Some("__Host-qid=sid-par-acr")).await;
    assert_login_challenge(stale).await;
}

#[tokio::test]
async fn authorize_applies_registered_default_max_age_when_request_omits_it() {
    let (app, state) = setup().await;
    let mut client = state
        .repo
        .get_client_by_client_id(&qid_core::tenant::RealmId("test".to_string()), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.default_max_age = Some(30);
    state.repo.update_client(&client).await.unwrap();
    create_browser_session(&state, "sid-default-age").await;

    // A stale session must be challenged even though the request omits max_age:
    // the client's registered default supplies it.
    let no_max_age = get_uri(
        app.clone(),
        authorize_query(&state, ""),
        Some("__Host-qid=sid-default-age"),
    )
    .await;
    assert_login_challenge(no_max_age).await;

    // An explicit max_age still overrides the registered default.
    let overridden = get_uri(
        app.clone(),
        authorize_query(&state, "&max_age=3600"),
        Some("__Host-qid=sid-default-age"),
    )
    .await;
    assert_code_issued(&overridden);
}

#[tokio::test]
async fn authorize_signed_request_preserves_essential_acr() {
    let (app, state) = setup().await;
    create_browser_session(&state, "sid-jar-acr").await;
    let extra: HashMap<String, serde_json::Value> = [
        ("client_id", serde_json::json!("par-client")),
        ("response_type", serde_json::json!("code")),
        (
            "redirect_uri",
            serde_json::json!("https://app.example.com/callback"),
        ),
        (
            "code_challenge",
            serde_json::json!(util::sha256_base64url(PKCE_VERIFIER)),
        ),
        ("code_challenge_method", serde_json::json!("S256")),
        (
            "claims",
            serde_json::json!({
                "id_token": {"acr": {"essential": true, "values": ["urn:qid:acr:password"]}}
            }),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value))
    .collect();
    let request_object = signed_request_object(&state, "acr-jar-test", "acr-jar-key", extra).await;
    let challenged = get_uri(
        app,
        format!(
            "{}?request={}",
            state.paths.authorize,
            urlencoding::encode(&request_object)
        ),
        Some("__Host-qid=sid-jar-acr"),
    )
    .await;
    assert_login_challenge(challenged).await;
}

/// A client of a realm the deployment does not configure is not served.
///
/// The authorization path resolves the client of a request in the realms
/// the deployment configures, so a client stored in another realm names no
/// client at all.
#[tokio::test]
async fn authorize_refuses_a_client_of_a_realm_the_deployment_does_not_configure() {
    let (app, state) = setup().await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"other".into(),
            "https://id.example.com/other",
            Some("Other Realm"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "hidden-client-id".to_string(),
            realm_id: "other".to_string(),
            client_id: "hidden-client".to_string(),
            ..test_client()
        })
        .await
        .unwrap();

    // A configured default realm must never supply a challenge for this client,
    // including when prompt=login bypasses browser-session reuse.
    for prompt in ["", "&prompt=login"] {
        let response = get_uri(
            app.clone(),
            format!(
                "{}?client_id=hidden-client&response_type=code&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256{prompt}",
                state.paths.authorize,
                urlencoding::encode("https://app.example.com/callback"),
                util::sha256_base64url(PKCE_VERIFIER)
            ),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().get("location").is_none());
        let body = json_body(response).await;
        assert!(body.get("authentication_methods").is_none());
        assert!(body.get("challenge").is_none());
    }
}

/// A client id that names a client in two configured realms is ambiguous.
///
/// The realms the deployment configures answer the client id in one read,
/// and a client id that names more than one of them serves no request.
#[tokio::test]
async fn authorize_refuses_a_client_id_that_names_two_configured_realms() {
    let mut config = test_helpers::test_config();
    let mut realm_b = config.realms[0].clone();
    realm_b.id = "realm-b".to_string();
    realm_b.issuer = "https://id.example.com/realms/realm-b".to_string();
    config.realms.push(realm_b);
    let (app, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"realm-b".into(),
            "https://id.example.com/realms/realm-b",
            Some("Realm B"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "par-client-id-b".to_string(),
            realm_id: "realm-b".to_string(),
            ..test_client()
        })
        .await
        .unwrap();

    let response = get_uri(
        app,
        format!(
            "{}?client_id=par-client&response_type=code&redirect_uri={}&scope=openid&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            urlencoding::encode("https://app.example.com/callback"),
            util::sha256_base64url(PKCE_VERIFIER)
        ),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// qid-side server contracts a §6.1/§6.2-style BFF consumes.
///
/// The browser leg carries only `code`+`state`; tokens are issued solely to
/// the confidential backend over authenticated server-to-server calls, and
/// refresh rotates with reuse detection revoking the family. No BFF or
/// token-mediating backend is offered by qid: the test itself plays the
/// backend with direct token-endpoint calls.
#[tokio::test]
async fn bff_server_side_contracts_for_confidential_code_flow() {
    const REDIRECT_URI: &str = "https://app.example.com/bff-callback";
    const CLIENT_SECRET: &str = "bff-backend-secret";
    let (app, state) = setup().await;
    state
        .repo
        .create_client(&Client {
            id: "bff-client-id".to_string(),
            client_id: "bff-client".to_string(),
            client_type: ClientType::Confidential,
            token_endpoint_auth_method: "client_secret_post".to_string(),
            client_secret_hash: Some(util::client_secret_hash(CLIENT_SECRET)),
            redirect_uris: vec![REDIRECT_URI.to_string()],
            grant_types: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ],
            post_logout_redirect_uris: vec![REDIRECT_URI.to_string()],
            ..test_client()
        })
        .await
        .unwrap();

    let challenge = util::sha256_base64url(PKCE_VERIFIER);
    let authorize = |response_type: &str, redirect_uri: &str| {
        format!(
            "{}?client_id=bff-client&response_type={}&redirect_uri={}&scope=openid&state=bff-state&nonce=bff-nonce&code_challenge={}&code_challenge_method=S256",
            state.paths.authorize,
            response_type,
            urlencoding::encode(redirect_uri),
            challenge,
        )
    };

    // An unregistered redirect is refused before any login surface, with no
    // code and no token material.
    let unregistered = get_uri(
        app.clone(),
        authorize("code", "https://evil.example.com/callback"),
        None,
    )
    .await;
    assert_eq!(unregistered.status(), StatusCode::UNAUTHORIZED);
    assert!(unregistered.headers().get("location").is_none());
    let body = json_body(unregistered).await;
    assert!(body.get("code").is_none(), "{body}");
    for key in ["access_token", "id_token", "refresh_token"] {
        assert!(body.get(key).is_none(), "{body}");
    }

    // The browser authorize leg answers with a login challenge, not tokens.
    let challenge_response = get_uri(app.clone(), authorize("code", REDIRECT_URI), None).await;
    assert_login_challenge(challenge_response).await;

    // The login POST redirects to the exact registered URI carrying only
    // code (+iss/+state): no token material ever appears browser-side.
    let login = post_form(app.clone(), authorize("code", REDIRECT_URI), LOGIN_FORM).await;
    assert_eq!(login.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = redirect_location(&login);
    assert!(
        location.starts_with(&format!("{REDIRECT_URI}?")),
        "{location}"
    );
    let url = reqwest::Url::parse(&location).unwrap();
    let query: Vec<_> = url.query_pairs().into_owned().collect();
    assert!(query.iter().any(|(key, _)| key == "code"), "{location}");
    for (key, _) in &query {
        assert!(
            !["access_token", "id_token", "refresh_token"].contains(&key.as_str()),
            "{location}"
        );
    }
    assert_eq!(
        extract_query_param(&location, "state").as_deref(),
        Some("bff-state"),
        "{location}"
    );
    let code = extract_query_param(&location, "code").expect("redirect should include code");

    // Client-shape rejections in the same realm: implicit is not served and
    // the password grant does not exist.
    let implicit = get_uri(app.clone(), authorize("token", REDIRECT_URI), None).await;
    assert_eq!(implicit.status(), StatusCode::BAD_REQUEST);
    assert!(implicit.headers().get("location").is_none());
    assert!(
        json_body(implicit).await["error"]
            .as_str()
            .is_some_and(|error| error.contains("unsupported response_type"))
    );
    let password = post_form(
        app.clone(),
        &state.paths.token,
        &format!(
            "grant_type=password&client_id=bff-client&client_secret={CLIENT_SECRET}&username=par%40example.com&password=correct-password"
        ),
    )
    .await;
    assert_eq!(password.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(password).await["error"], "unsupported_grant_type");

    let exchange = |secret: Option<&str>, code: &str| {
        let mut body = format!(
            "grant_type=authorization_code&client_id=bff-client&code={}&redirect_uri={}&code_verifier={PKCE_VERIFIER}",
            urlencoding::encode(code),
            urlencoding::encode(REDIRECT_URI),
        );
        if let Some(secret) = secret {
            body.push_str(&format!("&client_secret={}", urlencoding::encode(secret)));
        }
        post_token_form(app.clone(), state.paths.token.clone(), body)
    };

    // The server-side exchange requires backend authentication; rejected
    // attempts leave the code unspent.
    for secret in [None, Some("wrong-secret")] {
        let denied = exchange(secret, &code).await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(denied).await["error"], "invalid_client");
    }

    // The confidential backend redeems the code server-side: tokens appear
    // only here, never in a browser-facing response.
    let redeemed = exchange(Some(CLIENT_SECRET), &code).await;
    assert_eq!(redeemed.status(), StatusCode::OK);
    let tokens = json_body(redeemed).await;
    for key in ["access_token", "id_token", "refresh_token"] {
        assert!(tokens[key].is_string(), "{tokens}");
    }
    let first_refresh = tokens["refresh_token"].as_str().unwrap().to_string();

    // Single consumption: the code cannot be redeemed twice.
    let replay = exchange(Some(CLIENT_SECRET), &code).await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(replay).await["error"], "invalid_grant");

    // Server-side refresh rotates; replaying the spent token then fails and
    // revokes the family, so the rotated token fails too.
    let refresh = |refresh_token: &str| {
        post_token_form(
            app.clone(),
            state.paths.token.clone(),
            format!(
                "grant_type=refresh_token&client_id=bff-client&client_secret={CLIENT_SECRET}&refresh_token={}",
                urlencoding::encode(refresh_token)
            ),
        )
    };
    let rotated = refresh(&first_refresh).await;
    assert_eq!(rotated.status(), StatusCode::OK);
    let rotated_tokens = json_body(rotated).await;
    let second_refresh = rotated_tokens["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(second_refresh, first_refresh);
    assert!(rotated_tokens["access_token"].is_string());

    let reuse = refresh(&first_refresh).await;
    assert_eq!(reuse.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(reuse).await["error"], "invalid_grant");

    let family_id = state
        .signer
        .decode_signature_only(&second_refresh)
        .unwrap()
        .claims
        .extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        state
            .repo
            .get_token_family(&family_id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    let after_revocation = refresh(&second_refresh).await;
    assert_eq!(after_revocation.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(after_revocation).await["error"], "invalid_grant");
}

#[tokio::test]
async fn mtls_qid_side_assertion_contract_round_trip_and_mismatch_reject() {
    // Qid-side RFC 8705 assertion contract for a non-browser client:
    // `tls_client_auth` against the `mtls_certificate_thumbprints` allowlist
    // issues a `cnf.x5t#S256`-bound token; introspection returns the
    // confirmation value without a certificate; UserInfo accepts the
    // matching asserted thumbprint and rejects a mismatch for the same token.
    // This hermetic Axum-oneshot test constructs the PEP-adapter assertion
    // with qid's own test signer and sends its headers directly. It proves
    // qid behavior after adapter metadata is supplied, not certificate
    // extraction at a TLS terminator or external-adapter interoperability.
    const REGISTERED_THUMBPRINT: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const OTHER_THUMBPRINT: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";

    fn adapter_auth(state: &SharedState<SqlRepository>, thumbprint: &str, label: &str) -> String {
        let now = util::now_seconds();
        let mut extra = HashMap::new();
        extra.insert(
            "x5t#S256".to_string(),
            serde_json::Value::String(thumbprint.to_string()),
        );
        state
            .signer
            .sign(&JwtClaims {
                iss: Some("https://id.example.com".to_string()),
                sub: Some("egress-main".to_string()),
                aud: Some(Audience::single("qid-pep-adapter".to_string())),
                exp: Some((now + 60) as usize),
                nbf: Some((now - 5) as usize),
                iat: Some(now as usize),
                jti: Some(format!("mtls-generic-{label}-{now}")),
                extra,
            })
            .unwrap()
    }

    let userinfo_url = format!(
        "{}{}",
        "https://id.example.com",
        qid_core::config::ServerPaths::default().userinfo
    );
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://userinfo".to_string(),
        resources: vec![userinfo_url.clone()],
        scopes: Vec::new(),
        introspection_client_ids: vec!["introspection-client".to_string()],
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: false,
        high_risk: false,
    }];
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("qid-pep-adapter".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    let (app, state) = setup_with_config(config).await;
    for (id, client_id, auth_method, secret, thumbprints) in [
        (
            "mtls-client-id",
            "mtls-client",
            "tls_client_auth",
            None::<&str>,
            vec![REGISTERED_THUMBPRINT.to_string()],
        ),
        (
            "introspection-client-id",
            "introspection-client",
            "client_secret_post",
            Some("secret"),
            Vec::<String>::new(),
        ),
    ] {
        state
            .repo
            .create_client(&Client {
                id: id.to_string(),
                client_id: client_id.to_string(),
                client_type: ClientType::Confidential,
                token_endpoint_auth_method: auth_method.to_string(),
                client_secret_hash: secret.map(qid_core::util::client_secret_hash),
                mtls_certificate_thumbprints: thumbprints,
                redirect_uris: Vec::new(),
                grant_types: vec!["client_credentials".to_string()],
                post_logout_redirect_uris: Vec::new(),
                ..test_client()
            })
            .await
            .unwrap();
    }

    let token_form = format!(
        "grant_type=client_credentials&client_id=mtls-client&scope=openid%20profile%20email&resource={}",
        urlencoding::encode(&userinfo_url)
    );
    let token_request = |auth: String, thumbprint: &str| {
        Request::builder()
            .method(Method::POST)
            .uri(state.paths.token.clone())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("x-qid-pep-adapter-authorization", format!("Bearer {auth}"))
            .header("x-qid-mtls-x5t-s256", thumbprint)
            .body(Body::from(token_form.clone()))
            .unwrap()
    };

    // Round-trip: the allowlisted thumbprint issues a `cnf`-bound token.
    let response = app
        .clone()
        .oneshot(token_request(
            adapter_auth(&state, REGISTERED_THUMBPRINT, "issue"),
            REGISTERED_THUMBPRINT,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "Bearer");
    let access_token = json["access_token"].as_str().unwrap().to_string();
    let issued = state
        .signer
        .decode_signature_only(&access_token)
        .unwrap()
        .claims;
    assert_eq!(
        issued.extra["cnf"]["x5t#S256"],
        serde_json::Value::String(REGISTERED_THUMBPRINT.to_string())
    );
    assert!(issued.extra["cnf"].get("jkt").is_none());

    // A thumbprint outside the allowlist is rejected with the current
    // client-authentication error.
    let rejected = app
        .clone()
        .oneshot(token_request(
            adapter_auth(&state, OTHER_THUMBPRINT, "issue-reject"),
            OTHER_THUMBPRINT,
        ))
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);

    // Introspection authenticates as the resource server and returns the
    // confirmation value without the token certificate.
    let introspection = post_form(
        app.clone(),
        state.paths.introspect.clone(),
        &format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(&access_token)
        ),
    )
    .await;
    assert_eq!(introspection.status(), StatusCode::OK);
    let inspected = json_body(introspection).await;
    assert_eq!(inspected["active"], true);
    assert_eq!(inspected["client_id"], "mtls-client");
    assert_eq!(
        inspected["cnf"]["x5t#S256"],
        serde_json::Value::String(REGISTERED_THUMBPRINT.to_string())
    );

    // Consumption: the same bound token at UserInfo with Bearer presentation.
    let userinfo_request = |auth: String, thumbprint: &str| {
        Request::builder()
            .method(Method::GET)
            .uri(state.paths.userinfo.clone())
            .header("Authorization", format!("Bearer {access_token}"))
            .header("x-qid-pep-adapter-authorization", format!("Bearer {auth}"))
            .header("x-qid-mtls-x5t-s256", thumbprint)
            .body(Body::empty())
            .unwrap()
    };
    let matched = app
        .clone()
        .oneshot(userinfo_request(
            adapter_auth(&state, REGISTERED_THUMBPRINT, "userinfo-match"),
            REGISTERED_THUMBPRINT,
        ))
        .await
        .unwrap();
    assert_eq!(matched.status(), StatusCode::OK);
    assert_eq!(json_body(matched).await["sub"], "service:mtls-client");

    // The same token with a mismatched asserted peer thumbprint is rejected.
    let mismatched = app
        .clone()
        .oneshot(userinfo_request(
            adapter_auth(&state, OTHER_THUMBPRINT, "userinfo-mismatch"),
            OTHER_THUMBPRINT,
        ))
        .await
        .unwrap();
    assert_eq!(mismatched.status(), StatusCode::UNAUTHORIZED);
    let denied = json_body(mismatched).await;
    assert_eq!(denied["error"], "invalid_token");
    assert!(denied.get("sub").is_none());
}
