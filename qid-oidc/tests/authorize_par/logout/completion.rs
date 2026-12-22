use super::*;

#[tokio::test]
async fn logout_redirect_with_frontchannel_renders_completion_page() {
    let (app, state) = setup().await;
    let mut client = par_client(&state).await;
    client.id = "notify-front-id".to_string();
    client.client_id = "notify-front".to_string();
    client.frontchannel_logout_uri =
        Some("https://rp.example.com/frontchannel?tenant=1".to_string());
    state.repo.create_client(&client).await.unwrap();
    create_participating_session(&state, "sid-logout-front", "notify-front").await;

    let response = post_logout(
        app,
        state.paths.logout.clone(),
        &session_cookie(&state, "test", "sid-logout-front"),
        &logout_body("notify-front"),
    )
    .await;
    // Frontchannel work exists: a completion page carries the notification,
    // not an immediate redirect.
    assert_eq!(response.status(), StatusCode::OK);
    let html = response_html(response).await;
    assert!(
        html.contains(
            "https://rp.example.com/frontchannel?tenant=1&amp;iss=https%3A%2F%2Fid.example.com"
        ),
        "existing query must be preserved before iss: {html}"
    );
    assert!(!html.contains("?tenant=1?iss="));
    assert!(!html.contains("sid-logout-front"));
    assert!(!html.contains("sid="));
    assert!(html.contains("https://app.example.com/callback"));
}

#[tokio::test]
async fn disabled_frontchannel_suppresses_iframes_but_keeps_backchannel_delivery() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oidc.logout.frontchannel = false;
    config.realms[0]
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec!["https://rp.example.com".into()];
    let (app, state) = setup_with_config(config).await;

    let redirect = "https://app.example.com/callback";
    let mut client = par_client(&state).await;
    client.id = "notify-channel-policy-id".into();
    client.client_id = "notify-channel-policy".into();
    client.post_logout_redirect_uris = vec![redirect.into()];
    client.backchannel_logout_uri = Some("https://rp.example.com/backchannel".into());
    client.frontchannel_logout_uri = Some("https://rp.example.com/frontchannel".into());
    state.repo.create_client(&client).await.unwrap();
    create_participating_session(&state, "sid-channel-policy", "notify-channel-policy").await;

    let response = post_logout(
        app,
        state.paths.logout.clone(),
        &session_cookie(&state, "test", "sid-channel-policy"),
        &logout_body("notify-channel-policy"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(response.headers()["location"], redirect);
    assert!(response.headers().contains_key("set-cookie"));
    assert!(
        state
            .repo
            .get_session("sid-channel-policy")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    let now = util::now_seconds();
    let queued = state
        .repo
        .claim_oidc_logout_deliveries(now, now + 15, 10)
        .await
        .unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].callback_uri, "https://rp.example.com/backchannel");
}

#[tokio::test]
async fn logout_does_not_reflect_unvalidated_cookie_in_frontchannel() {
    let (app, state) = setup().await;
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.id = "notify-xss-id".to_string();
    client.client_id = "notify-xss".to_string();
    client.frontchannel_logout_uri = Some("https://rp.example.com/frontchannel".to_string());
    state.repo.create_client(&client).await.unwrap();
    // No active session means the untrusted cookie is not an RP recipient.
    let response = post_logout(
        app,
        state.paths.logout.clone(),
        r#"__Host-qid="></script><script>alert(1)</script>"#,
        "client_id=notify-xss",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(
        !html.contains("</script><script>"),
        "unvalidated cookie reflected: {html}"
    );
    assert!(!html.contains("sid="));
    assert!(!html.contains("alert(1)"));
}

#[tokio::test]
async fn rp_logout_ignores_foreign_session_identity_sid_and_shared_cookie() {
    let (origin, calls, server) = spawn_capture_server().await;
    let mut config = test_helpers::test_config();
    config.realms[0]
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec![origin.clone()];
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://other.example.com".into();
    config.realms.push(other);
    let (app, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"other".into(),
            "https://other.example.com",
            None,
        )
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "other-user".into(),
            realm_id: "other".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();

    let template = par_client(&state).await;
    for realm in ["test", "other"] {
        let mut client = template.clone();
        client.id = format!("notify-{realm}-id");
        client.client_id = format!("notify-{realm}");
        client.realm_id = realm.into();
        client.frontchannel_logout_uri = Some(format!("https://{realm}.example.com/frontchannel"));
        client.backchannel_logout_uri = Some(format!("{origin}/bc"));
        state.repo.create_client(&client).await.unwrap();
    }
    create_browser_session(&state, "same-realm-sid").await;
    create_logout_participation(&state, "same-realm-sid", "notify-test", None).await;
    let same = state
        .repo
        .get_session("same-realm-sid")
        .await
        .unwrap()
        .unwrap();
    let mut foreign = same.clone();
    foreign.id = "foreign-realm-sid".into();
    foreign.realm_id = "other".into();
    foreign.user_id = "other-user".into();
    state.repo.create_session(&foreign).await.unwrap();
    let foreign_cache = cache_session(&state, &foreign);
    assert_eq!(
        state.realm("test").unwrap().browser_session.cookie_name,
        state.realm("other").unwrap().browser_session.cookie_name
    );

    // A foreign shared cookie is neither revoked nor notified.
    let response = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        &session_cookie(&state, "test", &foreign.id),
        "client_id=notify-test",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !response.headers().contains_key("set-cookie"),
        "a foreign shared cookie is preserved"
    );
    let html = response_html(response).await;
    assert!(!html.contains("sid="));
    assert!(!html.contains(&foreign.id));
    assert!(!html.contains(&foreign.user_id));
    assert!(!html.contains("https://other.example.com/frontchannel"));
    assert_eq!(
        captured_count(&calls),
        0,
        "no foreign identity may produce a backchannel token"
    );
    assert_session_unchanged(&state, &foreign).await;
    assert_eq!(
        state.session_cache_get(&foreign.id),
        Some(foreign_cache.clone())
    );
    assert!(
        !state
            .repo
            .get_session(&same.id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );

    // The same route still revokes and notifies for its own realm's session.
    let worker = qid_oidc::start_logout_delivery_worker(state.clone()).unwrap();
    cache_session(&state, &same);
    let response = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        &session_cookie(&state, "test", &same.id),
        "client_id=notify-test",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let html = response_html(response).await;
    assert!(html.contains("https://test.example.com/frontchannel?iss="));
    assert!(!html.contains("same-realm-sid"));
    assert!(!html.contains("sid="));
    assert!(!html.contains("https://other.example.com/frontchannel"));
    wait_for_callback_count(1, || captured_count(&calls)).await;
    let notification = { calls.lock().unwrap()[0].1.clone() };
    let token = urlencoding::decode(notification.strip_prefix("logout_token=").unwrap()).unwrap();
    let claims = state.signer.decode_signature_only(&token).unwrap().claims;
    assert_eq!(claims.sub.as_deref(), Some("par-user"));
    assert!(!claims.extra.contains_key("sid"));
    assert_eq!(claims.aud, Some(Audience::single("notify-test")));
    assert!(
        state
            .repo
            .get_session(&same.id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert_eq!(state.session_cache_get(&same.id), None);
    assert_eq!(
        state.session_cache_get(&foreign.id),
        Some(foreign_cache.clone())
    );
    assert_session_unchanged(&state, &foreign).await;
    worker
        .shutdown_until(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await;

    // Backchannel logout is scoped to the token's issuer realm.
    let sign_sid = |sid: &str| {
        let now = util::now_seconds();
        state
            .signer
            .sign(&JwtClaims {
                iss: Some(state.realm("test").unwrap().issuer.clone()),
                sub: None,
                aud: Some(Audience::single("notify-test")),
                exp: Some((now + 300) as usize),
                nbf: None,
                iat: Some(now as usize),
                jti: Some(format!("logout-{sid}")),
                extra: HashMap::from([
                    ("sid".to_string(), serde_json::json!(sid)),
                    (
                        "events".to_string(),
                        serde_json::json!({"http://schemas.openid.net/event/backchannel-logout": {}}),
                    ),
                ]),
            })
            .unwrap()
    };
    let foreign_token = sign_sid(&foreign.id);
    let response = post_form(
        app.clone(),
        state.paths.backchannel_logout.clone(),
        &format!("logout_token={}", urlencoding::encode(&foreign_token)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_session_unchanged(&state, &foreign).await;
    assert_eq!(state.session_cache_get(&foreign.id), Some(foreign_cache));

    let mut same_backchannel = same.clone();
    same_backchannel.id = "same-realm-backchannel-sid".into();
    state.repo.create_session(&same_backchannel).await.unwrap();
    cache_session(&state, &same_backchannel);
    let same_token = sign_sid(&same_backchannel.id);
    let response = post_form(
        app,
        state.paths.backchannel_logout.clone(),
        &format!("logout_token={}", urlencoding::encode(&same_token)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        state
            .repo
            .get_session(&same_backchannel.id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert_eq!(state.session_cache_get(&same_backchannel.id), None);
    server.abort();
}

#[tokio::test]
async fn logout_denies_destination_without_breaking_completion() {
    use std::time::Duration;

    let (origin, calls, server) = spawn_capture_server().await;
    let mut config = test_helpers::test_config();
    // Neither another purpose nor another realm may authorize logout in test.
    config.realms[0]
        .client_callback_destinations
        .ciba_notification
        .allowed_origins = vec![origin.clone()];
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://other.example.com".into();
    other
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec![origin.clone()];
    config.realms.push(other);
    let (app, state) = setup_with_config(config).await;
    let mut client = par_client(&state).await;
    client.backchannel_logout_uri = Some(format!("{origin}/logout"));
    state.repo.update_client(&client).await.unwrap();
    create_participating_session(&state, "sid-denied-callback", "par-client").await;
    let held_callback_slots = state
        .callback_delivery_slots
        .clone()
        .acquire_many_owned(state.delivery_capacity_per_pool as u32)
        .await
        .unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        post_logout(
            app,
            state.paths.logout.clone(),
            &session_cookie(&state, "test", "sid-denied-callback"),
            &logout_body("par-client"),
        ),
    )
    .await
    .expect("denied destinations must not wait for callback admission");
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        response.headers().get("location").unwrap(),
        "https://app.example.com/callback"
    );
    assert!(response.headers().contains_key("set-cookie"));
    assert!(
        state
            .repo
            .get_session("sid-denied-callback")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert_eq!(state.session_cache_get("sid-denied-callback"), None);
    assert_eq!(captured_count(&calls), 0);
    drop(held_callback_slots);
    server.abort();
}

#[tokio::test]
async fn logout_capacity_overflow_revokes_locally_and_warns_without_queuing_callbacks() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec!["https://rp.example.com".into()];
    config.realms[0]
        .protocols
        .oidc
        .logout
        .max_pending_deliveries = 1;
    let (app, state) = setup_with_config(config).await;

    let redirect = "https://app.example.com/callback?x=1&y=2";
    let mut client = par_client(&state).await;
    client.id = "notify-capacity-id".into();
    client.client_id = "notify-capacity".into();
    client.post_logout_redirect_uris = vec![redirect.into()];
    client.backchannel_logout_uri = Some("https://rp.example.com/backchannel".into());
    client.frontchannel_logout_uri = Some("https://rp.example.com/frontchannel".into());
    state.repo.create_client(&client).await.unwrap();

    // Fill the single pending-delivery slot with a real logout.
    create_participating_session(&state, "sid-logout-filler", "notify-capacity").await;
    let filler = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        &session_cookie(&state, "test", "sid-logout-filler"),
        &format!(
            "client_id=notify-capacity&post_logout_redirect_uri={}",
            urlencoding::encode(redirect)
        ),
    )
    .await;
    assert_eq!(filler.status(), StatusCode::OK);

    create_participating_session(&state, "sid-logout-capacity", "notify-capacity").await;
    state
        .session_cache_put("sid-logout-capacity".into(), b"cached-session".to_vec(), 60)
        .unwrap();
    let response = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        &session_cookie(&state, "test", "sid-logout-capacity"),
        &format!(
            "client_id=notify-capacity&post_logout_redirect_uri={}",
            urlencoding::encode(redirect)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key("location"));
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(
        response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let html = response_html(response).await;
    assert!(html.contains("local qid logout completed"));
    assert!(html.contains("back-channel callback batch was not queued"));
    assert!(html.contains(r#"<iframe src="https://rp.example.com/frontchannel?iss="#));
    assert!(
        html.contains(r#"<a href="https://app.example.com/callback?x=1&amp;y=2">Continue</a>"#)
    );
    assert!(!html.contains("http-equiv=\"refresh\""));
    assert!(state.session_cache_get("sid-logout-capacity").is_none());
    assert!(
        state
            .repo
            .get_session("sid-logout-capacity")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    let now = util::now_seconds();
    let queued = state
        .repo
        .claim_oidc_logout_deliveries(now, now + 15, 10)
        .await
        .unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].session_id, "sid-logout-filler");

    // Without a redirect URI the warning page offers no Continue link.
    create_participating_session(&state, "sid-logout-capacity-noredirect", "notify-capacity").await;
    let response = post_logout(
        app,
        state.paths.logout.clone(),
        &session_cookie(&state, "test", "sid-logout-capacity-noredirect"),
        "client_id=notify-capacity",
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let html = response_html(response).await;
    assert!(html.contains("local qid logout completed"));
    assert!(html.contains(r#"<iframe src="https://rp.example.com/frontchannel?iss="#));
    assert!(!html.contains("Continue"));
}
