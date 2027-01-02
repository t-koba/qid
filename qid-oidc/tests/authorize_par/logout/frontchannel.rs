use super::*;

#[tokio::test]
async fn logout_notifies_only_participating_pairwise_client_with_issued_subject() {
    let (origin, calls, server) = spawn_capture_server().await;
    let (app, state) = setup_with_logout_origins(vec![origin.clone()]).await;

    let mut participant = par_client(&state).await;
    participant.id = "pairwise-registration".into();
    participant.client_id = "pairwise-client".into();
    participant.subject_type = Some("pairwise".into());
    participant.backchannel_logout_uri = Some(format!("{origin}/bc/participating"));
    participant.frontchannel_logout_uri = Some("https://rp.example.com/participating".into());
    state.repo.create_client(&participant).await.unwrap();

    let mut nonparticipant = participant.clone();
    nonparticipant.id = "nonparticipant-registration".into();
    nonparticipant.client_id = "nonparticipant-client".into();
    nonparticipant.backchannel_logout_uri = Some(format!("{origin}/bc/nonparticipant"));
    nonparticipant.frontchannel_logout_uri = Some("https://rp.example.com/nonparticipant".into());
    state.repo.create_client(&nonparticipant).await.unwrap();

    let session_id = "logout-pairwise-session";
    create_browser_session(&state, session_id).await;
    create_logout_participation(
        &state,
        session_id,
        "pairwise-client",
        Some("pairwise-issued-subject"),
    )
    .await;
    let worker = qid_oidc::start_logout_delivery_worker(state.clone()).unwrap();
    let response = post_logout_confirmed(
        app,
        state.paths.logout.clone(),
        &session_cookie(&state, "test", session_id),
        "client_id=pairwise-client",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = response_html(response).await;
    assert!(html.contains("https://rp.example.com/participating?iss="));
    assert!(!html.contains("https://rp.example.com/nonparticipant"));
    assert!(!html.contains(session_id));
    assert!(!html.contains("sid="));

    wait_for_callback_count(1, || captured_count(&calls)).await;
    worker
        .shutdown_until(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await;
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "/bc/participating");
    let token = urlencoding::decode(
        calls[0]
            .1
            .strip_prefix("logout_token=")
            .expect("callback contains a logout token"),
    )
    .unwrap();
    let token_data = state.signer.decode_signature_only(&token).unwrap();
    assert_eq!(token_data.header.typ.as_deref(), Some("logout+jwt"));
    let claims = token_data.claims;
    assert_eq!(claims.sub.as_deref(), Some("pairwise-issued-subject"));
    assert_ne!(claims.sub.as_deref(), Some("par-user"));
    assert_eq!(claims.aud, Some(Audience::single("pairwise-client")));
    assert!(!claims.extra.contains_key("sid"));
    server.abort();
}

#[tokio::test]
async fn logout_get_redirects_with_hint_audience_and_encoded_state() {
    let (app, state) = setup().await;
    let sid = "logout-get";
    create_browser_session(&state, sid).await;
    let cookie = session_cookie(&state, "test", sid);
    let hint = signed_logout_hint(
        &state,
        Audience::single("par-client"),
        util::now_seconds() as usize + 300,
        Some(sid),
    );
    let response = get_uri(app, format!("{}?id_token_hint={hint}&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&state=a%26b%2Bc", state.paths.logout), Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        redirect_location(&response),
        "https://app.example.com/callback?state=a%26b%2Bc"
    );
    assert!(state.repo.get_session(sid).await.unwrap().unwrap().revoked);
}

#[tokio::test]
async fn logout_post_hint_without_sid_requires_signed_confirmation() {
    let (app, state) = setup().await;
    let sid = "logout-hint-no-sid";
    create_browser_session(&state, sid).await;
    let cookie = session_cookie(&state, "test", sid);
    let ambiguous_hint = signed_logout_hint(
        &state,
        Audience::Multiple(vec!["par-client".into(), "other-client".into()]),
        util::now_seconds() as usize + 300,
        None,
    );
    let response = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        &cookie,
        &format!("id_token_hint={ambiguous_hint}"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);

    let hint = signed_logout_hint(
        &state,
        Audience::single("par-client"),
        util::now_seconds() as usize + 300,
        None,
    );

    let response = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        &cookie,
        &format!(
            "id_token_hint={hint}&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback"
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let token = confirmation_token(&response_html(response).await);
    assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);

    let response = post_logout(
        app,
        state.paths.logout.clone(),
        &cookie,
        &format!("confirm_token={token}"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        redirect_location(&response),
        "https://app.example.com/callback"
    );
    assert!(state.repo.get_session(sid).await.unwrap().unwrap().revoked);
}

#[tokio::test]
async fn logout_get_rejects_hint_for_another_session() {
    let (app, state) = setup().await;
    let sid = "logout-hint-current";
    create_browser_session(&state, sid).await;
    let cookie = session_cookie(&state, "test", sid);
    let hint = signed_logout_hint(
        &state,
        Audience::single("par-client"),
        util::now_seconds() as usize + 300,
        Some("logout-hint-other"),
    );

    let response = get_uri(
        app,
        format!("{}?id_token_hint={hint}", state.paths.logout),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);
}

#[tokio::test]
async fn logout_accepts_expired_hint_only_for_the_current_session() {
    let (app, state) = setup().await;
    let sid = "logout-hint-expired";
    create_browser_session(&state, sid).await;
    let cookie = session_cookie(&state, "test", sid);
    let expired_at = util::now_seconds() as usize - 120;
    let unbound = signed_logout_hint(&state, Audience::single("par-client"), expired_at, None);
    let response = get_uri(
        app.clone(),
        format!("{}?id_token_hint={unbound}", state.paths.logout),
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let response = get_uri(
        app.clone(),
        format!("{}?id_token_hint={unbound}", state.paths.logout),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);

    let matching = signed_logout_hint(
        &state,
        Audience::single("par-client"),
        expired_at,
        Some(sid),
    );
    let response = get_uri(
        app,
        format!(
            "{}?id_token_hint={matching}&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
            state.paths.logout
        ),
        Some(&cookie),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        redirect_location(&response),
        "https://app.example.com/callback"
    );
    assert!(state.repo.get_session(sid).await.unwrap().unwrap().revoked);
}

#[tokio::test]
async fn logout_redirect_uri_must_be_registered() {
    let (app, state) = setup().await;
    let registered = post_form(app.clone(), &state.paths.logout, &logout_body("par-client")).await;
    assert_eq!(registered.status(), StatusCode::OK);
    let token = confirmation_token(&response_html(registered).await);
    let registered = post_form(
        app.clone(),
        &state.paths.logout,
        &format!("confirm_token={token}"),
    )
    .await;
    assert_eq!(registered.status(), StatusCode::FOUND);
    assert_eq!(
        registered.headers().get("location").unwrap(),
        "https://app.example.com/callback"
    );

    let unregistered = post_form(
        app.clone(),
        &state.paths.logout,
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fevil.example.com%2Fcallback",
    )
    .await;
    assert_eq!(unregistered.status(), StatusCode::OK);
    let token = confirmation_token(&response_html(unregistered).await);
    let unregistered = post_form(app, &state.paths.logout, &format!("confirm_token={token}")).await;
    assert_eq!(unregistered.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn logout_post_without_hint_requires_signed_confirmation() {
    let (app, state) = setup().await;
    let path = state.paths.logout.clone();
    let sid = "logout-post-confirm";
    create_browser_session(&state, sid).await;
    let cookie = session_cookie(&state, "test", sid);

    let response = post_logout(
        app.clone(),
        path.clone(),
        &cookie,
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let token = confirmation_token(&response_html(response).await);
    assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);

    let response = post_logout(app, path, &cookie, &format!("confirm_token={token}")).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        redirect_location(&response),
        "https://app.example.com/callback"
    );
    assert!(state.repo.get_session(sid).await.unwrap().unwrap().revoked);
}

#[tokio::test]
async fn logout_get_without_hint_requires_signed_confirmation() {
    let (origin, captured, callback_server) = spawn_capture_server().await;
    let (app, state) = setup_with_logout_origins(vec![origin.clone()]).await;
    let mut notify_client = par_client(&state).await;
    notify_client.id = "notify-get-id".to_string();
    notify_client.client_id = "notify-get".to_string();
    notify_client.backchannel_logout_uri = Some(format!("{origin}/bc/notify-get"));
    state.repo.create_client(&notify_client).await.unwrap();
    let worker = qid_oidc::start_logout_delivery_worker(state.clone()).unwrap();

    let path = state.paths.logout.clone();

    // Duplicate query parameters are rejected at extraction, before the hint
    // guard runs, and leave the session untouched.
    let sid = "logout-get-dup";
    create_participating_session(&state, sid, "notify-get").await;
    let cookie = session_cookie(&state, "test", sid);
    assert_eq!(
        get_uri(
            app.clone(),
            format!("{path}?client_id=par-client&client_id=par-client"),
            Some(&cookie),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);

    // A logout without a client or hint cannot determine a realm.
    assert_eq!(
        get_uri(app.clone(), path.clone(), Some(&cookie))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get_uri(
            app.clone(),
            format!("{path}?client_id=unknown"),
            Some(&cookie)
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );

    let mut token = String::new();
    let mut last_page = String::new();
    for params in [
        "",
        "&post_logout_redirect_uri=bogus",
        "&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&state=a%26b",
    ] {
        let response = get_uri(
            app.clone(),
            format!("{path}?client_id=par-client{params}"),
            Some(&cookie),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        let page = response_html(response).await;
        assert!(page.contains(&format!(r#"<form method="POST" action="{path}">"#)));
        token = confirmation_token(&page);
        last_page = page;
        assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);
        assert_eq!(captured_count(&captured), 0);
    }

    let typ = "qid-logout-confirmation+jwt";
    let data = state.signer.decode_signature_only(&token).unwrap();
    assert_eq!(data.header.typ.as_deref(), Some(typ));
    let mut claims = data.claims;
    assert_eq!(claims.exp.unwrap(), claims.iat.unwrap() + 300);
    assert_eq!(
        claims.extra["session_id_hash"],
        util::sha256_base64url(sid.as_bytes())
    );
    assert!(!claims.extra.contains_key("session_id"));
    // Only the hash is bound: neither the page nor the token may carry the raw
    // session credential.
    assert!(
        !last_page.contains(sid),
        "confirmation page must not leak the raw session id"
    );
    assert!(
        !serde_json::to_string(&claims.extra).unwrap().contains(sid),
        "confirmation token must not carry the raw session id"
    );

    // The confirmation is bound to the session that requested it.
    let other = "logout-get-other";
    create_browser_session(&state, other).await;
    let response = post_logout(
        app.clone(),
        path.clone(),
        &session_cookie(&state, "test", other),
        &format!("confirm_token={token}"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        !state
            .repo
            .get_session(other)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert_eq!(captured_count(&captured), 0);

    let mut changed = claims.clone();
    changed.extra.insert(
        "session_id_hash".into(),
        util::sha256_base64url(other.as_bytes()).into(),
    );
    let wrong_session = state.signer.sign_with_typ(&changed, typ).unwrap();
    let mut forged = token.clone();
    let signature = forged.rfind('.').unwrap() + 1;
    forged.replace_range(signature.., "AAAA");
    let wrong_type = state.signer.sign(&claims).unwrap();
    let mut foreign = claims.clone();
    foreign.iss = Some("https://other.example".into());
    let wrong_issuer = state.signer.sign_with_typ(&foreign, typ).unwrap();
    claims.exp = Some(util::now_seconds() as usize - 1);
    let expired = state.signer.sign_with_typ(&claims, typ).unwrap();
    for invalid in [
        forged,
        expired,
        wrong_type,
        wrong_issuer,
        wrong_session,
        "malformed".into(),
    ] {
        let response = post_logout(
            app.clone(),
            path.clone(),
            &cookie,
            &format!("confirm_token={invalid}&client_id=par-client"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);
        assert_eq!(captured_count(&captured), 0);
    }

    // Confirming resumes the original GET flow with its signed round trip only.
    let response = post_logout(
        app.clone(),
        path.clone(),
        &cookie,
        &format!(
            "confirm_token={token}&client_id=unknown&post_logout_redirect_uri=bogus&state=changed"
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        redirect_location(&response),
        "https://app.example.com/callback?state=a%26b"
    );
    assert!(state.repo.get_session(sid).await.unwrap().unwrap().revoked);
    wait_for_callback_count(1, || captured_count(&captured)).await;

    let replay = post_logout(
        app.clone(),
        path.clone(),
        &cookie,
        &format!("confirm_token={token}"),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(captured_count(&captured), 1);
    worker
        .shutdown_until(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await;
    callback_server.abort();

    // A direct POST without a hint also waits for signed confirmation before
    // revoking the browser session, even when its requested redirect is invalid.
    let sid = "logout-post-still-requires-confirmation";
    create_browser_session(&state, sid).await;
    let cookie = session_cookie(&state, "test", sid);
    let response = post_logout(
        app.clone(),
        path.clone(),
        &cookie,
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback%2F",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let token = confirmation_token(&response_html(response).await);
    assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);
    let response = post_logout(app, path, &cookie, &format!("confirm_token={token}")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(state.repo.get_session(sid).await.unwrap().unwrap().revoked);
}

#[tokio::test]
async fn logout_completes_while_callbacks_wait_for_capacity() {
    use std::time::Duration;
    use tokio::sync::{mpsc, oneshot};

    let (started, mut requests) =
        mpsc::unbounded_channel::<(String, String, oneshot::Sender<()>)>();
    let receiver = Router::new().route(
        "/bc/:client",
        axum::routing::post({
            let started = started.clone();
            move |axum::extract::Path(client): axum::extract::Path<String>, body: String| {
                let started = started.clone();
                async move {
                    let (release, wait) = oneshot::channel();
                    let _ = started.send((client, body, release));
                    let _ = wait.await;
                    StatusCode::NO_CONTENT
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, receiver).await.unwrap() });

    let mut config = test_helpers::test_config();
    config.realms[0]
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec![origin.clone()];
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 2,
    });
    let (app, state) = setup_with_config(config).await;
    for client_id in ["notify-client", "notify-other", "notify-third"] {
        let mut client = par_client(&state).await;
        client.id = format!("{client_id}-id");
        client.client_id = client_id.to_string();
        client.backchannel_logout_uri = Some(format!("{origin}/bc/{client_id}"));
        state.repo.create_client(&client).await.unwrap();
    }
    create_browser_session(&state, "sid-logout-notify").await;
    for client_id in ["notify-client", "notify-other", "notify-third"] {
        create_logout_participation(&state, "sid-logout-notify", client_id, None).await;
    }

    // Saturate every callback slot: local logout must still complete.
    let held_slots = state
        .callback_delivery_slots
        .clone()
        .acquire_many_owned(state.delivery_capacity_per_pool as u32)
        .await
        .unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        post_logout_confirmed(
            app,
            state.paths.logout.clone(),
            &session_cookie(&state, "test", "sid-logout-notify"),
            &logout_body("notify-client"),
        ),
    )
    .await
    .expect("local logout must complete while callback slots are saturated");
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(response.headers().contains_key("set-cookie"));
    assert!(
        state
            .repo
            .get_session("sid-logout-notify")
            .await
            .unwrap()
            .unwrap()
            .revoked,
        "callback contention must not delay local session revocation"
    );
    let worker = qid_oidc::start_logout_delivery_worker(state.clone()).unwrap();
    drop(held_slots);

    // Two callbacks run at once; the third waits for a released slot.
    let mut seen = std::collections::BTreeSet::new();
    let mut calls = Vec::new();
    let mut releases = Vec::new();
    for _ in 0..2 {
        let (client_id, body, release) =
            tokio::time::timeout(Duration::from_secs(2), requests.recv())
                .await
                .expect("two callback requests should start")
                .expect("callback server should remain open");
        seen.insert(client_id.clone());
        calls.push((client_id, body));
        releases.push(release);
    }
    assert_eq!(seen.len(), 2, "distinct callbacks should run concurrently");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), requests.recv())
            .await
            .is_err(),
        "fanout exceeded its two-send budget"
    );
    for release in releases {
        let _ = release.send(());
    }
    while seen.len() < 3 {
        let (client_id, body, release) =
            tokio::time::timeout(Duration::from_secs(2), requests.recv())
                .await
                .expect("remaining callbacks should start after a slot is released")
                .expect("callback server should remain open");
        seen.insert(client_id.clone());
        calls.push((client_id, body));
        let _ = release.send(());
    }
    assert_eq!(calls.len(), 3);
    assert_eq!(
        seen,
        std::collections::BTreeSet::from([
            "notify-client".to_string(),
            "notify-other".to_string(),
            "notify-third".to_string(),
        ])
    );
    assert!(calls.iter().all(|(_, body)| body.contains("logout_token=")));

    worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(5))
        .await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn logout_retries_transient_callback_with_the_same_token_id() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let attempts = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
    let callback_attempts = attempts.clone();
    let callback_bodies = bodies.clone();
    let callback_app = Router::new().route(
        "/logout",
        axum::routing::post(move |body: String| {
            let attempt = callback_attempts.fetch_add(1, Ordering::SeqCst);
            callback_bodies.lock().unwrap().push(body);
            async move {
                if attempt == 0 {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::NO_CONTENT
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, callback_app).await.unwrap() });
    let (app, state) = setup_with_logout_origins(vec![origin.clone()]).await;
    let mut registered = par_client(&state).await;
    registered.backchannel_logout_uri = Some(format!("{origin}/logout"));
    state.repo.update_client(&registered).await.unwrap();
    create_participating_session(&state, "sid-logout-retry", "par-client").await;
    let worker = qid_oidc::start_logout_delivery_worker(state.clone()).unwrap();

    let response = post_logout_confirmed(
        app,
        state.paths.logout.clone(),
        &session_cookie(&state, "test", "sid-logout-retry"),
        &logout_body("par-client"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    wait_for_callback_count(2, || bodies.lock().unwrap().len()).await;
    worker
        .shutdown_until(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await;

    let bodies = bodies.lock().unwrap();
    let jtis = bodies
        .iter()
        .map(|body| {
            state
                .signer
                .decode_signature_only(body.strip_prefix("logout_token=").unwrap())
                .unwrap()
                .claims
                .jti
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(jtis.len(), 2);
    assert_eq!(jtis[0], jtis[1]);
    server.abort();
}

#[tokio::test]
async fn logout_backchannel_does_not_follow_redirect() {
    let target_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let target_capture = target_requests.clone();
    let target_app = Router::new().fallback(move || async move {
        target_capture.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        StatusCode::OK
    });
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_origin = format!("http://{}", target.local_addr().unwrap());
    let target_uri = format!("{target_origin}/target");
    let target_task = tokio::spawn(async move { axum::serve(target, target_app).await.unwrap() });

    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = captured.clone();
    let redirect_app = Router::new().route(
        "/logout",
        axum::routing::post(move |body: String| async move {
            capture.lock().unwrap().push(body);
            (StatusCode::TEMPORARY_REDIRECT, [("location", target_uri)])
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (app, state) = setup_with_logout_origins(vec![origin.clone(), target_origin]).await;
    let redirect_task =
        tokio::spawn(async move { axum::serve(listener, redirect_app).await.unwrap() });
    let mut client = par_client(&state).await;
    client.backchannel_logout_uri = Some(format!("{origin}/logout"));
    state.repo.update_client(&client).await.unwrap();
    create_participating_session(&state, "sid-logout-redirect", "par-client").await;
    let worker = qid_oidc::start_logout_delivery_worker(state.clone()).unwrap();

    let response = post_logout_confirmed(
        app,
        state.paths.logout.clone(),
        &session_cookie(&state, "test", "sid-logout-redirect"),
        &logout_body("par-client"),
    )
    .await;
    // Logout still completes when backchannel delivery fails (including 3xx).
    assert_eq!(response.status(), StatusCode::FOUND);
    wait_for_callback_count(1, || captured.lock().unwrap().len()).await;
    assert!(captured.lock().unwrap()[0].contains("logout_token="));
    assert_eq!(target_requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    worker
        .shutdown_until(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await;
    redirect_task.abort();
    target_task.abort();
}
