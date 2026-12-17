use super::*;

async fn wait_for_callback_count(expected: usize, count: impl Fn() -> usize) {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while count() < expected {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("background callback delivery should complete");
}

async fn create_logout_participation(
    state: &Arc<SharedState<SqlRepository>>,
    session_id: &str,
    client_id: &str,
    pairwise_subject: Option<&str>,
) {
    let session = state
        .repo
        .get_session(session_id)
        .await
        .unwrap()
        .expect("logout test session exists");
    let client = state
        .repo
        .get_client_by_client_id(&session.realm_id.clone().into(), client_id)
        .await
        .unwrap()
        .expect("logout test client exists");
    let issued_at = util::now_seconds();
    state
        .repo
        .create_token_family(&TokenFamily {
            userinfo_verified_claims: None,
            id: format!("logout-family-{session_id}-{}", client.id),
            user_id: session.user_id,
            client_id: client.client_id,
            client_registration_id: Some(client.id),
            realm_id: session.realm_id,
            current_refresh_hash: format!("logout-refresh-{session_id}-{client_id}"),
            scopes: vec!["openid".into()],
            auth_time: Some(session.auth_time),
            acr: session.acr,
            amr: session.amr,
            audience: vec![client_id.into()],
            resource: Vec::new(),
            authorization_details: None,
            sender_constraint: None,
            issued_at,
            refresh_expires_at: Some(issued_at + 3_600),
            session_id: Some(session_id.into()),
            pairwise_subject: pairwise_subject.map(str::to_owned),
            revoked: false,
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn frontchannel_logout_page_escapes_reflected_sid() {
    let (app, state) = setup().await;
    let uri = format!(
        "{}?iss={}&sid={}",
        state.paths.frontchannel_logout,
        urlencoding::encode("https://id.example.com"),
        urlencoding::encode(r#""}></script><script>alert(1)</script>"#),
    );
    let response = get_uri(app, uri, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        !html.contains("</script><script>"),
        "raw sid reflected: {html}"
    );
    assert!(html.contains("&quot;"));
}

#[tokio::test]
async fn logout_notifies_only_participating_pairwise_client_with_issued_subject() {
    let captured = Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let capture = captured.clone();
    let callback_app = Router::new().route(
        "/bc/:client",
        axum::routing::post(
            move |axum::extract::Path(client): axum::extract::Path<String>, body: String| {
                capture.lock().unwrap().push((client, body));
                async { StatusCode::NO_CONTENT }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, callback_app).await.unwrap() });
    let (app, state) = setup_with_logout_origins(vec![origin.clone()]).await;

    let mut participant = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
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
    let response = post_logout(
        app,
        state.paths.logout.clone(),
        &format!("__Host-qid={session_id}"),
        "client_id=pairwise-client",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("https://rp.example.com/participating?iss="));
    assert!(!html.contains("https://rp.example.com/nonparticipant"));
    assert!(!html.contains(session_id));
    assert!(!html.contains("sid="));

    wait_for_callback_count(1, || captured.lock().unwrap().len()).await;
    worker
        .shutdown_until(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await;
    let captured = captured.lock().unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].0, "participating");
    let token = urlencoding::decode(
        captured[0]
            .1
            .strip_prefix("logout_token=")
            .expect("callback contains a logout token"),
    )
    .unwrap();
    let claims = state.signer.decode_signature_only(&token).unwrap().claims;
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
    let realm = state.realm("test").unwrap();
    let cookie = format!("{}={sid}", realm.browser_session.cookie_name);
    let now = util::now_seconds() as usize;
    let hint = state
        .signer
        .sign(&JwtClaims {
            iss: Some(realm.issuer.clone()),
            sub: Some("par-user".into()),
            aud: Some(Audience::single("par-client")),
            exp: Some(now + 300),
            iat: Some(now),
            nbf: None,
            jti: None,
            extra: HashMap::from([("sid".into(), serde_json::json!(sid))]),
        })
        .unwrap();
    let response = get_uri(app, format!("{}?id_token_hint={hint}&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&state=a%26b%2Bc", state.paths.logout), Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        redirect_location(&response),
        "https://app.example.com/callback?state=a%26b%2Bc"
    );
    assert!(state.repo.get_session(sid).await.unwrap().unwrap().revoked);
}

#[tokio::test]
async fn logout_get_without_hint_requires_signed_confirmation() {
    let captured: Arc<std::sync::Mutex<Vec<(String, String)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture_state = captured.clone();
    let capture_app = Router::new().route(
        "/bc/:client",
        axum::routing::post(
            |axum::extract::Path(client): axum::extract::Path<String>, body: String| async move {
                capture_state.lock().unwrap().push((client, body));
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (app, state) = setup_with_logout_origins(vec![format!("http://127.0.0.1:{port}")]).await;
    let callback_server = tokio::spawn(async move {
        axum::serve(listener, capture_app).await.unwrap();
    });
    let mut notify_client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    notify_client.id = "notify-get-id".to_string();
    notify_client.client_id = "notify-get".to_string();
    notify_client.backchannel_logout_uri = Some(format!("http://127.0.0.1:{port}/bc/notify-get"));
    state.repo.create_client(&notify_client).await.unwrap();
    let worker = qid_oidc::start_logout_delivery_worker(state.clone()).unwrap();

    let path = state.paths.logout.clone();
    let cookie_name = state
        .realm("test")
        .unwrap()
        .browser_session
        .cookie_name
        .clone();

    // Duplicate query parameters are still rejected at extraction, before the
    // hint guard runs, and leave the session untouched.
    let sid = "logout-get-dup";
    create_browser_session(&state, sid).await;
    create_logout_participation(&state, sid, "notify-get", None).await;
    let cookie = format!("{cookie_name}={sid}");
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

    let post_empty = post_form(app.clone(), &path, "").await;
    assert_eq!(post_empty.status(), StatusCode::BAD_REQUEST);
    let empty = get_uri(app.clone(), path.clone(), Some(&cookie)).await;
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(empty).await, json_body(post_empty).await);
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
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let page = std::str::from_utf8(&body).unwrap();
        assert!(page.contains(&format!(r#"<form method="POST" action="{path}">"#)));
        token = page
            .split_once(r#"name="confirm_token" value=""#)
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0
            .to_owned();
        last_page = page.to_owned();
        assert!(!state.repo.get_session(sid).await.unwrap().unwrap().revoked);
        assert!(captured.lock().unwrap().is_empty());
    }
    let typ = "qid-logout-confirmation+jwt";
    let data = state.signer.decode_signature_only(&token).unwrap();
    assert_eq!(data.header.typ.as_deref(), Some(typ));
    let mut claims = data.claims;
    assert_eq!(claims.exp.unwrap(), claims.iat.unwrap() + 300);
    let expected_hash = util::sha256_base64url(sid.as_bytes());
    assert_eq!(claims.extra["session_id_hash"], expected_hash);
    assert!(!claims.extra.contains_key("session_id"));
    // The raw session credential must appear neither in the rendered page
    // nor in the decoded token payload; only its hash is bound.
    assert!(
        !last_page.contains(sid),
        "confirmation page must not leak the raw session id"
    );
    assert!(
        !last_page.contains(&cookie),
        "confirmation page must not leak the cookie value"
    );
    let payload = serde_json::to_string(&claims.extra).unwrap();
    assert!(
        !payload.contains(sid),
        "confirmation token must not carry the raw session id"
    );
    let other = "logout-get-other";
    create_browser_session(&state, other).await;
    let response = post_logout(
        app.clone(),
        path.clone(),
        &format!("{cookie_name}={other}"),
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
    assert!(captured.lock().unwrap().is_empty());

    let mut changed = claims.clone();
    changed.extra.insert(
        "session_id_hash".into(),
        util::sha256_base64url(other.as_bytes()).into(),
    );
    let wrong_session = state.signer.sign_with_typ(&changed, typ).unwrap();
    let mut forged = token.clone();
    let start = forged.rfind('.').unwrap() + 1;
    forged.replace_range(
        start..start + 1,
        if token[start..].starts_with('A') {
            "B"
        } else {
            "A"
        },
    );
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
        assert!(captured.lock().unwrap().is_empty());
    }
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
    wait_for_callback_count(1, || captured.lock().unwrap().len()).await;
    assert_eq!(captured.lock().unwrap().len(), 1);

    let replay = post_logout(
        app.clone(),
        path.clone(),
        &cookie,
        &format!("confirm_token={token}"),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(captured.lock().unwrap().len(), 1);
    worker
        .shutdown_until(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await;
    callback_server.abort();

    // POST behaviour is unchanged: with client_id it still terminates the
    // browser session before checking the redirect URI.
    let sid = "logout-post-still-revokes";
    create_browser_session(&state, sid).await;
    let cookie = format!("{cookie_name}={sid}");
    let response = post_logout(
        app,
        path,
        &cookie,
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback%2F",
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(state.repo.get_session(sid).await.unwrap().unwrap().revoked);
}

#[tokio::test]
async fn logout_redirect_requires_registered_client_uri() {
    let (app, state) = setup().await;
    let body =
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback";
    let response = post_form(app, &state.paths.logout, body).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        response.headers().get("location").unwrap(),
        "https://app.example.com/callback"
    );
}

#[tokio::test]
async fn logout_completes_while_callbacks_wait_for_capacity() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::{mpsc, oneshot};

    let (started, mut requests) =
        mpsc::unbounded_channel::<(String, String, oneshot::Sender<()>)>();
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let receiver = Router::new().route(
        "/bc/:client",
        axum::routing::post({
            let active = active.clone();
            let max_active = max_active.clone();
            move |axum::extract::Path(client): axum::extract::Path<String>, body: String| {
                let active = active.clone();
                let max_active = max_active.clone();
                let started = started.clone();
                async move {
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_active.fetch_max(current, Ordering::SeqCst);
                    let (release, wait) = oneshot::channel();
                    let _ = started.send((client, body, release));
                    let _ = wait.await;
                    active.fetch_sub(1, Ordering::SeqCst);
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
    config.realms[0]
        .protocols
        .oidc
        .authorization_code
        .request_object_signing_alg_values
        .push("HS256".to_string());
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 2,
    });
    let (app, state) = setup_with_config(config).await;
    for client_id in ["notify-client", "notify-other", "notify-third"] {
        let mut client = state
            .repo
            .get_client_by_client_id(&"test".into(), "par-client")
            .await
            .unwrap()
            .unwrap();
        client.id = format!("{client_id}-id");
        client.client_id = client_id.to_string();
        client.backchannel_logout_uri = Some(format!("{origin}/bc/{client_id}"));
        state.repo.create_client(&client).await.unwrap();
    }
    create_browser_session(&state, "sid-logout-notify").await;
    for client_id in ["notify-client", "notify-other", "notify-third"] {
        create_logout_participation(&state, "sid-logout-notify", client_id, None).await;
    }

    let cookie = format!(
        "{}=sid-logout-notify",
        state.realm("test").unwrap().browser_session.cookie_name
    );
    let logout_path = state.paths.logout.clone();
    let held_slots = state
        .callback_delivery_slots
        .clone()
        .acquire_many_owned(state.delivery_capacity_per_pool as u32)
        .await
        .unwrap();
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        post_logout(
            app,
            logout_path,
            &cookie,
            "client_id=notify-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
        ),
    )
    .await
    .expect("local logout must complete while callback slots are saturated");
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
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
    assert_eq!(
        state.notification_delivery_slots.available_permits(),
        state.delivery_capacity_per_pool,
        "OIDC callback fanout must not consume interactive notification slots"
    );
    let unexpected = tokio::time::timeout(Duration::from_millis(100), requests.recv()).await;
    let exceeded_before_release = unexpected.is_ok() || max_active.load(Ordering::SeqCst) > 2;
    if let Ok(Some((client_id, body, release))) = unexpected {
        seen.insert(client_id.clone());
        calls.push((client_id, body));
        releases.push(release);
    }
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
    assert!(
        !exceeded_before_release,
        "fanout exceeded its two-send budget"
    );
    assert_eq!(max_active.load(Ordering::SeqCst), 2);

    worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(5))
        .await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn logout_retries_transient_callback_with_the_same_token_id() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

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
    let callback_uri = format!("{origin}/logout");
    let server = tokio::spawn(async move { axum::serve(listener, callback_app).await.unwrap() });
    let (app, state) = setup_with_logout_origins(vec![origin]).await;
    let mut registered = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    registered.backchannel_logout_uri = Some(callback_uri);
    state.repo.update_client(&registered).await.unwrap();
    create_browser_session(&state, "sid-logout-retry").await;
    create_logout_participation(&state, "sid-logout-retry", "par-client", None).await;
    let worker = qid_oidc::start_logout_delivery_worker(state.clone()).unwrap();

    let response = post_logout(
        app,
        state.paths.logout.clone(),
        "__Host-qid=sid-logout-retry",
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    wait_for_callback_count(2, || bodies.lock().unwrap().len()).await;
    worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(5))
        .await;

    let bodies = bodies.lock().unwrap();
    let jtis = bodies
        .iter()
        .map(|body| {
            let token = body.strip_prefix("logout_token=").unwrap();
            state
                .signer
                .decode_signature_only(token)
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
    let target_uri = format!("http://{}/target", target.local_addr().unwrap());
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
    let logout_uri = format!("http://{}/logout", listener.local_addr().unwrap());
    let (app, state) = setup_with_logout_origins(vec![
        format!("http://{}", listener.local_addr().unwrap()),
        target_origin,
    ])
    .await;
    let redirect_task =
        tokio::spawn(async move { axum::serve(listener, redirect_app).await.unwrap() });
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.backchannel_logout_uri = Some(logout_uri);
    state.repo.update_client(&client).await.unwrap();
    create_browser_session(&state, "sid-logout-redirect").await;
    create_logout_participation(&state, "sid-logout-redirect", "par-client", None).await;
    let worker = qid_oidc::start_logout_delivery_worker(state.clone()).unwrap();

    let response = post_logout(
        app,
        state.paths.logout.clone(),
        "__Host-qid=sid-logout-redirect",
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
    )
    .await;
    // Logout still completes when backchannel delivery fails (including 3xx).
    // This is the browser redirect, not a successful backchannel delivery.
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    wait_for_callback_count(1, || captured.lock().unwrap().len()).await;
    {
        let bodies = captured.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        assert!(bodies[0].contains("logout_token="));
    }
    assert_eq!(target_requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    worker
        .shutdown_until(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await;
    redirect_task.abort();
    target_task.abort();
}

#[tokio::test]
async fn logout_worker_rechecks_current_realm_registration_and_policy() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let hits = Arc::new(AtomicUsize::new(0));
    let callback_hits = hits.clone();
    let callback_app = Router::new().route(
        "/logout",
        axum::routing::post(move || {
            callback_hits.fetch_add(1, Ordering::SeqCst);
            async { StatusCode::NO_CONTENT }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let callback_uri = format!("{origin}/logout");
    let server = tokio::spawn(async move { axum::serve(listener, callback_app).await.unwrap() });
    let (app, state) = setup_with_logout_origins(vec![origin]).await;
    let mut registered = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    registered.backchannel_logout_uri = Some(callback_uri.clone());
    state.repo.update_client(&registered).await.unwrap();
    create_browser_session(&state, "sid-logout-policy-recheck").await;
    create_logout_participation(&state, "sid-logout-policy-recheck", "par-client", None).await;

    let response = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        "__Host-qid=sid-logout-policy-recheck",
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);

    let mut changed_config = state.config.clone();
    changed_config.realms[0]
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins
        .clear();
    let changed_state = Arc::new(
        SharedState::new(
            changed_config,
            state.repo.clone(),
            state.signer.clone(),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let worker = qid_oidc::start_logout_delivery_worker(changed_state).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(5))
        .await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(
        state
            .repo
            .claim_oidc_logout_deliveries(util::now_seconds(), util::now_seconds() + 15, 1)
            .await
            .unwrap()
            .is_empty()
    );

    // The callback URI must also still match the current registration.
    create_browser_session(&state, "sid-logout-registration-recheck").await;
    create_logout_participation(
        &state,
        "sid-logout-registration-recheck",
        "par-client",
        None,
    )
    .await;
    let response = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        "__Host-qid=sid-logout-registration-recheck",
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    registered.backchannel_logout_uri = None;
    state.repo.update_client(&registered).await.unwrap();
    let worker = qid_oidc::start_logout_delivery_worker(state.clone()).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(5))
        .await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(
        state
            .repo
            .claim_oidc_logout_deliveries(util::now_seconds(), util::now_seconds() + 15, 1)
            .await
            .unwrap()
            .is_empty()
    );

    // The issuer is part of the current realm binding for an intent.
    registered.backchannel_logout_uri = Some(callback_uri);
    state.repo.update_client(&registered).await.unwrap();
    create_browser_session(&state, "sid-logout-realm-recheck").await;
    create_logout_participation(&state, "sid-logout-realm-recheck", "par-client", None).await;
    let response = post_logout(
        app,
        state.paths.logout.clone(),
        "__Host-qid=sid-logout-realm-recheck",
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
    )
    .await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let mut changed_issuer = state.config.clone();
    changed_issuer.realms[0].issuer = "https://changed.example.com".into();
    let changed_state = Arc::new(
        SharedState::new(
            changed_issuer,
            state.repo.clone(),
            state.signer.clone(),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let worker = qid_oidc::start_logout_delivery_worker(changed_state).unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(5))
        .await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(
        state
            .repo
            .claim_oidc_logout_deliveries(util::now_seconds(), util::now_seconds() + 15, 1)
            .await
            .unwrap()
            .is_empty()
    );
    server.abort();
}

#[tokio::test]
async fn logout_sends_caep_only_to_active_session_revoked_streams() {
    const EVENT: &str = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    // Isolate this process-wide subscriber from other logout tests.
    let mut config = test_helpers::test_config();
    config.realms[0].id = "caep".into();
    config.realms[0].issuer = "https://id.example.com/realms/caep".into();
    let (app, state) = setup_with_config(config).await;
    let issuer = &state.config.realms[0].issuer;
    state
        .repo
        .create_realm(&"tenant-1".into(), &"caep".into(), issuer, None)
        .await
        .unwrap();
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.realm_id = "caep".into();
    client.id = "caep-client-id".into();
    client.client_id = "caep-client".into();
    state.repo.create_client(&client).await.unwrap();
    seed_ssf_source(&state.repo, "caep", "caep-user", "caep-session").await;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let receiver = Router::new()
        .route(
            "/events",
            axum::routing::post(
                move |headers: axum::http::HeaderMap, body: String| async move {
                    tx.send((headers, body)).unwrap();
                    StatusCode::ACCEPTED
                },
            ),
        )
        .route(
            "/fail",
            axum::routing::post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, receiver).await.unwrap() });
    // SQL lists by stream ID: exercise exclusions and a failed POST before success.
    let now = util::now_seconds();
    for (id, status, event, path) in [
        ("failed", "active", EVENT, "fail"),
        ("inactive", "paused", EVENT, "events"),
        ("inbound", "active", EVENT, "events?inbound"),
        (
            "other",
            "active",
            "https://schemas.openid.net/secevent/caep/event-type/credential-change",
            "events",
        ),
        ("wanted", "active", EVENT, "events"),
    ] {
        state.repo.upsert_ssf_stream(&qid_storage::SsfStreamRecord {
            realm_id: "caep".into(), stream_id: id.into(), status: status.into(),
            outbound_transmission: id != "inbound",
            events_requested: vec![event.into()],
            delivery_json: serde_json::json!({"delivery_method":"http_post", "url":format!("{origin}/{path}")}),
            transmitter_issuer: "https://peer.example.com".into(), transmitter_alg: "ES256".into(),
            transmitter_jwks_json: serde_json::json!({"keys":[]}), audience: "receiver".into(),
            created_at: now, updated_at: now,
        }).await.unwrap();
    }
    use qid_core::event::{EventBus, EventKind, GLOBAL_EVENT_BUS};
    let (observed, mut timestamps) = tokio::sync::mpsc::unbounded_channel();
    let observer_id = GLOBAL_EVENT_BUS.subscribe(move |event| {
        if event.kind == EventKind::SessionRevoked && event.payload["session_id"] == "caep-session"
        {
            let _ = observed.send(event.timestamp);
        }
    });
    let publisher = qid_oidc::shared_signals::install_caep_session_revoked_publisher(state.clone());
    let response = post_logout(
        app,
        state.paths.logout.clone(),
        "__Host-qid=caep-session",
        "client_id=caep-client",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !state
            .repo
            .revoke_session("caep-session", Some("caep"))
            .await
            .unwrap()
    );
    let (headers, body) = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(headers["content-type"], "application/secevent+jwt");
    let token = state.signer.decode_with_aud(&body, "receiver").unwrap();
    assert_eq!(token.header.typ.as_deref(), Some("secevent+jwt"));
    let claims = token.claims;
    assert_eq!(claims.iss.as_ref(), Some(issuer));
    assert_eq!(claims.sub.as_deref(), Some("caep-user"));
    assert_eq!(claims.extra["stream_id"], "wanted");
    let revoked = &claims.extra["events"][EVENT];
    assert_eq!(
        claims.extra["sub_id"],
        serde_json::json!({"format":"iss_sub","iss":issuer,"sub":"caep-user"})
    );
    assert_eq!(revoked["id"], "caep-session");
    assert_eq!(revoked["event_timestamp"], timestamps.try_recv().unwrap());
    assert_eq!(revoked["reason"], "session_revoked");
    assert!(revoked.get("initiated_at").is_none());
    assert!(revoked.get("subject").is_none());
    publisher
        .shutdown_until(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await;
    GLOBAL_EVENT_BUS.unsubscribe(observer_id);
    server.abort();
}

#[tokio::test]
async fn caep_bounds_stalled_deliveries_and_releases_slots_on_timeout_and_shutdown() {
    use qid_core::event::{Event, EventBus, EventKind, GLOBAL_EVENT_BUS};
    use std::time::Duration;

    const EVENT: &str = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    let mut config = test_helpers::test_config();
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 1,
        max_concurrent_deliveries: 1,
    });
    config.realms[0].id = "caep-cancel".into();
    config.realms[0].issuer = "https://id.example.com/realms/caep-cancel".into();
    let (app, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"caep-cancel".into(),
            "https://id.example.com/realms/caep-cancel",
            None,
        )
        .await
        .unwrap();

    let (started, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let receiver = Router::new().route(
        "/events",
        axum::routing::post(move || {
            let started = started.clone();
            async move {
                let (release, wait) = tokio::sync::oneshot::channel();
                let _ = started.send(release);
                let _ = wait.await;
                StatusCode::NO_CONTENT
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/events", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, receiver).await.unwrap() });
    let now = util::now_seconds();
    state
        .repo
        .upsert_ssf_stream(&qid_storage::SsfStreamRecord {
            realm_id: "caep-cancel".into(),
            stream_id: "stalled".into(),
            status: "active".into(),
            outbound_transmission: true,
            events_requested: vec![EVENT.into()],
            delivery_json: serde_json::json!({"delivery_method":"http_post", "url":url}),
            transmitter_issuer: "https://peer.example.com".into(),
            transmitter_alg: "ES256".into(),
            transmitter_jwks_json: serde_json::json!({"keys":[]}),
            audience: "receiver".into(),
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    let publisher = qid_oidc::shared_signals::install_caep_session_revoked_publisher(state.clone());
    let event = Event {
        kind: EventKind::SessionRevoked,
        realm_id: Some("caep-cancel".into()),
        tenant_id: Some("tenant-1".into()),
        payload: serde_json::json!({"user_id":"cancel-user", "session_id":"cancel-session"}),
        timestamp: now,
    };
    let start = tokio::time::Instant::now();
    GLOBAL_EVENT_BUS.publish(event.clone());
    let stalled = tokio::time::timeout(Duration::from_secs(5), requests.recv())
        .await
        .expect("CAEP delivery must begin")
        .expect("server request channel must remain open");

    assert_eq!(state.callback_delivery_slots.available_permits(), 0);
    assert_eq!(
        state.notification_delivery_slots.available_permits(),
        state.delivery_capacity_per_pool,
        "stalled callbacks must not consume interactive notification slots"
    );
    for _ in 0..4 {
        GLOBAL_EVENT_BUS.publish(event.clone());
        tokio::task::yield_now().await;
    }
    let queued = tokio::time::timeout(Duration::from_secs(5), requests.recv())
        .await
        .expect("request timeout must free the slot for a queued event")
        .unwrap();
    assert!(
        start.elapsed() >= Duration::from_secs(1),
        "the queued callback must wait for the stalled request timeout"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), requests.recv())
            .await
            .is_err(),
        "one callback slot must not start another send while occupied"
    );

    publisher
        .shutdown_until(tokio::time::Instant::now() + Duration::from_millis(20))
        .await;
    assert_eq!(
        state.callback_delivery_slots.available_permits(),
        state.delivery_capacity_per_pool
    );
    assert_eq!(
        state.notification_delivery_slots.available_permits(),
        state.delivery_capacity_per_pool
    );
    let _ = stalled.send(());
    let _ = queued.send(());
    GLOBAL_EVENT_BUS.publish(event);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), requests.recv())
            .await
            .is_err(),
        "unregistered publisher must not start another delivery"
    );

    server.abort();
    drop(app);
    let repository = state.repo.clone();
    drop(state);
    assert_eq!(
        std::sync::Arc::strong_count(&repository),
        1,
        "publisher worker and delivery tasks must release SharedState"
    );
}

#[tokio::test]
async fn scim_set_delivery_does_not_follow_redirect() {
    use qid_core::event::{Event, EventBus, EventKind, GLOBAL_EVENT_BUS};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::Notify;

    let target_requests = Arc::new(AtomicUsize::new(0));
    let target_capture = target_requests.clone();
    let target_received = Arc::new(Notify::new());
    let target_signal = target_received.clone();
    let target_app = Router::new().fallback(move || async move {
        target_capture.fetch_add(1, Ordering::SeqCst);
        target_signal.notify_one();
        StatusCode::OK
    });
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_uri = format!("http://{}/target", target.local_addr().unwrap());
    let target_task = tokio::spawn(async move { axum::serve(target, target_app).await.unwrap() });

    let receiver_requests = Arc::new(AtomicUsize::new(0));
    let receiver_capture = receiver_requests.clone();
    let receiver_received = Arc::new(Notify::new());
    let receiver_signal = receiver_received.clone();
    let redirect_app = Router::new().route(
        "/events",
        axum::routing::post(move |body: String| async move {
            assert!(!body.is_empty(), "receiver must get the signed SET body");
            receiver_capture.fetch_add(1, Ordering::SeqCst);
            receiver_signal.notify_one();
            (StatusCode::TEMPORARY_REDIRECT, [("location", target_uri)])
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let callback_url = format!("http://{}/events", listener.local_addr().unwrap());
    let redirect_task =
        tokio::spawn(async move { axum::serve(listener, redirect_app).await.unwrap() });

    let healthy_requests = Arc::new(AtomicUsize::new(0));
    let healthy_capture = healthy_requests.clone();
    let healthy_received = Arc::new(Notify::new());
    let healthy_signal = healthy_received.clone();
    let healthy_app = Router::new().route(
        "/events",
        axum::routing::post(move |body: String| async move {
            assert!(
                !body.is_empty(),
                "healthy receiver must get the signed SET body"
            );
            healthy_capture.fetch_add(1, Ordering::SeqCst);
            healthy_signal.notify_one();
            StatusCode::ACCEPTED
        }),
    );
    let healthy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let healthy_callback_url = format!("http://{}/events", healthy_listener.local_addr().unwrap());
    let healthy_task =
        tokio::spawn(async move { axum::serve(healthy_listener, healthy_app).await.unwrap() });
    let (_app, state) = setup().await;
    // Insert directly so this local HTTP receiver bypasses callback URL validation.
    // IDs sort ascending in storage: the failing redirect stays first so the
    // healthy subscription proves per-subscription isolation.
    state
        .repo
        .upsert_scim_event_subscription(&qid_storage::ScimEventSubscriptionRecord {
            id: "redirect-subscription".to_string(),
            realm_id: "test".to_string(),
            callback_url,
            event_types: vec!["urn:ietf:params:scim:event:create".to_string()],
            enabled: true,
            created_at: util::now_seconds(),
        })
        .await
        .unwrap();
    state
        .repo
        .upsert_scim_event_subscription(&qid_storage::ScimEventSubscriptionRecord {
            id: "zzz-healthy-subscription".to_string(),
            realm_id: "test".to_string(),
            callback_url: healthy_callback_url,
            event_types: vec!["urn:ietf:params:scim:event:create".to_string()],
            enabled: true,
            created_at: util::now_seconds(),
        })
        .await
        .unwrap();
    let publisher = qid_oidc::shared_signals::install_scim_set_publisher(state);
    GLOBAL_EVENT_BUS.publish(Event {
        kind: EventKind::ScimProvisioned,
        realm_id: Some("test".to_string()),
        tenant_id: None,
        payload: serde_json::json!({ "operation": "created", "id": "redirect-user" }),
        timestamp: util::now_seconds(),
    });

    tokio::time::timeout(Duration::from_secs(5), receiver_received.notified())
        .await
        .expect("SCIM SET publisher must POST to the redirect receiver");
    tokio::time::timeout(Duration::from_secs(5), healthy_received.notified())
        .await
        .expect("SCIM SET publisher must still deliver to the healthy subscription");
    // Observe the target with a bounded notification wait, not a sleep that
    // could race the initial POST.
    let _ = tokio::time::timeout(Duration::from_secs(1), target_received.notified()).await;
    publisher
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(5))
        .await;
    redirect_task.abort();
    target_task.abort();
    healthy_task.abort();
    assert_eq!(receiver_requests.load(Ordering::SeqCst), 1);
    assert_eq!(healthy_requests.load(Ordering::SeqCst), 1);
    assert_eq!(target_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn logout_redirect_with_frontchannel_renders_completion_page() {
    let (app, state) = setup().await;
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.id = "notify-front-id".to_string();
    client.client_id = "notify-front".to_string();
    client.frontchannel_logout_uri =
        Some("https://rp.example.com/frontchannel?tenant=1".to_string());
    state.repo.create_client(&client).await.unwrap();
    create_browser_session(&state, "sid-logout-front").await;
    create_logout_participation(&state, "sid-logout-front", "notify-front", None).await;

    let response = post_logout(
        app,
        state.paths.logout.clone(),
        "__Host-qid=sid-logout-front",
        "client_id=notify-front&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
    )
    .await;
    // Frontchannel work exists: a completion page carries the notification,
    // not an immediate redirect.
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(bytes.to_vec()).unwrap();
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
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.id = "notify-channel-policy-id".into();
    client.client_id = "notify-channel-policy".into();
    client.post_logout_redirect_uris = vec![redirect.into()];
    client.backchannel_logout_uri = Some("https://rp.example.com/backchannel".into());
    client.frontchannel_logout_uri = Some("https://rp.example.com/frontchannel".into());
    state.repo.create_client(&client).await.unwrap();
    create_browser_session(&state, "sid-channel-policy").await;
    create_logout_participation(&state, "sid-channel-policy", "notify-channel-policy", None).await;

    let response = post_logout(
        app,
        state.paths.logout.clone(),
        "__Host-qid=sid-channel-policy",
        "client_id=notify-channel-policy&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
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
async fn logout_rejects_unregistered_redirect_uri() {
    let (app, state) = setup().await;
    let body =
        "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fevil.example.com%2Fcallback";
    let response = post_form(app, &state.paths.logout, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn rp_logout_ignores_foreign_session_identity_sid_and_shared_cookie() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut config = test_helpers::test_config();
    config.realms[0]
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec![format!("http://127.0.0.1:{port}")];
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

    let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let capture_state = captured.clone();
    let capture_app = Router::new().route(
        "/bc",
        axum::routing::post(move |body: String| async move {
            capture_state.lock().unwrap().push(body);
        }),
    );
    let server = tokio::spawn(async move {
        axum::serve(listener, capture_app).await.unwrap();
    });
    let template = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    for realm in ["test", "other"] {
        let mut client = template.clone();
        client.id = format!("notify-{realm}-id");
        client.client_id = format!("notify-{realm}");
        client.realm_id = realm.into();
        client.frontchannel_logout_uri = Some(format!("https://{realm}.example.com/frontchannel"));
        client.backchannel_logout_uri = Some(format!("http://127.0.0.1:{port}/bc"));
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
    let cache = qid_session::browser::session_cache_put(&foreign, util::now_seconds())
        .unwrap()
        .unwrap();
    state
        .session_cache_put(foreign.id.clone(), cache.value.clone(), cache.ttl_seconds)
        .unwrap();
    assert_eq!(
        state.realm("test").unwrap().browser_session.cookie_name,
        state.realm("other").unwrap().browser_session.cookie_name
    );
    let cookie_name = &state.realm("test").unwrap().browser_session.cookie_name;

    let response = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        &format!("{cookie_name}={}", foreign.id),
        "client_id=notify-test",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !response.headers().contains_key("set-cookie"),
        "a foreign shared cookie is preserved"
    );
    let html = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    // A foreign session is not a participant in this realm, so no RP is notified.
    assert!(!html.contains("sid="));
    assert!(!html.contains(&foreign.id));
    assert!(!html.contains(&foreign.user_id));
    assert!(!html.contains("https://other.example.com/frontchannel"));
    assert!(
        captured.lock().unwrap().is_empty(),
        "no foreign identity may produce a backchannel token"
    );
    assert_eq!(
        serde_json::to_value(state.repo.get_session(&foreign.id).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(&foreign).unwrap()
    );
    assert_eq!(
        state.session_cache_get(&foreign.id),
        Some(cache.value.clone())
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
    let own_cache = qid_session::browser::session_cache_put(&same, util::now_seconds())
        .unwrap()
        .unwrap();
    state
        .session_cache_put(same.id.clone(), own_cache.value, own_cache.ttl_seconds)
        .unwrap();
    let response = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        &format!("{cookie_name}={}", same.id),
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
    let html = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("https://test.example.com/frontchannel?iss="));
    assert!(!html.contains("same-realm-sid"));
    assert!(!html.contains("sid="));
    assert!(!html.contains("https://other.example.com/frontchannel"));
    wait_for_callback_count(1, || captured.lock().unwrap().len()).await;
    assert_eq!(captured.lock().unwrap().len(), 1);
    let notification = captured.lock().unwrap()[0].clone();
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
        Some(cache.value.clone())
    );
    assert_eq!(
        serde_json::to_value(state.repo.get_session(&foreign.id).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(&foreign).unwrap()
    );
    worker
        .shutdown_until(tokio::time::Instant::now() + std::time::Duration::from_secs(5))
        .await;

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
    assert_eq!(
        serde_json::to_value(state.repo.get_session(&foreign.id).await.unwrap().unwrap()).unwrap(),
        serde_json::to_value(&foreign).unwrap()
    );
    assert_eq!(state.session_cache_get(&foreign.id), Some(cache.value));

    let mut same_backchannel = same.clone();
    same_backchannel.id = "same-realm-backchannel-sid".into();
    state.repo.create_session(&same_backchannel).await.unwrap();
    let own_cache = qid_session::browser::session_cache_put(&same_backchannel, util::now_seconds())
        .unwrap()
        .unwrap();
    state
        .session_cache_put(
            same_backchannel.id.clone(),
            own_cache.value,
            own_cache.ttl_seconds,
        )
        .unwrap();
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

    let captured = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits = captured.clone();
    let capture_app = Router::new().fallback(move || async move {
        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        StatusCode::OK
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, capture_app).await.unwrap() });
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
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.backchannel_logout_uri = Some(format!("{origin}/logout"));
    state.repo.update_client(&client).await.unwrap();
    create_browser_session(&state, "sid-denied-callback").await;
    create_logout_participation(&state, "sid-denied-callback", "par-client", None).await;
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
            "__Host-qid=sid-denied-callback",
            "client_id=par-client&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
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
    assert_eq!(captured.load(std::sync::atomic::Ordering::SeqCst), 0);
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
    let mut client = state
        .repo
        .get_client_by_client_id(&"test".into(), "par-client")
        .await
        .unwrap()
        .unwrap();
    client.id = "notify-capacity-id".into();
    client.client_id = "notify-capacity".into();
    client.post_logout_redirect_uris = vec![redirect.into()];
    client.backchannel_logout_uri = Some("https://rp.example.com/backchannel".into());
    client.frontchannel_logout_uri = Some("https://rp.example.com/frontchannel".into());
    state.repo.create_client(&client).await.unwrap();

    create_browser_session(&state, "sid-logout-capacity").await;
    create_logout_participation(&state, "sid-logout-capacity", "notify-capacity", None).await;
    state
        .session_cache_put("sid-logout-capacity".into(), b"cached-session".to_vec(), 60)
        .unwrap();

    create_browser_session(&state, "sid-logout-filler").await;
    let now = util::now_seconds();
    let filler = OidcLogoutDeliveryRecord {
        id: "filler-delivery".into(),
        realm_id: "test".into(),
        session_id: "sid-logout-filler".into(),
        client_registration_id: "par-client-id".into(),
        client_id: "par-client".into(),
        callback_uri: "https://rp.example.com/backchannel".into(),
        issuer: state.config.realms[0].issuer.clone(),
        jti: "filler-jti".into(),
        issued_at: now,
        expires_at: now + 300,
        available_at: now,
        attempts: 0,
        lease_until: None,
        lease_token: None,
    };
    assert!(
        state
            .repo
            .revoke_session_and_enqueue_oidc_logout_deliveries(
                "sid-logout-filler",
                "test",
                Some(&[]),
                &[filler],
                1,
            )
            .await
            .unwrap()
            .is_revoked()
    );

    let response = post_logout(
        app.clone(),
        state.paths.logout.clone(),
        "__Host-qid=sid-logout-capacity",
        "client_id=notify-capacity&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback%3Fx%3D1%26y%3D2",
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
    let html = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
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
    let issued_at = util::now_seconds();
    assert!(
        state
            .repo
            .create_token_family(&TokenFamily {
                userinfo_verified_claims: None,
                id: "logout-family-capacity-late".into(),
                user_id: "par-user".into(),
                client_id: "notify-capacity".into(),
                client_registration_id: Some("notify-capacity-id".into()),
                realm_id: "test".into(),
                current_refresh_hash: "refresh-capacity-late".into(),
                scopes: vec!["openid".into()],
                auth_time: Some(issued_at),
                acr: None,
                amr: vec!["pwd".into()],
                audience: vec!["notify-capacity".into()],
                resource: Vec::new(),
                authorization_details: None,
                sender_constraint: None,
                issued_at,
                refresh_expires_at: Some(issued_at + 3_600),
                session_id: Some("sid-logout-capacity".into()),
                pairwise_subject: None,
                revoked: false,
            })
            .await
            .is_err()
    );
    let queued = state
        .repo
        .claim_oidc_logout_deliveries(now, now + 15, 10)
        .await
        .unwrap();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].id, "filler-delivery");
    assert_eq!(queued[0].session_id, "sid-logout-filler");

    create_browser_session(&state, "sid-logout-capacity-noredirect").await;
    create_logout_participation(
        &state,
        "sid-logout-capacity-noredirect",
        "notify-capacity",
        None,
    )
    .await;
    let response = post_logout(
        app,
        state.paths.logout.clone(),
        "__Host-qid=sid-logout-capacity-noredirect",
        "client_id=notify-capacity",
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let html = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("local qid logout completed"));
    assert!(html.contains(r#"<iframe src="https://rp.example.com/frontchannel?iss="#));
    assert!(!html.contains("Continue"));
}
