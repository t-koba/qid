use super::*;

#[tokio::test]
async fn delivered_link_needs_explicit_post_and_regenerates_a_browser_session_once() {
    let f = Fixture::new(|_| {}, true).await;
    let (cookie, credential, _) = f.issue(None).await;
    let delivery_events = f.state.repo.list_audit_events(None, 100).await.unwrap();
    assert_eq!(delivery_events.len(), 1);
    assert_eq!(
        delivery_events[0].action,
        "auth.email_magic_link.delivery_accepted"
    );
    assert_eq!(delivery_events[0].target_type, "authentication_challenge");
    let audit_json = serde_json::to_string(&delivery_events).unwrap();
    assert!(!audit_json.contains(credential["token"].as_str().unwrap()));
    assert!(!audit_json.contains(cookie.split_once('=').unwrap().1));
    assert!(!audit_json.contains(user().email.as_deref().unwrap()));
    let record = row(&*f.state.repo, &credential).await;
    let stored = std::fs::read_to_string(f._dir.path().join("store.json")).unwrap();
    assert!(!stored.contains(credential["token"].as_str().unwrap()));
    assert!(!stored.contains(cookie.split_once('=').unwrap().1));
    assert_eq!(
        record.expires_at_epoch_seconds - record.created_at_epoch_seconds,
        600
    );
    assert_ne!(record.code_hash, credential["token"].as_str().unwrap());
    assert_eq!(
        record.code_hash,
        challenge_hash(
            &record,
            credential["token"].as_str().unwrap(),
            cookie.split_once('=').unwrap().1
        )
    );
    let get = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/test/auth/email-magic-link/verify?challenge_id=ignored&token=ignored")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get.status(), StatusCode::OK);
    assert!(get.headers().get(header::SET_COOKIE).is_none());
    assert_eq!(get.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(get.headers()["referrer-policy"], "no-referrer");
    let csp = get.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        csp.contains("default-src 'none'")
            && csp.contains("frame-ancestors 'none'")
            && !csp.contains("unsafe-inline")
    );
    let page = body(get).await;
    assert!(page.contains("history.replaceState(null, '', location.pathname)"));
    assert!(page.contains("addEventListener('click'"));
    assert!(page.contains("browser where you requested it"));
    let nonce = page
        .split("<script nonce=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert!(csp.contains(&format!("'nonce-{nonce}'")));
    assert!(!page.contains("https://"));
    assert!(
        row(&*f.state.repo, &credential)
            .await
            .consumed_at_epoch_seconds
            .is_none()
    );
    assert!(
        f.state
            .repo
            .list_sessions("test", None)
            .await
            .unwrap()
            .is_empty()
    );
    let manager = SessionManager::new(f.state.repo.clone(), 30, 12);
    let old = manager
        .create("test", "alice", "urn:qid:acr:password", &["pwd".into()])
        .await
        .unwrap();
    let with_old = format!(
        "{cookie}; {}={}",
        f.state.plan.realms[0].browser_session.cookie_name, old.id
    );
    // The real browser POST from the issuer's page carries same-origin
    // provenance alongside the ambient session cookie.
    let response = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/test/auth/email-magic-link/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::HOST, "id.example.com")
                .header(header::ORIGIN, "https://id.example.com")
                .header(header::COOKIE, &with_old)
                .body(Body::from(credential.clone().to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let session_cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(session_cookie.starts_with("__Host-qid=sid_") && !session_cookie.contains(&old.id));
    assert_eq!(body(response).await, r#"{"status":"authenticated"}"#);
    let sessions = f.state.repo.list_sessions("test", None).await.unwrap();
    let active = sessions.iter().find(|s| !s.revoked).unwrap();
    assert_eq!(active.acr.as_deref(), Some("urn:qid:acr:email_magic_link"));
    assert_eq!(active.amr, ["email"]);
    assert!(sessions.iter().find(|s| s.id == old.id).unwrap().revoked);
    reject(&f.app, "test", Some(&cookie), credential).await;
    assert_eq!(
        f.state
            .repo
            .list_sessions("test", None)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        f.state
            .repo
            .list_audit_events(None, 100)
            .await
            .unwrap()
            .len(),
        1,
        "delivery acceptance is audited separately from user authentication"
    );
}

#[tokio::test]
async fn configured_paths_are_used_for_delivery_and_redemption() {
    let f = Fixture::new(
        |c| {
            c.server.public_base_url = "https://id.example.com/proxy".into();
            for realm in &mut c.realms {
                realm.issuer = format!("https://id.example.com/proxy/realms/{}", realm.id);
            }
            c.server.paths.auth_email_magic_link_send = "/mail/:realm/send".into();
            c.server.paths.auth_email_magic_link_verify = "/mail/:realm/confirm".into();
        },
        true,
    )
    .await;
    let response = post(
        &f.app,
        "/mail/test/send",
        None,
        json!({"email":user().email}),
    )
    .await;
    let cookie = cookie_value(&response);
    f.drain().await;
    let request = f.delivery.requests.lock().unwrap().last().unwrap().clone();
    let link = url::Url::parse(request.body.lines().last().unwrap()).unwrap();
    assert_eq!(link.path(), "/proxy/mail/test/confirm");
    let (id, token) = link.fragment().unwrap().split_once('.').unwrap();
    let response = post(
        &f.app,
        "/mail/test/confirm",
        Some(&cookie),
        json!({"challenge_id":id,"token":token}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn redemption_fails_closed_when_disabled_or_transport_is_missing() {
    let f = Fixture::new(|_| {}, true).await;
    let (cookie, credential, _) = f.issue(None).await;
    for case in ["disabled", "transport", "provider"] {
        let mut config = f.state.config.clone();
        if case == "disabled" {
            config.realms[0].authentication.email_magic_link.enabled = false;
        }
        if case == "provider" {
            config.server.notification = None;
        }
        let state = state(
            f.state.repo.clone(),
            config,
            (case != "transport").then(|| f.delivery.clone()),
        );
        let app = crate::auth_routes(&state.paths).with_state(state);
        reject(&app, "test", Some(&cookie), credential.clone()).await;
        assert!(
            row(&*f.state.repo, &credential)
                .await
                .consumed_at_epoch_seconds
                .is_none()
        );
        assert!(
            f.state
                .repo
                .list_sessions("test", None)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
