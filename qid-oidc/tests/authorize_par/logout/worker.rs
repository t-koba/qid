use super::*;

#[tokio::test]
async fn logout_worker_rechecks_current_realm_registration_and_policy() {
    let (origin, calls, server) = spawn_capture_server().await;
    let (app, state) = setup_with_logout_origins(vec![origin.clone()]).await;
    let mut registered = par_client(&state).await;
    registered.backchannel_logout_uri = Some(format!("{origin}/logout"));
    state.repo.update_client(&registered).await.unwrap();

    // Policy is evaluated against the current realm configuration.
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
    assert_worker_skips_delivery(
        app.clone(),
        &state,
        "sid-logout-policy-recheck",
        changed_state,
        &calls,
    )
    .await;

    // The callback URI must still match the current registration: the intent is
    // queued while the URI is registered, then the registration is cleared before
    // the worker runs.
    post_logout_for_worker(app.clone(), &state, "sid-logout-registration-recheck").await;
    registered.backchannel_logout_uri = None;
    state.repo.update_client(&registered).await.unwrap();
    run_worker_and_assert_no_delivery(&state, state.clone(), &calls).await;

    // The issuer is part of the current realm binding for an intent.
    registered.backchannel_logout_uri = Some(format!("{origin}/logout"));
    state.repo.update_client(&registered).await.unwrap();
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
    assert_worker_skips_delivery(
        app.clone(),
        &state,
        "sid-logout-realm-recheck",
        changed_state,
        &calls,
    )
    .await;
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
    let response = post_logout_confirmed(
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
    let (_app, state) = setup_with_config(config).await;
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

    // The only slot is occupied: queued events wait for the request timeout.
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

    // Shutdown cancels the stalled send and releases its slot.
    publisher
        .shutdown_until(tokio::time::Instant::now() + Duration::from_millis(20))
        .await;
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
}

#[tokio::test]
async fn scim_set_delivery_does_not_follow_redirect() {
    use qid_core::event::{Event, EventBus, EventKind, GLOBAL_EVENT_BUS};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::Notify;

    let target_requests = Arc::new(AtomicUsize::new(0));
    let target_capture = target_requests.clone();
    let target_app = Router::new().fallback(move || async move {
        target_capture.fetch_add(1, Ordering::SeqCst);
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
