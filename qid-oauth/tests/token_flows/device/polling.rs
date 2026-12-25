use super::*;

async fn approval_polling_flow(ciba: bool) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    if ciba {
        config.realms[0].protocols.oauth.ciba.enabled = true;
    } else {
        enable_device_authorization(&mut config);
    }
    let (app, token_path, state) = setup_with_config(config).await;
    let client_id = if ciba {
        "ciba-client"
    } else {
        "device-client-flow"
    };
    let (user_id, email, display_name) = if ciba {
        ("ciba-user", "ciba@example.com", "CIBA User")
    } else {
        ("device-user", "device@example.com", "Device User")
    };
    if !ciba {
        state
            .repo
            .create_client(&device_test_client("device-client-flow-id", client_id))
            .await
            .unwrap();
    }
    state
        .repo
        .create_user(&User {
            display_name: Some(display_name.to_string()),
            ..verified_user(user_id, email)
        })
        .await
        .unwrap();

    let initiation_path = if ciba {
        &state.paths.backchannel_authentication
    } else {
        &state.paths.device_authorization
    };
    let initiation = if ciba {
        format!(
            "client_id={client_id}&client_secret=secret&login_hint={}&binding_message=login-123&scope=openid",
            urlencoding::encode(email)
        )
    } else {
        format!("client_id={client_id}&scope=api")
    };
    let response = post_form(app.clone(), initiation_path, initiation).await;
    assert_eq!(response.status(), StatusCode::OK, "ciba={ciba}");
    let authorization = json_body(response).await;
    let secret = authorization[if ciba { "auth_req_id" } else { "device_code" }]
        .as_str()
        .unwrap()
        .to_string();
    let secret_hash = util::sha256_base64url(&secret);

    let poll = if ciba {
        format!(
            "grant_type=urn:openid:params:grant-type:ciba&client_id={client_id}&client_secret=secret&auth_req_id={secret}"
        )
    } else {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id={client_id}&device_code={secret}"
        )
    };
    let first_response = post_form(app.clone(), &token_path, poll.clone()).await;
    assert_eq!(first_response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(first_response).await["error"],
        "authorization_pending",
        "ciba={ciba}"
    );
    let first_poll = if ciba {
        let grant = state
            .repo
            .get_backchannel_authentication_grant(&secret_hash)
            .await
            .unwrap()
            .expect("CIBA grant should exist after first poll");
        (grant.poll_interval_seconds, grant.last_poll_at.is_some())
    } else {
        let grant = state
            .repo
            .get_device_authorization_grant(&secret_hash)
            .await
            .unwrap()
            .expect("device grant should exist after first poll");
        (grant.poll_interval_seconds, grant.last_poll_at.is_some())
    };
    assert_eq!(first_poll, (5, true));

    let slow_down_response = post_form(app.clone(), &token_path, poll.clone()).await;
    assert_eq!(slow_down_response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(slow_down_response).await["error"],
        "slow_down",
        "ciba={ciba}"
    );
    let throttled = if ciba {
        state
            .repo
            .get_backchannel_authentication_grant(&secret_hash)
            .await
            .unwrap()
            .expect("CIBA grant should exist after slow_down")
            .poll_interval_seconds
    } else {
        state
            .repo
            .get_device_authorization_grant(&secret_hash)
            .await
            .unwrap()
            .expect("device grant should exist after slow_down")
            .poll_interval_seconds
    };
    assert_eq!(throttled, 10);

    let lifetime = if ciba { (15, 1) } else { (60, 24) };
    let amr = if ciba {
        Vec::new()
    } else {
        vec!["password".to_string()]
    };
    let session = create_session(&state, user_id, lifetime, &amr).await;
    let cookie_name = &state.config.realms[0].sessions.browser.cookie_name;
    let approve_path = format!("{initiation_path}/approve");
    if ciba {
        // A repeated session cookie is ambiguous: never select the first value,
        // even when that value names a live session for the approving user.
        let duplicate_cookie = format!("{cookie_name}={}; {cookie_name}=other", session.id);
        let duplicate = Request::builder()
            .method(Method::POST)
            .uri(&approve_path)
            .header("Content-Type", "application/json")
            .header(axum::http::header::COOKIE, &duplicate_cookie)
            .body(Body::from(
                serde_json::json!({ "auth_req_id": secret, "user_id": user_id }).to_string(),
            ))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(duplicate).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let approval = if ciba {
        serde_json::json!({ "auth_req_id": secret, "user_id": user_id })
    } else {
        serde_json::json!({ "user_code": authorization["user_code"], "user_id": user_id })
    };
    assert_eq!(
        approve(
            app.clone(),
            initiation_path,
            cookie_name,
            &session.id,
            approval
        )
        .await
        .status(),
        StatusCode::OK
    );

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "DPoP",
            build_dpop_proof(if ciba {
                "ciba-dpop-response"
            } else {
                "device-code-dpop-response"
            }),
        )
        .body(Body::from(poll.clone()))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token = json_body(token_response).await;
    assert_eq!(token["token_type"], "DPoP");
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single(client_id.into())));
    assert!(!claims.extra.contains_key("resource"));
    if ciba {
        assert!(token["id_token"].as_str().unwrap().len() > 10);
    }

    assert_eq!(
        post_form(app, &token_path, poll).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn pending_grant_throttles_then_consumes_after_approval() {
    for ciba in [false, true] {
        approval_polling_flow(ciba).await;
    }
}

async fn denial_polling_flow(ciba: bool) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    if ciba {
        config.realms[0].protocols.oauth.ciba.mode = qid_core::config::CibaMode::Poll;
    } else {
        enable_device_authorization(&mut config);
    }
    let (app, token_path, state) = setup_with_config(config).await;
    let client_id = if ciba {
        "ciba-client"
    } else {
        "device-denial-client"
    };
    let user_id = if ciba {
        "ciba-denial-user"
    } else {
        "device-denial-user"
    };
    let email = if ciba {
        "ciba-denial@example.com"
    } else {
        "device-denial@example.com"
    };
    if !ciba {
        state
            .repo
            .create_client(&device_test_client("device-denial-client-id", client_id))
            .await
            .unwrap();
        state
            .repo
            .create_client(&device_test_client(
                "device-denial-other-client-id",
                "device-denial-other-client",
            ))
            .await
            .unwrap();
    }
    state
        .repo
        .create_user(&verified_user(user_id, email))
        .await
        .unwrap();

    let initiation_path = if ciba {
        &state.paths.backchannel_authentication
    } else {
        &state.paths.device_authorization
    };
    let initiation = if ciba {
        format!(
            "client_id={client_id}&client_secret=secret&login_hint={}&scope=openid",
            urlencoding::encode(email)
        )
    } else {
        format!("client_id={client_id}&scope=api")
    };
    let response = post_form(app.clone(), initiation_path, initiation).await;
    assert_eq!(response.status(), StatusCode::OK, "ciba={ciba}");
    let authorization = json_body(response).await;
    let credential = authorization[if ciba { "auth_req_id" } else { "device_code" }]
        .as_str()
        .unwrap()
        .to_string();
    let user_code = authorization["user_code"].as_str().map(ToOwned::to_owned);

    let session = create_session(&state, user_id, (15, 1), &[]).await;
    let cookie_name = &state.config.realms[0].sessions.browser.cookie_name;
    let denial = if ciba {
        serde_json::json!({ "auth_req_id": credential, "user_id": user_id })
    } else {
        serde_json::json!({ "user_code": user_code.unwrap() })
    };
    let response = deny(
        app.clone(),
        initiation_path,
        cookie_name,
        &session.id,
        denial,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "ciba={ciba}");
    assert_eq!(json_body(response).await["approved"], false);

    if !ciba {
        let mismatched = post_form(
            app.clone(),
            &token_path,
            format!(
                "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=device-denial-other-client&device_code={credential}"
            ),
        )
        .await;
        assert_ne!(json_body(mismatched).await["error"], "access_denied");
    }
    let poll = if ciba {
        format!(
            "grant_type=urn:openid:params:grant-type:ciba&client_id={client_id}&client_secret=secret&auth_req_id={credential}"
        )
    } else {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id={client_id}&device_code={credential}"
        )
    };
    let response = post_form(app, &token_path, poll).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "ciba={ciba}");
    assert_eq!(
        json_body(response).await["error"],
        "access_denied",
        "ciba={ciba}"
    );
}

#[tokio::test]
async fn denied_device_and_ciba_grants_return_access_denied() {
    for ciba in [false, true] {
        denial_polling_flow(ciba).await;
    }
}

#[tokio::test]
async fn expired_device_and_ciba_grants_return_expired_token() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    enable_device_authorization(&mut config);
    let (app, token_path, state) = setup_with_config(config).await;
    let now = util::now_seconds();

    let device_client_id = "expired-device";
    let device_code = "expired-device-code";
    state
        .repo
        .create_client(&device_test_client("expired-device-id", device_client_id))
        .await
        .unwrap();
    state
        .repo
        .store_device_authorization_grant(&qid_core::models::DeviceAuthorizationGrant {
            device_code_hash: util::sha256_base64url(device_code),
            user_code: "QID-EXPIRED".to_string(),
            client_id: device_client_id.to_string(),
            client_registration_id: Some("expired-device-id".to_string()),
            realm_id: "test".to_string(),
            scopes: vec!["api".to_string()],
            resource: Vec::new(),
            audience: Vec::new(),
            user_id: None,
            expires_at: now.saturating_sub(1),
            approved_at: None,
            denied_at: None,
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now.saturating_sub(10),
        })
        .await
        .unwrap();

    let auth_req_id = "expired-auth-request";
    state
        .repo
        .store_backchannel_authentication_grant(&qid_core::models::BackchannelAuthenticationGrant {
            auth_req_id_hash: util::sha256_base64url(auth_req_id),
            client_id: "ciba-client".to_string(),
            client_registration_id: Some("client-ciba-client".to_string()),
            realm_id: "test".to_string(),
            login_hint: "expired@example.com".to_string(),
            binding_message: None,
            client_notification_token: None,
            scopes: vec!["openid".to_string()],
            resource: Vec::new(),
            audience: Vec::new(),
            user_id: None,
            expires_at: now.saturating_sub(1),
            approved_at: None,
            denied_at: None,
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now.saturating_sub(10),
        })
        .await
        .unwrap();

    for (label, poll) in [
        (
            "device",
            format!(
                "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id={device_client_id}&device_code={device_code}"
            ),
        ),
        (
            "ciba",
            format!(
                "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-client&client_secret=secret&auth_req_id={auth_req_id}"
            ),
        ),
    ] {
        let response = post_form(app.clone(), &token_path, poll).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{label}");
        assert_eq!(
            json_body(response).await["error"],
            "expired_token",
            "{label}"
        );
    }
}

#[tokio::test]
async fn ciba_ping_notifies_decisions_only_at_the_authorized_endpoint_without_redirects() {
    for (authorized, redirect) in [(true, true), (true, false), (false, false)] {
        check_ciba_ping_delivery(authorized, redirect, false).await;
    }
    check_ciba_ping_delivery(true, false, true).await;
}

async fn check_ciba_ping_delivery(authorized: bool, redirect: bool, denied: bool) {
    let target_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let target_capture = target_requests.clone();
    let target_app = Router::new().fallback(move || async move {
        target_capture.fetch_add(1, Ordering::SeqCst);
        StatusCode::OK
    });
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_origin = format!("http://{}", target.local_addr().unwrap());
    let target_uri = format!("http://{}/target", target.local_addr().unwrap());
    let target_task = tokio::spawn(async move { axum::serve(target, target_app).await.unwrap() });

    let captured = Arc::new(std::sync::Mutex::new(Vec::<(
        serde_json::Value,
        Option<String>,
    )>::new()));
    let capture = captured.clone();
    let redirect_app = Router::new().route(
        "/ping",
        axum::routing::post(
            move |headers: axum::http::HeaderMap,
                  axum::Json(payload): axum::Json<serde_json::Value>| async move {
                let authorization = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .map(ToOwned::to_owned);
                capture.lock().unwrap().push((payload, authorization));
                (
                    if redirect {
                        StatusCode::TEMPORARY_REDIRECT
                    } else {
                        StatusCode::OK
                    },
                    [("location", target_uri)],
                )
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/ping", listener.local_addr().unwrap());
    let endpoint_origin = format!("http://{}", listener.local_addr().unwrap());
    let redirect_task =
        tokio::spawn(async move { axum::serve(listener, redirect_app).await.unwrap() });

    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0].protocols.oauth.ciba.mode = qid_core::config::CibaMode::Ping;
    config.realms[0]
        .client_callback_destinations
        .ciba_notification
        .allowed_origins = vec![target_origin];
    if authorized {
        config.realms[0]
            .client_callback_destinations
            .ciba_notification
            .allowed_origins
            .push(endpoint_origin);
    } else {
        // An entry for the other callback purpose must not authorize CIBA.
        config.realms[0]
            .client_callback_destinations
            .backchannel_logout
            .allowed_origins
            .push(endpoint_origin);
    }
    let (app, token_path, state) = setup_with_config(config).await;
    let mut client = ciba_client("ciba-client");
    state.repo.update_client(&client).await.unwrap();
    state
        .repo
        .create_user(&verified_user("ciba-ping-user", "ciba-ping@example.com"))
        .await
        .unwrap();
    let notification_token = "notify-token_123";
    assert!(
        post_form(
            app.clone(),
            &state.paths.backchannel_authentication,
            format!("client_id=ciba-client&client_secret=secret&login_hint=ciba-ping%40example.com&scope=openid&client_notification_token={notification_token}"),
        )
        .await
        .status()
        .is_client_error()
    );
    client.backchannel_client_notification_endpoint = Some(endpoint);
    state.repo.update_client(&client).await.unwrap();
    for invalid_form in [
        "client_id=ciba-client&client_secret=secret&login_hint=ciba-ping%40example.com&scope=openid",
        "client_id=ciba-client&client_secret=secret&login_hint=ciba-ping%40example.com&scope=openid&client_notification_token=bad%20token",
    ] {
        assert!(
            post_form(
                app.clone(),
                &state.paths.backchannel_authentication,
                invalid_form.to_string(),
            )
            .await
            .status()
            .is_client_error()
        );
    }
    let too_long_token = "a".repeat(1025);
    assert!(
        post_form(
            app.clone(),
            &state.paths.backchannel_authentication,
            format!("client_id=ciba-client&client_secret=secret&login_hint=ciba-ping%40example.com&scope=openid&client_notification_token={too_long_token}"),
        )
        .await
        .status()
        .is_client_error()
    );
    let response = post_form(
        app.clone(),
        &state.paths.backchannel_authentication,
        format!("client_id=ciba-client&client_secret=secret&login_hint=ciba-ping%40example.com&scope=openid&client_notification_token={notification_token}"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let auth_req_id = json["auth_req_id"].as_str().unwrap();
    let session = create_session(&state, "ciba-ping-user", (15, 1), &[]).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "{}/{}",
            state.paths.backchannel_authentication,
            if denied { "deny" } else { "approve" }
        ))
        .header("Content-Type", "application/json")
        .header(
            axum::http::header::COOKIE,
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(
            serde_json::json!({ "auth_req_id": auth_req_id, "user_id": "ciba-ping-user" })
                .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["approved"], !denied);

    let stored = state
        .repo
        .get_backchannel_authentication_grant(&util::sha256_base64url(auth_req_id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.approved_at.is_some(), !denied);
    assert_eq!(stored.denied_at.is_some(), denied);
    assert_eq!(stored.client_notification_token, None);
    if denied {
        let response = post_form(
            app.clone(),
            &token_path,
            format!(
                "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-client&client_secret=secret&auth_req_id={auth_req_id}"
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "access_denied");
    }
    if authorized {
        // Require the actual POST before checking the redirect target.
        for _ in 0..100 {
            if !captured.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(captured.lock().unwrap().len(), 1);
        assert_eq!(captured.lock().unwrap()[0].0["auth_req_id"], auth_req_id);
        assert_eq!(
            captured.lock().unwrap()[0].1.as_deref(),
            Some("Bearer notify-token_123")
        );
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(captured.lock().unwrap().len(), usize::from(authorized));
    assert_eq!(target_requests.load(Ordering::SeqCst), 0);
    redirect_task.abort();
    target_task.abort();
}

pub(super) async fn resource_bound_polling_flow(ciba: bool, require_proof: bool) {
    let mut config = test_helpers::test_config();
    let oauth = &mut config.realms[0].protocols.oauth;
    oauth.device_authorization.enabled = true;
    oauth.ciba.enabled = true;
    oauth.dpop.enabled = true;
    let mut target = test_server("api://bound", &["read", "openid"], "unused");
    target.require_sender_constraint = require_proof;
    oauth.resource_servers = vec![target, test_server("api://other", &["read"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    let mut client = if ciba {
        ciba_client("ciba-client")
    } else {
        device_test_client("bound-device", "bound-device")
    };
    client.grant_types.push("refresh_token".into());
    if ciba {
        state.repo.update_client(&client).await.unwrap();
    } else {
        state.repo.create_client(&client).await.unwrap();
    }
    state
        .repo
        .create_user(&verified_user("bound-user", "bound@example.com"))
        .await
        .unwrap();
    let initiation_path = if ciba {
        &state.paths.backchannel_authentication
    } else {
        &state.paths.device_authorization
    };
    let client_form = if ciba {
        "client_id=ciba-client&client_secret=secret"
    } else {
        "client_id=bound-device"
    };
    let initiation = format!("{client_form}&login_hint=bound%40example.com");
    for suffix in [
        "scope=read",
        "scope=read&resource=https://api.example.com/unknown",
        "scope=admin&resource=https://api.example.com/bound",
    ] {
        let response = post_form(
            app.clone(),
            initiation_path,
            format!("{initiation}&{suffix}"),
        )
        .await;
        assert!(
            response.status().is_client_error(),
            "invalid initiation accepted: {suffix}"
        );
    }
    // Even a sender-constrained target is selectable without proof at initiation.
    let response = post_form(
        app.clone(),
        initiation_path,
        format!("{initiation}&scope=read%20openid&resource=https://api.example.com/bound"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let authorization = json_body(response).await;
    let secret = authorization[if ciba { "auth_req_id" } else { "device_code" }]
        .as_str()
        .unwrap();
    let secret_hash = util::sha256_base64url(secret);
    let poll = if ciba {
        format!("grant_type=urn:openid:params:grant-type:ciba&{client_form}&auth_req_id={secret}")
    } else {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&{client_form}&device_code={secret}"
        )
    };
    assert_eq!(
        post_token_status(app.clone(), &token_path, poll.clone()).await,
        StatusCode::BAD_REQUEST
    );
    if !ciba {
        let page = get_response(
            app.clone(),
            authorization["verification_uri_complete"].as_str().unwrap(),
        )
        .await;
        assert_eq!(page.status(), StatusCode::OK);
        let html = String::from_utf8(
            page.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("Resource: https://api.example.com/bound"));
        assert!(html.contains("read openid"));
    }
    let session = create_session(&state, "bound-user", (15, 1), &[]).await;
    let approval = if ciba {
        serde_json::json!({"auth_req_id": secret, "user_id": "bound-user", "resource": "https://api.example.com/other", "scope": "admin", "audience": "api://other"})
    } else {
        serde_json::json!({"user_code": authorization["user_code"], "resource": "https://api.example.com/other", "scope": "admin", "audience": "api://other"})
    };
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("{initiation_path}/approve"))
        .header("Content-Type", "application/json")
        .header(
            "Cookie",
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(approval.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::OK
    );
    for suffix in [
        "resource=https://api.example.com/other",
        "audience=api://other",
        "scope=admin",
        "scope=read%20openid%20admin",
    ] {
        assert!(
            post_token_status(app.clone(), &token_path, format!("{poll}&{suffix}"))
                .await
                .is_client_error()
        );
    }
    // Reopening the policy over the same durable grant must check the current
    // registration, audience, ceiling, and sender requirement before consumption.
    for mutation in 0..4 {
        let mut changed = state.config.clone();
        let servers = &mut changed.realms[0].protocols.oauth.resource_servers;
        match mutation {
            0 => servers.clear(),
            1 => servers[0].audience = "api://replacement".into(),
            2 => servers[0].scopes = vec!["unrelated".into()],
            _ => servers[0].require_sender_constraint = true,
        }
        let changed_app = app_with_config(changed, &state);
        assert!(
            post_token_status(changed_app, &token_path, poll.clone())
                .await
                .is_client_error()
        );
    }
    if require_proof {
        assert_eq!(
            post_token_status(app.clone(), &token_path, poll.clone()).await,
            StatusCode::UNAUTHORIZED
        );
        let forged = Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("x-qid-mtls-x5t-s256", "forged-certificate")
            .body(Body::from(poll.clone()))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(forged).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let (resource, audience, scopes, consumed) = if ciba {
        let grant = state
            .repo
            .get_backchannel_authentication_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap();
        (grant.resource, grant.audience, grant.scopes, grant.consumed)
    } else {
        let grant = state
            .repo
            .get_device_authorization_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap();
        (grant.resource, grant.audience, grant.scopes, grant.consumed)
    };
    assert_eq!(resource, ["https://api.example.com/bound"]);
    assert_eq!(audience, ["api://bound"]);
    assert_eq!(scopes, ["read", "openid"]);
    assert!(!consumed, "refusals consumed the approved grant");
    // Cover omitted and explicit matching target/audience, plus valid downscope.
    let token_body = if require_proof {
        format!("{poll}&scope=read&resource=https://api.example.com/bound&audience=api://bound")
    } else {
        poll.clone()
    };
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded");
    if require_proof {
        request = request.header("DPoP", build_dpop_proof("bound-poll-issue"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(token_body)).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let token = json_body(response).await;
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
    assert_eq!(
        token["scope"],
        if require_proof { "read" } else { "read openid" }
    );
    if require_proof {
        assert!(claims.extra["cnf"]["jkt"].is_string());
    }
    if ciba {
        let id = decode_claims(&state, token["id_token"].as_str().unwrap());
        assert_eq!(id.aud, Some(Audience::Single("ciba-client".into())));
    }
    assert_eq!(
        post_token_status(app.clone(), &token_path, poll).await,
        StatusCode::UNAUTHORIZED
    );
    let refresh = format!(
        "grant_type=refresh_token&{client_form}&refresh_token={}",
        token["refresh_token"].as_str().unwrap()
    );
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded");
    if require_proof {
        request = request.header("DPoP", build_dpop_proof("bound-poll-refresh"));
    }
    let response = app
        .oneshot(request.body(Body::from(refresh)).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let refreshed = json_body(response).await;
    let claims = decode_claims(&state, refreshed["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
}
