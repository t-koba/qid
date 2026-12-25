use super::*;

#[tokio::test]
async fn concurrent_authorization_code_use_detected() {
    let (_state, repo) = setup_state().await;
    let code_hash = "concurrent-double-spend-hash";
    let now = util::now_seconds();
    let client = refresh_test_client("client-id-record", "client-id", ClientType::Public, "none");
    repo.create_client(&client).await.unwrap();
    let auth_code = AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: code_hash.to_string(),
        client_id: "client-id".to_string(),
        user_id: "user-id".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: None,
        code_challenge_method: None,
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 3600,
        used: false,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    };
    repo.create_authorization_code(&auth_code).await.unwrap();

    let r1 = repo.mark_authorization_code_used(&auth_code);
    let r2 = repo.mark_authorization_code_used(&auth_code);
    let (r1, r2) = tokio::join!(r1, r2);

    assert!(r1.is_ok() || r2.is_ok(), "at least one call must succeed");
    assert!(
        r1.is_err() || r2.is_err(),
        "at least one call must be rejected"
    );
    if let Err(e) = &r1 {
        assert!(
            matches!(e, QidError::BadRequest { .. }),
            "failure must be BadRequest, got {e:?}"
        );
    }
    if let Err(e) = &r2 {
        assert!(
            matches!(e, QidError::BadRequest { .. }),
            "failure must be BadRequest, got {e:?}"
        );
    }
}

#[tokio::test]
async fn concurrent_par_request_use_detected() {
    let (_state, repo) = setup_state().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:concurrent-par";
    let now = util::now_seconds();
    let client = refresh_test_client(
        "par-client-record",
        "par-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let par = ParRequest {
        client_registration_id: Some(client.id.clone()),
        request_uri: request_uri.to_string(),
        client_id: "par-client".to_string(),
        realm_id: "test".to_string(),
        params_json: serde_json::json!({ "client_id": "par-client" }),
        expires_at: now + 3600,
        used: false,
        created_at: now,
    };
    repo.store_par_request(&par).await.unwrap();

    let r1 = repo.mark_par_request_used(request_uri);
    let r2 = repo.mark_par_request_used(request_uri);
    let (r1, r2) = tokio::join!(r1, r2);

    assert!(r1.is_ok() || r2.is_ok(), "at least one call must succeed");
    assert!(
        r1.is_err() || r2.is_err(),
        "at least one call must be rejected"
    );
    if let Err(e) = &r1 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
    if let Err(e) = &r2 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
}

#[tokio::test]
async fn concurrent_device_code_consumption_detected() {
    let (_state, repo) = setup_state().await;
    let device_code_hash = "concurrent-device-code-hash";
    let now = util::now_seconds();
    let client = refresh_test_client(
        "device-client-record",
        "device-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let grant = DeviceAuthorizationGrant {
        client_registration_id: Some(client.id.clone()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: device_code_hash.to_string(),
        user_code: "CONCURRENT".to_string(),
        client_id: "device-client".to_string(),
        realm_id: "test".to_string(),
        scopes: vec!["openid".to_string()],
        user_id: None,
        expires_at: now + 3600,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: now,
    };
    repo.store_device_authorization_grant(&grant).await.unwrap();

    let r1 = repo.consume_device_authorization_grant(device_code_hash);
    let r2 = repo.consume_device_authorization_grant(device_code_hash);
    let (r1, r2) = tokio::join!(r1, r2);

    assert!(r1.is_ok() || r2.is_ok(), "at least one call must succeed");
    assert!(
        r1.is_err() || r2.is_err(),
        "at least one call must be rejected"
    );
    if let Err(e) = &r1 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
    if let Err(e) = &r2 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
}

#[tokio::test]
async fn concurrent_ciba_grant_consumption_detected() {
    let (_state, repo) = setup_state().await;
    let auth_req_id_hash = "concurrent-ciba-hash";
    let now = util::now_seconds();
    let client = refresh_test_client(
        "ciba-client-record",
        "ciba-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let grant = BackchannelAuthenticationGrant {
        client_registration_id: Some(client.id.clone()),
        resource: Vec::new(),
        audience: Vec::new(),
        auth_req_id_hash: auth_req_id_hash.to_string(),
        client_id: "ciba-client".to_string(),
        realm_id: "test".to_string(),
        login_hint: "user@example.com".to_string(),
        binding_message: None,
        scopes: vec!["openid".to_string()],
        user_id: None,
        expires_at: now + 3600,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        client_notification_token: None,
        created_at: now,
    };
    repo.store_backchannel_authentication_grant(&grant)
        .await
        .unwrap();

    let r1 = repo.consume_backchannel_authentication_grant(auth_req_id_hash);
    let r2 = repo.consume_backchannel_authentication_grant(auth_req_id_hash);
    let (r1, r2) = tokio::join!(r1, r2);

    assert!(r1.is_ok() || r2.is_ok(), "at least one call must succeed");
    assert!(
        r1.is_err() || r2.is_err(),
        "at least one call must be rejected"
    );
    if let Err(e) = &r1 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
    if let Err(e) = &r2 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
}

#[tokio::test]
async fn concurrent_session_creation_detected() {
    let (_state, repo) = setup_state().await;
    let now = util::now_seconds();
    let session = qid_core::models::Session {
        id: "concurrent-session-id".to_string(),
        realm_id: "test".to_string(),
        user_id: "user-id".to_string(),
        auth_time: now,
        acr: None,
        amr: Vec::new(),
        absolute_expires_at: now + 3600,
        idle_expires_at: now + 900,
        revoked: false,
        created_at: now,
        cnf: None,
    };
    repo.create_session(&session).await.unwrap();

    let r1 = repo.create_session(&session);
    let r2 = repo.create_session(&session);
    let (r1, r2) = tokio::join!(r1, r2);

    assert!(
        r1.is_err() || r2.is_err(),
        "duplicate session creation must be rejected"
    );
}
