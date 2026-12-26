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
