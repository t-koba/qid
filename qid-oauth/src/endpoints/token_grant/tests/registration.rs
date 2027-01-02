use super::*;

// Use-side binding of grants to the live client registration: deletion plus
// public-ID reuse must not let the new registration redeem the old one, and
// document rows without a registration fail closed.

fn reuse_code(
    code_hash: String,
    client: &Client,
    user: &User,
    verifier: &str,
    now: u64,
) -> AuthorizationCode {
    AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash,
        client_id: client.client_id.clone(),
        user_id: user.id.clone(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(util::sha256_base64url(verifier)),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 3600,
        used: false,
        redemption: None,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    }
}

fn code_request(code: &str, verifier: &str) -> TokenRequest {
    TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code.to_string()),
        redirect_uri: Some("https://app.example.com/callback".to_string()),
        code_verifier: Some(verifier.to_string()),
        ..Default::default()
    }
}

#[tokio::test]
async fn reregistered_client_cannot_redeem_deleted_client_code() {
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();
    let client_a = refresh_test_client("reg-a", "reuse-client", ClientType::Public, "none");
    repo.create_client(&client_a).await.unwrap();
    let user = refresh_test_user("reuse-user");
    repo.create_user(&user).await.unwrap();
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    // Control: the creating registration redeems its own code.
    let control_code = "reuse-control-code";
    repo.create_authorization_code(&reuse_code(
        util::sha256_base64url(control_code),
        &client_a,
        &user,
        verifier,
        now,
    ))
    .await
    .unwrap();
    authorization_code_grant(
        &state,
        &code_request(control_code, verifier),
        &client_a,
        None,
    )
    .await
    .unwrap();

    // The deleted client's surviving code (by public id) must not redeem
    // under the recreated registration, even though the public client id
    // and the redirect match.
    let code = "reuse-code-value";
    repo.create_authorization_code(&reuse_code(
        util::sha256_base64url(code),
        &client_a,
        &user,
        verifier,
        now,
    ))
    .await
    .unwrap();
    repo.delete_client(&RealmId::from("test"), "reg-a")
        .await
        .unwrap();
    let client_b = refresh_test_client("reg-b", "reuse-client", ClientType::Public, "none");
    repo.create_client(&client_b).await.unwrap();
    let error = authorization_code_grant(&state, &code_request(code, verifier), &client_b, None)
        .await
        .expect_err("recreated registration must not redeem the deleted client's code");
    assert!(
        matches!(error, QidError::Unauthorized { ref message } if message == "invalid code"),
        "code/client mismatch must stay generic, got {error:?}"
    );
}

#[tokio::test]
async fn reregistered_client_cannot_refresh_deleted_client_family() {
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();
    let client_a = refresh_test_client("reg-a", "reuse-client", ClientType::Public, "none");
    repo.create_client(&client_a).await.unwrap();
    let user = refresh_test_user("reuse-user");
    repo.create_user(&user).await.unwrap();
    let mut family = refresh_test_family(
        "reuse-family",
        &user.id,
        &client_a,
        "reuse-jti-1",
        &["api"],
        now,
        now + 3600,
    );
    family.session_id = None;
    repo.create_token_family(&family, None).await.unwrap();
    let token = signed_refresh(&state, &family, "reuse-jti-1");

    repo.delete_client(&RealmId::from("test"), "reg-a")
        .await
        .unwrap();
    let client_b = refresh_test_client("reg-b", "reuse-client", ClientType::Public, "none");
    repo.create_client(&client_b).await.unwrap();
    // The registration check precedes the revoked check, so the refusal
    // names the registration binding rather than the deletion sweep.
    let error = grant_refresh(&state, token, &client_b, None, None)
        .await
        .expect_err("recreated registration must not refresh the deleted client's family");
    assert!(
        matches!(error, QidError::Unauthorized { ref message }
            if message == "refresh token was not issued to authenticated client"),
        "refresh must refuse on the registration binding, got {error:?}"
    );
}

#[tokio::test]
async fn document_code_without_registration_is_refused_for_original_client() {
    let path = std::env::temp_dir().join(format!("qid_oauth_document_{}.json", ulid::Ulid::new()));
    let path_str = path.to_str().unwrap().to_string();
    let client_id = "document-client";
    let code = "document-code-value";
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_hash = util::sha256_base64url(code);
    {
        let repo = std::sync::Arc::new(FileRepository::new(&path_str).await.unwrap());
        repo.migrate().await.unwrap();
        create_test_realm(&repo, "test", "https://id.example.com").await;
        let client = refresh_test_client("document-id", client_id, ClientType::Public, "none");
        repo.create_client(&client).await.unwrap();
        let user = refresh_test_user("document-user");
        repo.create_user(&user).await.unwrap();
        let now = util::now_seconds();
        repo.create_authorization_code(&reuse_code(
            code_hash.clone(),
            &client,
            &user,
            verifier,
            now,
        ))
        .await
        .unwrap();
    }
    // A document identity must not match the registered client.
    let raw = std::fs::read_to_string(&path).unwrap();
    let mut store: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let codes = store
        .get_mut("store")
        .and_then(|document| document.get_mut("authorization_codes"))
        .and_then(|value| value.as_object_mut())
        .expect("file store must persist authorization codes");
    let stored = codes
        .get_mut(code_hash.as_str())
        .expect("created code must be persisted");
    stored["client_registration_id"] = serde_json::Value::Null;
    assert_eq!(stored["used"], serde_json::Value::Bool(false));
    std::fs::write(&path, serde_json::to_string_pretty(&store).unwrap()).unwrap();

    let repo = std::sync::Arc::new(FileRepository::new(&path_str).await.unwrap());
    repo.migrate().await.unwrap();
    let state = std::sync::Arc::new(
        SharedState::new(
            test_helpers::test_config(),
            repo.clone(),
            std::sync::Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests")),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let client = repo
        .get_client_by_client_id(&RealmId::from("test"), client_id)
        .await
        .unwrap()
        .expect("original client row still exists");
    let error = authorization_code_grant(&state, &code_request(code, verifier), &client, None)
        .await
        .expect_err("document code without registration must fail closed");
    assert!(
        matches!(error, QidError::Unauthorized { ref message } if message == "invalid code"),
        "document refusal must stay generic, got {error:?}"
    );
}
