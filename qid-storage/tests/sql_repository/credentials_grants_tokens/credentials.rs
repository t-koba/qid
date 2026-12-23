use super::super::*;

#[tokio::test]

async fn test_password_credential_crud() {
    let repo = sql_repo().await;
    realm_and_user(&repo, "realm-p", "user-pwd", Some("pwd@example.com")).await;
    let cred = PasswordCredential {
        user_id: "user-pwd".to_string(),
        hash: "$argon2id$v=19$m=19456,t=2,p=1$testhash".to_string(),
        algorithm: "argon2id".to_string(),
    };
    repo.store_password_credential(&cred)
        .await
        .expect("store credential failed");
    let fetched = repo
        .get_password_credential("user-pwd")
        .await
        .unwrap()
        .expect("credential not found");
    assert_eq!(fetched.algorithm, "argon2id");

    let updated = PasswordCredential {
        user_id: "user-pwd".to_string(),
        hash: "$argon2id$v=19$m=19456,t=2,p=1$updatedhash".to_string(),
        algorithm: "argon2id".to_string(),
    };
    repo.store_password_credential(&updated)
        .await
        .expect("update credential failed");
    let fetched = repo
        .get_password_credential("user-pwd")
        .await
        .unwrap()
        .expect("updated credential not found");
    assert_eq!(fetched.hash, updated.hash);
}

#[tokio::test]

async fn test_session_crud() {
    let repo = sql_repo().await;
    realm_and_user(&repo, "realm-s", "user-sess", Some("sess@example.com")).await;
    let session = Session {
        id: "sess-1".to_string(),
        realm_id: "realm-s".to_string(),
        user_id: "user-sess".to_string(),
        auth_time: 1000,
        acr: Some("urn:qid:acr:password".to_string()),
        amr: vec!["pwd".to_string()],
        idle_expires_at: 2000,
        absolute_expires_at: 10000,
        revoked: false,
        created_at: 1000,
        cnf: None,
    };
    repo.create_session(&session)
        .await
        .expect("create session failed");
    let fetched = repo
        .get_session("sess-1")
        .await
        .unwrap()
        .expect("session not found");
    assert_eq!(fetched.user_id, "user-sess");
    repo.revoke_session("sess-1", None).await.unwrap();
    let after_revoke = repo.get_session("sess-1").await.unwrap().unwrap();
    assert!(after_revoke.revoked);
}

#[tokio::test]

async fn test_authorization_code_crud() {
    let repo = sql_repo().await;
    realm_and_user(&repo, "realm-ac", "user-1", None).await;
    repo.create_client(&sample_cross_realm_client(
        "client-1", "realm-ac", "client-1",
    ))
    .await
    .unwrap();
    let code = AuthorizationCode {
        client_registration_id: Some("client-1".to_string()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: "abc123".to_string(),
        client_id: "client-1".to_string(),
        user_id: "user-1".to_string(),
        realm_id: "realm-ac".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: Some("state-1".to_string()),
        nonce: Some("nonce-1".to_string()),
        auth_time: Some(900),
        acr: Some("urn:qid:acr:password".to_string()),
        amr: vec!["pwd".to_string()],
        code_challenge: Some("challenge".to_string()),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string(), "profile".to_string()],
        resource: vec!["https://api.example.com".to_string()],
        authorization_details: Some(serde_json::json!([{"type":"payment"}])),
        expires_at: 2000,
        used: false,
        created_at: 1000,
        session_id: None,
        dpop_jkt: None,
    };
    repo.create_authorization_code(&code)
        .await
        .expect("create auth code failed");
    let fetched = repo
        .get_authorization_code("abc123")
        .await
        .unwrap()
        .expect("code not found");
    assert_eq!(fetched.scopes, vec!["openid", "profile"]);
    assert_eq!(fetched.state.as_deref(), Some("state-1"));
    assert_eq!(fetched.nonce.as_deref(), Some("nonce-1"));
    assert_eq!(fetched.auth_time, Some(900));
    assert_eq!(fetched.acr.as_deref(), Some("urn:qid:acr:password"));
    assert_eq!(fetched.amr, vec!["pwd"]);
    assert_eq!(fetched.resource, vec!["https://api.example.com"]);
    assert_eq!(
        fetched.authorization_details,
        Some(serde_json::json!([{"type":"payment"}]))
    );
    repo.mark_authorization_code_used(&code).await.unwrap();
    let used = repo
        .get_authorization_code("abc123")
        .await
        .unwrap()
        .unwrap();
    assert!(used.used);
}
