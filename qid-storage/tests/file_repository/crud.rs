use super::*;

#[tokio::test]
async fn file_session_crud() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();
    let session = Session {
        id: "session-1".to_string(),
        realm_id: "test".to_string(),
        user_id: "user-1".to_string(),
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
    let loaded = repo.get_session("session-1").await.unwrap().unwrap();
    assert_eq!(loaded.user_id, "user-1");
    assert!(!loaded.revoked);
    repo.revoke_session("session-1", None).await.unwrap();
    let after_revoke = repo.get_session("session-1").await.unwrap().unwrap();
    assert!(after_revoke.revoked);
}

#[tokio::test]
async fn file_authorization_code_single_use() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();
    let code = AuthorizationCode {
        client_registration_id: Some("client-1".to_string()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: "code-hash-1".to_string(),
        client_id: "client-1".to_string(),
        user_id: "user-1".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://example.com/cb".to_string(),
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
    repo.create_client(&sample_client("client-1", "test", "client-1"))
        .await
        .unwrap();
    repo.create_authorization_code(&code).await.unwrap();
    let loaded = repo
        .get_authorization_code("code-hash-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.client_id, "client-1");
    repo.mark_authorization_code_used(&code).await.unwrap();
    let second_use = repo.mark_authorization_code_used(&code).await;
    assert!(second_use.is_err(), "second use must be rejected");
}
