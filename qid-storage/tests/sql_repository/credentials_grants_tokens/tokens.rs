use super::super::*;

#[tokio::test]

async fn test_access_token_crud() {
    let repo = sql_repo().await;
    realm_and_user(&repo, "realm-at", "user-at", Some("at@example.com")).await;
    let token = AccessToken {
        jti: "jti-1".to_string(),
        family_id: None,
        user_id: "user-at".to_string(),
        client_id: "client-1".to_string(),
        client_registration_id: None,
        realm_id: "realm-at".to_string(),
        scopes: vec!["api".to_string()],
        audience: vec!["client-1".to_string()],
        resource: vec!["https://api.example.com".to_string()],
        authorization_details: Some(serde_json::json!([{"type":"account_information"}])),
        cnf: Some(serde_json::json!({"jkt":"thumbprint"})),
        auth_time: Some(900),
        acr: Some("urn:qid:acr:phishing-resistant".to_string()),
        amr: vec!["webauthn".to_string()],
        nonce: Some("nonce-1".to_string()),
        sender_constraint: Some(serde_json::json!({"jkt":"thumbprint"})),
        pairwise_subject: None,
        token_format: qid_core::models::TokenFormat::Jwt,
        expires_at: 2000,
        revoked: false,
        issued_at: 1000,
    };
    repo.create_access_token(&token)
        .await
        .expect("create access token failed");
    let fetched = repo
        .get_access_token("jti-1")
        .await
        .unwrap()
        .expect("token not found");
    assert_eq!(fetched.scopes, vec!["api"]);
    assert_eq!(fetched.audience, vec!["client-1"]);
    assert_eq!(fetched.resource, vec!["https://api.example.com"]);
    assert_eq!(
        fetched.authorization_details,
        Some(serde_json::json!([{"type":"account_information"}]))
    );
    assert_eq!(fetched.cnf, Some(serde_json::json!({"jkt":"thumbprint"})));
    assert_eq!(fetched.auth_time, Some(900));
    assert_eq!(
        fetched.acr.as_deref(),
        Some("urn:qid:acr:phishing-resistant")
    );
    assert_eq!(fetched.amr, vec!["webauthn"]);
    assert_eq!(fetched.nonce.as_deref(), Some("nonce-1"));
    assert_eq!(
        fetched.sender_constraint,
        Some(serde_json::json!({"jkt":"thumbprint"}))
    );
    assert_eq!(fetched.token_format, qid_core::models::TokenFormat::Jwt);
    repo.revoke_access_token("jti-1", "realm-at").await.unwrap();
    let revoked = repo.get_access_token("jti-1").await.unwrap().unwrap();
    assert!(revoked.revoked);
}
