use super::super::*;

fn test_family(
    id: &str,
    user_id: &str,
    realm_id: &str,
    hash: &str,
    issued_at: u64,
    deadline: Option<u64>,
) -> qid_core::models::TokenFamily {
    qid_core::models::TokenFamily {
        client_registration_id: Some("client-1".to_string()),
        userinfo_verified_claims: None,
        id: id.to_string(),
        user_id: user_id.to_string(),
        client_id: "client-1".to_string(),
        realm_id: realm_id.to_string(),
        current_refresh_hash: hash.to_string(),
        scopes: Vec::new(),
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        audience: Vec::new(),
        resource: Vec::new(),
        authorization_details: None,
        sender_constraint: None,
        issued_at,
        refresh_expires_at: deadline,
        session_id: None,
        pairwise_subject: None,
        revoked: false,
    }
}

#[tokio::test]

async fn test_token_family_crud() {
    let repo = sql_repo().await;
    realm_and_user(&repo, "realm-tf", "user-tf", Some("tf@example.com")).await;
    repo.create_client(&sample_cross_realm_client(
        "client-1", "realm-tf", "client-1",
    ))
    .await
    .unwrap();
    repo.create_session(&Session {
        id: "sess-1".into(),
        realm_id: "realm-tf".into(),
        user_id: "user-tf".into(),
        auth_time: 100,
        acr: None,
        amr: vec!["pwd".into()],
        idle_expires_at: 5_000,
        absolute_expires_at: 5_000,
        revoked: false,
        created_at: 100,
        cnf: None,
    })
    .await
    .unwrap();
    let mut family = test_family("tf-1", "user-tf", "realm-tf", "hash1", 1000, Some(4600));
    family.session_id = Some("sess-1".to_string());
    family.scopes = vec!["read".to_string(), "write".to_string()];
    family.auth_time = Some(1234);
    family.acr = Some("urn:qid:acr:password".to_string());
    family.amr = vec!["pwd".to_string()];
    family.audience = vec!["api://orders".to_string()];
    family.resource = vec!["https://api.example.com/orders".to_string()];
    family.authorization_details = Some(serde_json::json!([
        {"type":"payment_initiation","actions":["read"]}
    ]));
    family.sender_constraint = Some(serde_json::json!({"jkt":"refresh-thumbprint"}));
    repo.create_token_family(&family)
        .await
        .expect("create token family failed");
    let fetched = repo
        .get_token_family("tf-1")
        .await
        .unwrap()
        .expect("family not found");
    assert_eq!(fetched.current_refresh_hash, "hash1");
    assert_eq!(
        fetched.scopes,
        vec!["read".to_string(), "write".to_string()]
    );
    assert_eq!(fetched.auth_time, Some(1234));
    assert_eq!(fetched.refresh_expires_at, Some(4600));
    assert_eq!(fetched.session_id, Some("sess-1".to_string()));
    assert_eq!(fetched.acr, Some("urn:qid:acr:password".to_string()));
    assert_eq!(fetched.amr, vec!["pwd".to_string()]);
    assert_eq!(fetched.audience, vec!["api://orders"]);
    assert_eq!(fetched.resource, vec!["https://api.example.com/orders"]);
    assert_eq!(
        fetched.authorization_details,
        Some(serde_json::json!([
            {"type":"payment_initiation","actions":["read"]}
        ]))
    );
    assert_eq!(
        fetched.sender_constraint,
        Some(serde_json::json!({"jkt":"refresh-thumbprint"}))
    );
    repo.update_token_family_refresh_hash("tf-1", "realm-tf", "hash1", "hash2", 4600)
        .await
        .unwrap();
    let updated = repo.get_token_family("tf-1").await.unwrap().unwrap();
    assert_eq!(updated.current_refresh_hash, "hash2");
    assert_eq!(updated.refresh_expires_at, Some(4600));
    repo.revoke_token_family("tf-1", &family.realm_id)
        .await
        .unwrap();
    let revoked = repo.get_token_family("tf-1").await.unwrap().unwrap();
    assert!(revoked.revoked);
}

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
