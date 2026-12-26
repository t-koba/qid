use qid_core::models::{AccessToken, TokenFormat};

pub fn access_token() -> AccessToken {
    AccessToken {
        jti: "token-b".into(),
        family_id: None,
        user_id: "user-b".into(),
        client_id: "client-b".into(),
        client_registration_id: None,
        realm_id: "b".into(),
        scopes: vec!["read".into()],
        audience: vec!["api".into()],
        resource: vec!["https://api.example.com".into()],
        authorization_details: Some(serde_json::json!([{"type": "example"}])),
        cnf: Some(serde_json::json!({"jkt": "thumbprint"})),
        auth_time: Some(100),
        acr: Some("password".into()),
        amr: vec!["pwd".into()],
        nonce: Some("nonce".into()),
        sender_constraint: Some(serde_json::json!({"jkt": "thumbprint"})),
        pairwise_subject: Some("pairwise-user-a".into()),
        token_format: TokenFormat::Jwt,
        expires_at: 200,
        revoked: false,
        issued_at: 100,
    }
}
