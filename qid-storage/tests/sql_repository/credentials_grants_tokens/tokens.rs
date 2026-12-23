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

#[tokio::test]

async fn sql_totp_step_consumption_single_winner() {
    let repo = sql_repo().await;
    realm_and_user(&repo, "realm-totp", "user-totp", None).await;
    let credential = TotpCredential {
        id: "totp-1".to_string(),
        user_id: "user-totp".to_string(),
        secret: "JBSWY3DPEHPK3PXP".to_string(),
        algorithm: "SHA1".to_string(),
        digits: 6,
        period: 30,
        enabled: true,
        last_used_step: None,
        created_at: 1000,
    };
    repo.store_totp_credential(&credential).await.unwrap();
    // Two claims for the same step race; exactly one wins.
    let r1 = repo.consume_totp_step(&credential, 100);
    let r2 = repo.consume_totp_step(&credential, 100);
    let (r1, r2) = tokio::join!(r1, r2);
    assert!(r1.unwrap() ^ r2.unwrap(), "exactly one step claim must win");
    // A consumed step never wins again; a later step still advances.
    assert!(!repo.consume_totp_step(&credential, 100).await.unwrap());
    assert!(repo.consume_totp_step(&credential, 101).await.unwrap());
    // Unknown credentials fail closed without persisting anything.
    assert!(
        !repo
            .consume_totp_step(
                &TotpCredential {
                    id: "totp-missing".into(),
                    ..credential.clone()
                },
                1
            )
            .await
            .unwrap()
    );
    // Re-storing (enrollment confirmation) upserts instead of conflicting.
    let confirmed = repo
        .get_totp_credential("user-totp")
        .await
        .unwrap()
        .unwrap();
    repo.store_totp_credential(&confirmed).await.unwrap();
    let stored = repo
        .get_totp_credential("user-totp")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.last_used_step, Some(101));
    assert_eq!(stored.created_at, 1000);
}

#[tokio::test]

async fn sql_refresh_rotation_single_winner() {
    let repo = sql_repo().await;
    realm_and_user(&repo, "realm-race", "user-race", None).await;
    let now = qid_core::util::now_seconds();
    repo.create_client(&sample_cross_realm_client(
        "client-1",
        "realm-race",
        "client-1",
    ))
    .await
    .unwrap();
    let family = test_family("tf-race", "user-race", "realm-race", "hash-v0", now, None);
    repo.create_token_family(&family).await.unwrap();
    // Both requests read "hash-v0" before either update (barrier after read).
    let r1 =
        repo.update_token_family_refresh_hash("tf-race", "realm-race", "hash-v0", "hash-v1", 7000);
    let r2 =
        repo.update_token_family_refresh_hash("tf-race", "realm-race", "hash-v0", "hash-v2", 7000);
    let (r1, r2) = tokio::join!(r1, r2);
    assert!(
        r1.is_ok() ^ r2.is_ok(),
        "exactly one overlapping rotation must win, got {r1:?} / {r2:?}"
    );
    // Stale expected hash must not rotate again.
    let stale = repo
        .update_token_family_refresh_hash("tf-race", "realm-race", "hash-v0", "hash-v3", 7000)
        .await;
    assert!(stale.is_err(), "stale expected hash must be rejected");
    let stored = repo.get_token_family("tf-race").await.unwrap().unwrap();
    assert_eq!(
        stored.refresh_expires_at,
        Some(7000),
        "rotation must pin the deadline"
    );
}

#[tokio::test]

async fn sql_refresh_rotation_revoked_stays_revoked() {
    let repo = sql_repo().await;
    realm_and_user(&repo, "realm-rev", "user-rev", None).await;
    let now = qid_core::util::now_seconds();
    repo.create_client(&sample_cross_realm_client(
        "client-1",
        "realm-rev",
        "client-1",
    ))
    .await
    .unwrap();
    let family = test_family("tf-revoked", "user-rev", "realm-rev", "hash-v0", now, None);
    repo.create_token_family(&family).await.unwrap();
    repo.revoke_token_family("tf-revoked", &family.realm_id)
        .await
        .unwrap();
    // Revoking twice stays idempotent for concurrent reuse handling.
    repo.revoke_token_family("tf-revoked", &family.realm_id)
        .await
        .unwrap();
    let result = repo
        .update_token_family_refresh_hash("tf-revoked", "realm-rev", "hash-v0", "hash-v1", 7000)
        .await;
    assert!(
        result.is_err(),
        "no successful consumption after revocation"
    );
}
