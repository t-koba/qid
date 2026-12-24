use super::*;

#[tokio::test]
async fn test_client_crud_preserves_token_endpoint_auth_method() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-client".into(),
        "https://id.example.com/realms/client",
        None,
    )
    .await
    .unwrap();

    let client = Client {
        id: "client-1".to_string(),
        realm_id: "realm-client".to_string(),
        client_id: "confidential-app".to_string(),
        client_type: ClientType::Confidential,
        token_endpoint_auth_method: "tls_client_auth".to_string(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: vec![
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_string(),
        ],
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    };

    repo.create_client(&client)
        .await
        .expect("create client failed");

    let fetched = repo
        .get_client_by_client_id(&"realm-client".into(), "confidential-app")
        .await
        .unwrap()
        .expect("client not found");
    assert_eq!(fetched.token_endpoint_auth_method, "tls_client_auth");
    assert_eq!(fetched.client_secret_hash, None);
    assert_eq!(
        fetched.mtls_certificate_thumbprints,
        vec!["AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"]
    );
    assert_eq!(
        fetched.redirect_uris,
        vec!["https://app.example.com/callback"]
    );
    assert_eq!(fetched.grant_types, vec!["authorization_code"]);
}

#[tokio::test]
async fn sql_client_with_malformed_stored_json_is_an_error_not_empty() {
    let url = db_url();
    let repo = SqlRepository::connect(&url)
        .await
        .expect("connect fixture database");
    repo.migrate().await.expect("migrate fixture database");
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-malformed-client".into(),
        "https://id.example.com/realms/malformed-client",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&Client {
        id: "client-malformed".to_string(),
        realm_id: "realm-malformed-client".to_string(),
        client_id: "malformed-app".to_string(),
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".to_string(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    })
    .await
    .expect("create client failed");

    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("connect fixture pool");
    sqlx::query("UPDATE clients SET redirect_uris = 'not json' WHERE id = $1")
        .bind("client-malformed")
        .execute(&pool)
        .await
        .expect("corrupt stored redirect_uris");
    pool.close().await;

    let error = repo
        .get_client_by_client_id(&"realm-malformed-client".into(), "malformed-app")
        .await
        .expect_err("malformed stored JSON must fail closed");
    assert!(
        matches!(error, qid_core::QidError::Storage { .. }),
        "expected a storage error, got {error:?}"
    );
    repo.close().await;
}
