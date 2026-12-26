use super::super::*;

#[tokio::test]
async fn test_device_authorization_grant_crud() {
    let (repo, url) = sql_repo_with_url().await;
    realm_and_user(&repo, "realm-device", "user-device", None).await;

    repo.create_client(&sample_cross_realm_client(
        "device-client",
        "realm-device",
        "device-client",
    ))
    .await
    .unwrap();
    let grant = DeviceAuthorizationGrant {
        client_registration_id: Some("device-client".to_string()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: "device-code-hash".to_string(),
        user_code: "QID-DEVICE".to_string(),
        client_id: "device-client".to_string(),
        realm_id: "realm-device".to_string(),
        scopes: vec!["api".to_string()],
        user_id: None,
        expires_at: 2000,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1000,
    };
    repo.store_device_authorization_grant(&grant)
        .await
        .expect("store device grant failed");

    repo.decide_device_authorization_grant(
        "device-code-hash",
        "QID-DEVICE",
        "user-device",
        1200,
        true,
    )
    .await
    .unwrap();
    let approved = repo
        .get_device_authorization_grant("device-code-hash")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approved.user_id.as_deref(), Some("user-device"));
    assert_eq!(approved.approved_at, Some(1200));
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    sqlx::query("UPDATE device_authorization_grants SET expires_at = -1")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    assert!(
        repo.get_device_authorization_grant("device-code-hash")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn test_backchannel_authentication_grant_crud() {
    let (repo, url) = sql_repo_with_url().await;
    realm_and_user(&repo, "realm-ciba", "user-ciba", None).await;

    repo.create_client(&sample_cross_realm_client(
        "ciba-client",
        "realm-ciba",
        "ciba-client",
    ))
    .await
    .unwrap();
    let grant = BackchannelAuthenticationGrant {
        client_registration_id: Some("ciba-client".to_string()),
        resource: Vec::new(),
        audience: Vec::new(),
        auth_req_id_hash: "auth-req-hash".to_string(),
        client_id: "ciba-client".to_string(),
        realm_id: "realm-ciba".to_string(),
        login_hint: "user@example.com".to_string(),
        binding_message: Some("login-123".to_string()),
        scopes: vec!["openid".to_string()],
        user_id: Some("user-ciba".into()),
        expires_at: 2000,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        client_notification_token: None,
        created_at: 1000,
    };
    repo.store_backchannel_authentication_grant(&grant)
        .await
        .expect("store CIBA grant failed");

    let fetched = repo
        .get_backchannel_authentication_grant("auth-req-hash")
        .await
        .unwrap()
        .expect("CIBA grant not found");
    assert_eq!(fetched.login_hint, "user@example.com");
    assert_eq!(fetched.binding_message.as_deref(), Some("login-123"));
    assert_eq!(fetched.scopes, vec!["openid"]);
    assert!(fetched.approved_at.is_none());
    assert_eq!(fetched.poll_interval_seconds, 5);

    repo.decide_backchannel_authentication_grant("auth-req-hash", "user-ciba", 1500, true)
        .await
        .unwrap();
    let approved = repo
        .get_backchannel_authentication_grant("auth-req-hash")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approved.user_id.as_deref(), Some("user-ciba"));
    assert_eq!(approved.approved_at, Some(1500));
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    sqlx::query("UPDATE backchannel_authentication_grants SET expires_at = -1")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    assert!(
        repo.get_backchannel_authentication_grant("auth-req-hash")
            .await
            .is_err()
    );
}
