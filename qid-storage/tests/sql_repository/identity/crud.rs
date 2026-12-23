use super::*;

#[tokio::test]
async fn test_realm_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-a".into(),
        "https://id.example.com/realms/a",
        Some("Realm A"),
    )
    .await
    .expect("create realm failed");
    let issuer = repo
        .get_realm_issuer(&"realm-a".into())
        .await
        .unwrap()
        .expect("realm not found");
    assert_eq!(issuer, "https://id.example.com/realms/a");
}

#[tokio::test]
async fn test_user_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-u".into(),
        "https://id.example.com/realms/u",
        None,
    )
    .await
    .unwrap();
    let user = User {
        id: "user-1".to_string(),
        realm_id: "realm-u".to_string(),
        email: Some("test@example.com".to_string()),
        email_verified: true,
        display_name: Some("Test User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await.expect("create user failed");
    let fetched = repo
        .get_user_by_id("user-1")
        .await
        .unwrap()
        .expect("user not found");
    assert_eq!(fetched.email, Some("test@example.com".to_string()));
    assert!(fetched.email_verified);
    let by_email = repo
        .get_user_by_email(&"realm-u".into(), "test@example.com")
        .await
        .unwrap();
    assert!(by_email.is_some());
}
