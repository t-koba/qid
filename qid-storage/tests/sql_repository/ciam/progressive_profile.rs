use super::super::*;

async fn assert_ciam_progressive_profile_owner_conflict(
    repo: &(impl RealmRepository + ClientRepository + UserRepository + CiamRepository),
) {
    for (realm, user) in [("team_blue", "person"), ("team", "blue_person")] {
        repo.create_realm(
            &"tenant-profile".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
        repo.create_user(&User {
            id: user.to_string(),
            realm_id: realm.to_string(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    }
    let mut incumbent = CiamProgressiveProfile {
        id: "team_blue_person".to_string(),
        realm_id: "team_blue".to_string(),
        user_id: "person".to_string(),
        profile_json: serde_json::json!({"name": "Original"}),
        passwordless_migrated_at: None,
        created_at: 100,
        updated_at: 100,
    };
    repo.store_ciam_progressive_profile(&incumbent)
        .await
        .unwrap();
    incumbent.profile_json = serde_json::json!({"name": "Updated"});
    incumbent.passwordless_migrated_at = Some(200);
    incumbent.updated_at = 200;
    repo.store_ciam_progressive_profile(&incumbent)
        .await
        .unwrap();
    let mut incoming = CiamProgressiveProfile {
        realm_id: "team".to_string(),
        user_id: "blue_person".to_string(),
        profile_json: serde_json::json!({"name": "Other owner"}),
        ..incumbent.clone()
    };
    assert!(matches!(
        repo.store_ciam_progressive_profile(&incoming).await,
        Err(qid_core::error::QidError::Conflict { .. })
    ));
    assert_eq!(
        repo.get_ciam_progressive_profile(&"team_blue".into(), "person")
            .await
            .unwrap(),
        Some(incumbent.clone())
    );
    assert!(
        repo.get_ciam_progressive_profile(&"team".into(), "blue_person")
            .await
            .unwrap()
            .is_none()
    );

    // An existing owner cannot silently replace its profile's identity either.
    let changed_id = CiamProgressiveProfile {
        id: "replacement-id".to_string(),
        ..incumbent.clone()
    };
    assert!(matches!(
        repo.store_ciam_progressive_profile(&changed_id).await,
        Err(qid_core::error::QidError::Conflict { .. })
    ));
    incoming.id = "4:teamblue_person".to_string();
    repo.store_ciam_progressive_profile(&incoming)
        .await
        .unwrap();
    assert_eq!(
        repo.get_ciam_progressive_profile(&"team".into(), "blue_person")
            .await
            .unwrap(),
        Some(incoming)
    );
    assert_eq!(
        repo.get_ciam_progressive_profile(&"team_blue".into(), "person")
            .await
            .unwrap(),
        Some(incumbent)
    );
}

async fn assert_ciam_progressive_profile_colon_key(
    repo: &(impl RealmRepository + ClientRepository + UserRepository + CiamRepository),
) {
    for (realm, issuer) in [
        ("a:b", "https://first.example.com"),
        ("a", "https://second.example.com"),
    ] {
        repo.create_realm(&"tenant-profile-key".into(), &realm.into(), issuer, None)
            .await
            .unwrap();
    }
    for (user, realm) in [("c", "a:b"), ("b:c", "a")] {
        repo.create_user(&User {
            id: user.to_string(),
            realm_id: realm.to_string(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    }
    let mut first = CiamProgressiveProfile {
        id: "3:a:bc".to_string(),
        realm_id: "a:b".to_string(),
        user_id: "c".to_string(),
        profile_json: serde_json::json!({"owner": "first"}),
        passwordless_migrated_at: None,
        created_at: 100,
        updated_at: 100,
    };
    let second = CiamProgressiveProfile {
        id: "1:ab:c".to_string(),
        realm_id: "a".to_string(),
        user_id: "b:c".to_string(),
        profile_json: serde_json::json!({"owner": "second"}),
        created_at: 100,
        updated_at: 100,
        ..first.clone()
    };
    repo.store_ciam_progressive_profile(&first)
        .await
        .expect("store first colon profile failed");
    repo.store_ciam_progressive_profile(&second)
        .await
        .expect("colon in user ID must not collide with realm separator");
    assert_eq!(
        repo.get_ciam_progressive_profile(&"a:b".into(), "c")
            .await
            .unwrap(),
        Some(first.clone())
    );
    assert_eq!(
        repo.get_ciam_progressive_profile(&"a".into(), "b:c")
            .await
            .unwrap(),
        Some(second.clone())
    );

    first.profile_json = serde_json::json!({"owner": "first-updated"});
    first.updated_at = 200;
    repo.store_ciam_progressive_profile(&first)
        .await
        .expect("same-owner colon profile update failed");
    assert_eq!(
        repo.get_ciam_progressive_profile(&"a".into(), "b:c")
            .await
            .unwrap(),
        Some(second.clone())
    );
    repo.delete_ciam_progressive_profile(&"a:b".into(), "c")
        .await
        .expect("delete first colon profile failed");
    assert!(
        repo.get_ciam_progressive_profile(&"a:b".into(), "c")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        repo.get_ciam_progressive_profile(&"a".into(), "b:c")
            .await
            .unwrap(),
        Some(second)
    );
}

#[tokio::test]
async fn test_sql_ciam_progressive_profile_colon_key() {
    assert_ciam_progressive_profile_colon_key(&sql_repo().await).await;
}

#[tokio::test]
async fn test_file_ciam_progressive_profile_colon_key() {
    assert_ciam_progressive_profile_colon_key(&file_repo("ciam_profile_colon_key").await).await;
}

#[tokio::test]
async fn test_sql_ciam_progressive_profile_owner_conflict() {
    assert_ciam_progressive_profile_owner_conflict(&sql_repo().await).await;
}

#[tokio::test]
async fn test_file_ciam_progressive_profile_owner_conflict() {
    assert_ciam_progressive_profile_owner_conflict(&file_repo("ciam_profile_owner").await).await;
}
