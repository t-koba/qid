use super::*;

pub async fn assert_ciam_consent_grant_owner_conflict<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + CiamRepository,
{
    repo.create_realm(
        &"tenant-consent".into(),
        &"realm-consent".into(),
        "https://consent.example.com",
        Some("Consent realm"),
    )
    .await
    .expect("create consent realm failed");
    repo.create_realm(
        &"tenant-consent".into(),
        &"realm-consent-other".into(),
        "https://consent-other.example.com",
        Some("Other consent realm"),
    )
    .await
    .expect("create other consent realm failed");
    for (id, realm) in [
        ("user-consent", "realm-consent"),
        ("user-consent-other", "realm-consent"),
        ("user-consent-realm", "realm-consent-other"),
    ] {
        repo.create_user(&User {
            id: id.to_string(),
            realm_id: realm.to_string(),
            email: Some(format!("{id}@example.com")),
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("create consent user failed");
    }

    repo.create_client(&sample_cross_realm_client(
        "client-consent",
        "realm-consent",
        "client-consent",
    ))
    .await
    .unwrap();
    let grant = CiamConsentGrant {
        client_registration_id: Some("client-consent".to_string()),
        id: "consent-owner-1".to_string(),
        realm_id: "realm-consent".to_string(),
        user_id: "user-consent".to_string(),
        client_id: "client-consent".to_string(),
        granted_claims: vec!["email".to_string()],
        terms_version: Some("2026-06".to_string()),
        granted_at_epoch_seconds: 1_800_000_000,
        revoked: false,
    };
    repo.store_ciam_consent_grant(&grant)
        .await
        .expect("store initial consent grant failed");

    let mut updated = grant.clone();
    updated.granted_claims = vec!["email".to_string(), "profile".to_string()];
    updated.granted_at_epoch_seconds = 1_800_000_050;
    repo.store_ciam_consent_grant(&updated)
        .await
        .expect("same-owner consent update failed");
    assert_eq!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-consent"),
            "user-consent",
            Some("client-consent")
        )
        .await
        .expect("list same-owner consent failed"),
        vec![updated.clone()]
    );

    let mut cross_user = updated.clone();
    cross_user.user_id = "user-consent-other".to_string();
    cross_user.granted_claims = vec!["phone".to_string()];
    let error = repo
        .store_ciam_consent_grant(&cross_user)
        .await
        .expect_err("cross-user consent ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-user reuse must conflict, got {error:?}"
    );

    let other_realm_client = sample_cross_realm_client(
        "other-realm-client",
        "realm-consent-other",
        &updated.client_id,
    );
    repo.create_client(&other_realm_client).await.unwrap();
    let mut cross_realm = updated.clone();
    cross_realm.client_registration_id = Some(other_realm_client.id);
    cross_realm.realm_id = "realm-consent-other".to_string();
    cross_realm.user_id = "user-consent-realm".to_string();
    cross_realm.granted_claims = vec!["phone".to_string()];
    let error = repo
        .store_ciam_consent_grant(&cross_realm)
        .await
        .expect_err("cross-realm consent ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-realm reuse must conflict, got {error:?}"
    );

    let other_client =
        sample_cross_realm_client("other-client-id", &updated.realm_id, "client-other");
    repo.create_client(&other_client).await.unwrap();
    let mut cross_client = updated.clone();
    cross_client.client_registration_id = Some(other_client.id);
    cross_client.client_id = "client-other".to_string();
    cross_client.granted_claims = vec!["phone".to_string()];
    let error = repo
        .store_ciam_consent_grant(&cross_client)
        .await
        .expect_err("cross-client consent ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-client reuse must conflict, got {error:?}"
    );

    assert_eq!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-consent"),
            "user-consent",
            Some("client-consent")
        )
        .await
        .expect("list incumbent consent after collisions failed"),
        vec![updated.clone()]
    );
    assert!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-consent"),
            "user-consent-other",
            Some("client-consent")
        )
        .await
        .expect("list cross-user consent failed")
        .is_empty()
    );
    assert!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-consent-other"),
            "user-consent-realm",
            Some("client-consent")
        )
        .await
        .expect("list cross-realm consent failed")
        .is_empty()
    );
    assert!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-consent"),
            "user-consent",
            Some("client-other")
        )
        .await
        .expect("list cross-client consent failed")
        .is_empty()
    );
}

pub async fn assert_ciam_consent_grant_revoke_idempotent<R>(repo: &R) -> CiamConsentGrant
where
    R: ClientRepository + RealmRepository + UserRepository + CiamRepository,
{
    repo.create_realm(
        &"tenant-consent-revoke".into(),
        &"realm-consent-revoke".into(),
        "https://consent-revoke.example.com",
        Some("Consent revoke realm"),
    )
    .await
    .expect("create consent revoke realm failed");
    repo.create_user(&User {
        id: "user-consent-revoke".to_string(),
        realm_id: "realm-consent-revoke".to_string(),
        email: Some("user-consent-revoke@example.com".to_string()),
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create consent revoke user failed");

    repo.revoke_ciam_consent_grant("consent-revoke-missing", 1_800_000_100)
        .await
        .expect("unknown consent revoke must succeed");
    assert!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-consent-revoke"),
            "user-consent-revoke",
            None
        )
        .await
        .expect("list after unknown consent revoke failed")
        .is_empty(),
        "unknown consent revoke must create no grant"
    );

    repo.create_client(&sample_cross_realm_client(
        "client-consent-revoke",
        "realm-consent-revoke",
        "client-consent-revoke",
    ))
    .await
    .unwrap();
    let grant = CiamConsentGrant {
        client_registration_id: Some("client-consent-revoke".to_string()),
        id: "consent-revoke-1".to_string(),
        realm_id: "realm-consent-revoke".to_string(),
        user_id: "user-consent-revoke".to_string(),
        client_id: "client-consent-revoke".to_string(),
        granted_claims: vec!["email".to_string()],
        terms_version: Some("2026-06".to_string()),
        granted_at_epoch_seconds: 1_800_000_000,
        revoked: false,
    };
    repo.store_ciam_consent_grant(&grant)
        .await
        .expect("store consent grant failed");

    repo.revoke_ciam_consent_grant("consent-revoke-1", 1_800_000_100)
        .await
        .expect("revoke consent grant failed");
    let grants = repo
        .list_ciam_consent_grants(
            &RealmId::from("realm-consent-revoke"),
            "user-consent-revoke",
            Some("client-consent-revoke"),
        )
        .await
        .expect("list revoked consent grant failed");
    assert_eq!(grants.len(), 1, "revocation must keep the incumbent grant");
    assert!(grants[0].revoked, "revocation must mark the grant revoked");

    repo.revoke_ciam_consent_grant("consent-revoke-1", 1_800_000_200)
        .await
        .expect("repeat consent revoke must succeed");
    let grants = repo
        .list_ciam_consent_grants(
            &RealmId::from("realm-consent-revoke"),
            "user-consent-revoke",
            Some("client-consent-revoke"),
        )
        .await
        .expect("list repeat-revoked consent grant failed");
    assert_eq!(grants.len(), 1, "repeat revocation must keep the grant");
    assert!(grants[0].revoked, "incumbent must stay revoked");
    grants.into_iter().next().unwrap()
}
