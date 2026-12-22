use super::*;

/// Identity-link deletion is scoped to its owning realm in both backends.
pub async fn assert_ciam_identity_link_ownership<R>(repo: &R)
where
    R: CiamRepository + RealmRepository + UserRepository,
{
    let suffix = ulid::Ulid::new();
    let tenant = TenantId::from(format!("tenant-ciam-link-owner-{suffix}"));
    let realm = RealmId::from(format!("realm-ciam-link-owner-{suffix}"));
    repo.create_realm(
        &tenant,
        &realm,
        "https://ciam-link-owner.example.com",
        Some("CIAM identity-link ownership contract"),
    )
    .await
    .expect("create CIAM identity-link owner realm");
    let user = User {
        id: format!("user-ciam-link-owner-{suffix}"),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    let foreign_user = User {
        id: format!("user-ciam-link-foreign-{suffix}"),
        ..user.clone()
    };
    for owner in [&user, &foreign_user] {
        repo.create_user(owner)
            .await
            .expect("create CIAM identity-link contract user");
    }

    let mut incumbent = CiamIdentityLink {
        id: format!("ciam-link-owner-{suffix}"),
        realm_id: realm.0.clone(),
        user_id: user.id.clone(),
        provider: "example-idp".to_string(),
        external_subject: format!("subject-{suffix}"),
        external_email: Some("original@example.com".to_string()),
        profile_json: serde_json::json!({"name": "Original"}),
        linked_at_epoch_seconds: 100,
        verified: false,
    };
    repo.store_ciam_identity_link(&incumbent)
        .await
        .expect("store initial CIAM identity link");
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &incumbent.id)
            .await
            .expect("get initial CIAM identity link"),
        Some(incumbent.clone())
    );

    incumbent.external_email = Some("updated@example.com".to_string());
    incumbent.profile_json = serde_json::json!({"name": "Updated"});
    repo.store_ciam_identity_link(&incumbent)
        .await
        .expect("same-owner CIAM identity-link contact/profile update");
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &incumbent.id)
            .await
            .expect("get CIAM identity link after contact/profile update"),
        Some(incumbent.clone())
    );

    incumbent.verified = true;
    repo.store_ciam_identity_link(&incumbent)
        .await
        .expect("promote CIAM identity link to verified");
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &incumbent.id)
            .await
            .expect("get CIAM identity link after verified promotion"),
        Some(incumbent.clone())
    );

    incumbent.profile_json = serde_json::json!({"name": "Updated after verification"});
    repo.store_ciam_identity_link(&incumbent)
        .await
        .expect("same-owner CIAM identity-link profile update after promotion");
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &incumbent.id)
            .await
            .expect("get CIAM identity link after verified profile update"),
        Some(incumbent.clone())
    );

    let downgrade = CiamIdentityLink {
        verified: false,
        profile_json: serde_json::json!({"name": "Must not persist"}),
        ..incumbent.clone()
    };
    let error = repo
        .store_ciam_identity_link(&downgrade)
        .await
        .expect_err("verified CIAM identity link must not be downgraded");
    assert!(
        matches!(error, qid_core::error::QidError::BadRequest { .. }),
        "verified downgrade must be refused, got {error:?}"
    );
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &incumbent.id)
            .await
            .expect("get CIAM identity link after refused downgrade"),
        Some(incumbent.clone())
    );

    // Owner mismatch must conflict even when the attempted write also downgrades verification.
    for verified in [false, true] {
        let collision = CiamIdentityLink {
            user_id: foreign_user.id.clone(),
            external_email: Some("foreign@example.com".to_string()),
            profile_json: serde_json::json!({"name": "Foreign replacement"}),
            verified,
            ..incumbent.clone()
        };
        let error = repo
            .store_ciam_identity_link(&collision)
            .await
            .expect_err("cross-owner CIAM identity-link ID reuse must conflict");
        assert!(
            matches!(error, qid_core::error::QidError::Conflict { .. }),
            "cross-owner ID reuse must conflict, got {error:?}"
        );
        assert_eq!(
            repo.get_ciam_identity_link(&realm, &incumbent.id)
                .await
                .expect("get incumbent CIAM identity link after refused replacement"),
            Some(incumbent.clone())
        );
        assert_eq!(
            repo.list_ciam_identity_links(&realm, &user.id)
                .await
                .expect("list incumbent owner's CIAM identity links"),
            vec![incumbent.clone()],
            "refused replacement must preserve the owner's sole link"
        );
        assert!(
            repo.list_ciam_identity_links(&realm, &foreign_user.id)
                .await
                .expect("list foreign user's CIAM identity links")
                .is_empty(),
            "cross-owner ID reuse must not create a foreign user's link"
        );
    }
}

/// Competing verified links must have one unchanged winner and domain-error losers.
pub async fn assert_ciam_identity_link_concurrent_subject<R>(repo: &R)
where
    R: CiamRepository + RealmRepository + UserRepository + Clone + Send + Sync + 'static,
{
    let realm = RealmId("realm-ciam-link-race".to_string());
    repo.create_realm(
        &TenantId("tenant-ciam-link-race".to_string()),
        &realm,
        "https://ciam-link-race.example.com",
        None,
    )
    .await
    .expect("create CIAM identity-link race realm");
    let user = User {
        id: "user-ciam-link-race".to_string(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create CIAM identity-link race user");

    // Release all contenders together, exceeding the SQL pool's ten connections
    // so reads overlap before insertion. This bounded schedule exercises the
    // former check-then-insert race, unlike sequential duplicate assertions.
    const CONTENDERS: usize = 40;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(CONTENDERS));
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..CONTENDERS {
        let repo = repo.clone();
        let barrier = barrier.clone();
        let link = CiamIdentityLink {
            id: format!("ciam-link-race-{index}"),
            realm_id: realm.0.clone(),
            user_id: user.id.clone(),
            provider: "example-idp".to_string(),
            external_subject: "contended-subject".to_string(),
            external_email: Some(format!("contender-{index}@example.com")),
            profile_json: serde_json::json!({"contender": index}),
            linked_at_epoch_seconds: 100 + index as u64,
            verified: true,
        };
        tasks.spawn(async move {
            barrier.wait().await;
            let result = repo.store_ciam_identity_link(&link).await;
            (link, result)
        });
    }
    // Drain every writer before asserting, including on a classifier regression.
    let mut outcomes = Vec::new();
    while let Some(outcome) = tasks.join_next().await {
        outcomes.push(outcome.expect("CIAM identity-link contender panicked"));
    }
    let mut winners = Vec::new();
    for (link, result) in outcomes {
        match result {
            Ok(()) => winners.push(link),
            Err(error) => assert!(
                matches!(error, QidError::BadRequest { .. }),
                "competing verified link {} must return BadRequest, got {error:?}",
                link.id
            ),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one verified link must win");
    assert_eq!(
        repo.list_ciam_identity_links(&realm, &user.id)
            .await
            .expect("list CIAM identity links after contention"),
        winners,
        "only the unchanged winning link may persist"
    );
    let winner = &winners[0];
    assert_eq!(
        repo.get_ciam_identity_link_by_external_subject(
            &realm,
            &winner.provider,
            &winner.external_subject,
        )
        .await
        .expect("resolve contended external subject"),
        Some(winner.clone())
    );
}

pub async fn assert_ciam_identity_link_delete_scope<R>(repo: &R)
where
    R: CiamRepository + RealmRepository + UserRepository,
{
    let suffix = ulid::Ulid::new();
    let tenant = TenantId::from(format!("tenant-ciam-link-delete-{suffix}"));
    let foreign_tenant = TenantId::from(format!("tenant-ciam-link-foreign-{suffix}"));
    let realm = RealmId::from(format!("realm-ciam-link-delete-{suffix}"));
    let foreign_realm = RealmId::from(format!("realm-ciam-link-foreign-{suffix}"));
    let user_id = format!("user-ciam-link-delete-{suffix}");
    repo.create_realm(
        &tenant,
        &realm,
        "https://ciam-link-delete.example.com",
        Some("CIAM identity-link deletion contract"),
    )
    .await
    .expect("create CIAM identity-link realm");
    repo.create_realm(
        &foreign_tenant,
        &foreign_realm,
        "https://ciam-link-foreign.example.com",
        Some("Foreign CIAM identity-link deletion realm"),
    )
    .await
    .expect("create foreign CIAM identity-link realm");
    repo.create_user(&User {
        id: user_id.clone(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create CIAM identity-link user");

    let link = CiamIdentityLink {
        id: format!("ciam-link-delete-{suffix}"),
        realm_id: realm.0.clone(),
        user_id,
        provider: "example-idp".to_string(),
        external_subject: format!("subject-{suffix}"),
        external_email: None,
        profile_json: serde_json::json!({"name": "CIAM test subject"}),
        linked_at_epoch_seconds: 100,
        verified: true,
    };
    repo.store_ciam_identity_link(&link)
        .await
        .expect("store CIAM identity link");

    repo.delete_ciam_identity_link(&foreign_realm, &link.id)
        .await
        .expect("foreign-realm CIAM identity-link delete should be a no-op");
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &link.id)
            .await
            .expect("get CIAM identity link after foreign-realm delete"),
        Some(link.clone()),
        "foreign-realm delete must preserve the incumbent link"
    );

    repo.delete_ciam_identity_link(&realm, &link.id)
        .await
        .expect("owning-realm CIAM identity-link delete");
    assert!(
        repo.get_ciam_identity_link(&realm, &link.id)
            .await
            .expect("get CIAM identity link after owner delete")
            .is_none(),
        "owning-realm delete must remove the link"
    );
}
