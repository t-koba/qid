use super::*;

pub async fn assert_totp_user_uniqueness<R>(repo: &R)
where
    R: RealmRepository + UserRepository + CredentialRepository,
{
    let realm = RealmId("realm-totp-unique-user".to_string());
    repo.create_realm(
        &TenantId("tenant-totp-unique-user".to_string()),
        &realm,
        "https://totp-unique-user.example.com",
        None,
    )
    .await
    .expect("create TOTP uniqueness realm");
    repo.create_user(&User {
        id: "user-totp-unique".to_string(),
        realm_id: realm.0,
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create TOTP uniqueness user");
    let credential = |id: &str| TotpCredential {
        id: id.to_string(),
        user_id: "user-totp-unique".to_string(),
        secret: "JBSWY3DPEHPK3PXP".to_string(),
        algorithm: "SHA1".to_string(),
        digits: 6,
        period: 30,
        enabled: false,
        last_used_step: None,
        created_at: 1,
    };
    let first_candidate = credential("totp-unique-first");
    let second_candidate = credential("totp-unique-second");
    let (first, second) = tokio::join!(
        repo.store_totp_credential(&first_candidate),
        repo.store_totp_credential(&second_candidate),
    );
    assert!(
        matches!(
            (&first, &second),
            (Ok(()), Err(qid_core::error::QidError::Conflict { .. }))
                | (Err(qid_core::error::QidError::Conflict { .. }), Ok(()))
        ),
        "exactly one concurrent per-user TOTP insert must succeed: {first:?} / {second:?}"
    );
    let stored = repo
        .get_totp_credential("user-totp-unique")
        .await
        .expect("read TOTP credential after concurrent insert")
        .expect("one concurrent TOTP insert must remain");
    assert!(
        ["totp-unique-first", "totp-unique-second"].contains(&stored.id.as_str()),
        "unexpected stored TOTP credential: {}",
        stored.id
    );
}

pub async fn assert_totp_step_owner_bound<R>(repo: &R)
where
    R: RealmRepository + UserRepository + CredentialRepository,
{
    let realm = RealmId("realm-totp-owner".to_string());
    repo.create_realm(
        &TenantId("tenant-totp-owner".to_string()),
        &realm,
        "https://totp-owner.example.com",
        None,
    )
    .await
    .expect("create TOTP owner realm failed");
    repo.create_user(&User {
        id: "user-totp-owner".to_string(),
        realm_id: realm.0,
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create TOTP owner user failed");
    repo.create_user(&User {
        id: "user-totp-other".to_string(),
        realm_id: "realm-totp-owner".to_string(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create second TOTP user failed");
    let credential = TotpCredential {
        id: "totp-owner-credential".to_string(),
        user_id: "user-totp-owner".to_string(),
        secret: "JBSWY3DPEHPK3PXP".to_string(),
        algorithm: "SHA1".to_string(),
        digits: 6,
        period: 30,
        enabled: true,
        last_used_step: None,
        created_at: 1,
    };
    repo.store_totp_credential(&credential)
        .await
        .expect("store TOTP owner credential failed");
    let replacement = TotpCredential {
        secret: "MFRGGZDFMZTWQ2LK".to_string(),
        created_at: 2,
        ..credential.clone()
    };
    repo.store_totp_credential(&replacement)
        .await
        .expect("same-owner TOTP replacement failed");
    let duplicate_user = TotpCredential {
        id: "totp-owner-duplicate".to_string(),
        secret: "GEZDGNBVGY3TQOJQ".to_string(),
        ..replacement.clone()
    };
    assert!(matches!(
        repo.store_totp_credential(&duplicate_user).await,
        Err(qid_core::error::QidError::Conflict { .. })
    ));
    let foreign_replacement = TotpCredential {
        user_id: "user-totp-other".to_string(),
        secret: "GEZDGNBVGY3TQOJQ".to_string(),
        algorithm: "SHA256".to_string(),
        digits: 8,
        period: 60,
        enabled: false,
        last_used_step: Some(99),
        created_at: 3,
        ..replacement.clone()
    };
    assert!(matches!(
        repo.store_totp_credential(&foreign_replacement).await,
        Err(qid_core::error::QidError::Conflict { .. })
    ));
    let stored = repo
        .get_totp_credential(&credential.user_id)
        .await
        .expect("get TOTP owner credential failed")
        .expect("TOTP owner credential missing after collision");
    assert_eq!(stored.id, replacement.id);
    assert_eq!(stored.user_id, replacement.user_id);
    assert_eq!(stored.secret, replacement.secret);
    assert_eq!(stored.algorithm, replacement.algorithm);
    assert_eq!(stored.digits, replacement.digits);
    assert_eq!(stored.period, replacement.period);
    assert_eq!(stored.enabled, replacement.enabled);
    assert_eq!(stored.last_used_step, replacement.last_used_step);
    assert_eq!(stored.created_at, replacement.created_at);

    let wrong_owner = TotpCredential {
        user_id: "user-totp-other".to_string(),
        ..credential.clone()
    };
    assert!(
        !repo
            .consume_totp_step(&wrong_owner, 100)
            .await
            .expect("wrong-owner TOTP step claim failed")
    );
    assert_eq!(
        repo.get_totp_credential(&credential.user_id)
            .await
            .expect("get TOTP owner credential failed")
            .expect("TOTP owner credential missing")
            .last_used_step,
        None,
        "a wrong-owner claim must not consume the step"
    );
    assert!(
        repo.consume_totp_step(&credential, 100)
            .await
            .expect("correct-owner TOTP step claim failed")
    );
    assert!(
        !repo
            .consume_totp_step(&credential, 100)
            .await
            .expect("replayed TOTP step claim failed")
    );
    let missing = TotpCredential {
        id: "totp-owner-missing".to_string(),
        ..credential.clone()
    };
    assert!(
        !repo
            .consume_totp_step(&missing, 101)
            .await
            .expect("unknown TOTP step claim failed")
    );
    let stale = TotpCredential {
        last_used_step: Some(100),
        ..credential.clone()
    };
    assert!(
        repo.consume_totp_step(&credential, 101)
            .await
            .expect("later TOTP step claim failed")
    );
    repo.store_totp_credential(&stale)
        .await
        .expect("same-owner stale TOTP update failed");
    assert_eq!(
        repo.get_totp_credential(&credential.user_id)
            .await
            .expect("get TOTP owner credential after stale update failed")
            .expect("TOTP owner credential missing after stale update")
            .last_used_step,
        Some(101),
        "a stale same-owner update must not roll back the consumed step"
    );
    assert!(
        !repo
            .consume_totp_step(&credential, 101)
            .await
            .expect("replayed later TOTP step claim failed"),
        "a stale update must not reopen an already-consumed TOTP step"
    );

    // Two claims for one step race; exactly one wins.
    let first = repo.consume_totp_step(&credential, 200);
    let second = repo.consume_totp_step(&credential, 200);
    let (first, second) = tokio::join!(first, second);
    assert!(
        first.expect("first racing TOTP claim failed")
            ^ second.expect("second racing TOTP claim failed"),
        "exactly one racing TOTP step claim must win"
    );
}
