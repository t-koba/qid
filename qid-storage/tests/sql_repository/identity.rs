use super::*;

async fn assert_workload_certificate_round_trip<R>(repo: &R)
where
    R: RealmRepository + WorkloadRepository,
{
    let realm = RealmId("realm-workload".to_string());
    repo.create_realm(
        &TenantId("tenant-workload".to_string()),
        &realm,
        "https://workload.example.com",
        Some("Workload Realm"),
    )
    .await
    .expect("create workload realm failed");
    let workload = WorkloadIdentity {
        id: "workload-api".to_string(),
        realm_id: realm.0.clone(),
        spiffe_id: "spiffe://corp.example/workload/api".to_string(),
        description: Some("API workload".to_string()),
        trust_domain: "corp.example".to_string(),
        authorities_json: serde_json::json!({"issuer": "ca-main"}),
    };
    repo.create_workload_identity(&workload)
        .await
        .expect("create workload identity failed");
    assert!(
        !repo
            .has_eligible_cert(&workload, 1_800_000_000)
            .await
            .unwrap(),
        "workload without a certificate is not eligible"
    );

    let certificate = WorkloadCertificate {
        id: "cert-api-1".to_string(),
        realm_id: realm.0.clone(),
        workload_id: workload.id.clone(),
        spiffe_id: workload.spiffe_id.clone(),
        serial_number: "01:02:03".to_string(),
        x5t_s256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        public_key_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .to_string(),
        csr_sha256: None,
        certificate_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
            .to_string(),
        issuer_key_ref: "kms://realm-workload/ca-main".to_string(),
        issued_at: 1_800_000_000,
        not_before: 1_800_000_000,
        not_after: 1_800_003_600,
        revoked_at: None,
    };
    repo.store_workload_certificate(&certificate)
        .await
        .expect("store workload certificate failed");
    assert!(
        repo.has_eligible_cert(&workload, certificate.not_before)
            .await
            .unwrap()
    );
    assert!(
        !repo
            .has_eligible_cert(&workload, certificate.not_before - 1)
            .await
            .unwrap(),
        "future-dated certificate must not be eligible"
    );
    assert!(
        !repo
            .has_eligible_cert(&workload, certificate.not_after)
            .await
            .unwrap(),
        "certificate is expired at not_after"
    );
    for other in [
        WorkloadIdentity {
            id: "other-workload".into(),
            ..workload.clone()
        },
        WorkloadIdentity {
            realm_id: "other-realm".into(),
            ..workload.clone()
        },
        WorkloadIdentity {
            spiffe_id: "spiffe://other.example/workload".into(),
            ..workload.clone()
        },
    ] {
        assert!(
            !repo
                .has_eligible_cert(&other, certificate.not_before)
                .await
                .unwrap(),
            "certificate must be bound to the exact workload identity"
        );
    }

    // SQL stores u64 timestamps by signed bit pattern; eligibility must retain unsigned order.
    let signed_boundary = i64::MAX as u64;
    let mut boundary_certificate = certificate.clone();
    boundary_certificate.not_before = signed_boundary - 10;
    boundary_certificate.not_after = signed_boundary + 10;
    repo.store_workload_certificate(&boundary_certificate)
        .await
        .expect("store sign-boundary workload certificate failed");
    for (now, eligible) in [
        (signed_boundary - 11, false),
        (signed_boundary - 10, true),
        (signed_boundary, true),
        (signed_boundary + 1, true),
        (signed_boundary + 9, true),
        (signed_boundary + 10, false),
    ] {
        assert_eq!(
            repo.has_eligible_cert(&workload, now).await.unwrap(),
            eligible,
            "u64 certificate eligibility mismatch at timestamp {now}"
        );
    }

    boundary_certificate.not_before = signed_boundary + 20;
    boundary_certificate.not_after = signed_boundary + 40;
    repo.store_workload_certificate(&boundary_certificate)
        .await
        .expect("store high-half workload certificate failed");
    for (now, eligible) in [
        (signed_boundary + 19, false),
        (signed_boundary + 20, true),
        (signed_boundary + 39, true),
        (signed_boundary + 40, false),
    ] {
        assert_eq!(
            repo.has_eligible_cert(&workload, now).await.unwrap(),
            eligible,
            "high-half certificate eligibility mismatch at timestamp {now}"
        );
    }
    repo.store_workload_certificate(&certificate)
        .await
        .expect("restore ordinary workload certificate failed");

    let listed = repo
        .list_workload_certificates(&realm, Some(&workload.id))
        .await
        .expect("list workload certificates failed");
    assert_eq!(listed, vec![certificate.clone()]);

    let mut renewed_certificate = certificate.clone();
    renewed_certificate.serial_number = "01:02:04".to_string();
    renewed_certificate.x5t_s256 = "e".repeat(64);
    renewed_certificate.csr_sha256 = Some("c".repeat(64));
    repo.store_workload_certificate(&renewed_certificate)
        .await
        .expect("same-identity certificate update failed");
    let listed = repo
        .list_workload_certificates(&realm, Some(&workload.id))
        .await
        .expect("list updated workload certificate failed");
    assert_eq!(listed, vec![renewed_certificate.clone()]);
    // Both digests survive replacements, including clearing the nullable CSR field.
    for digest in [None, Some("d".repeat(64)), Some("c".repeat(64))] {
        renewed_certificate.csr_sha256 = digest;
        repo.store_workload_certificate(&renewed_certificate)
            .await
            .unwrap();
        assert_eq!(
            repo.list_workload_certificates(&realm, Some(&workload.id))
                .await
                .unwrap(),
            vec![renewed_certificate.clone()]
        );
    }
    let mut invalid = renewed_certificate.clone();
    invalid.csr_sha256 = Some("A".repeat(64));
    assert!(matches!(
        repo.store_workload_certificate(&invalid).await,
        Err(qid_core::error::QidError::BadRequest { .. })
    ));
    assert_eq!(
        repo.list_workload_certificates(&realm, Some(&workload.id))
            .await
            .unwrap(),
        vec![renewed_certificate.clone()]
    );
    let certificate = renewed_certificate;

    let duplicate = WorkloadCertificate {
        id: "cert-api-duplicate".to_string(),
        ..certificate.clone()
    };
    let error = repo
        .store_workload_certificate(&duplicate)
        .await
        .expect_err("duplicate workload certificate thumbprint must fail");
    assert!(
        matches!(error, qid_core::error::QidError::BadRequest { .. }),
        "duplicate thumbprint must be a bad request, got: {}",
        error.message()
    );
    assert!(
        error
            .message()
            .contains("workload certificate thumbprint already exists")
    );
    assert_eq!(
        repo.list_workload_certificates(&realm, Some(&workload.id))
            .await
            .expect("list incumbent workload certificate failed"),
        vec![certificate.clone()],
        "duplicate thumbprint changed the incumbent certificate"
    );

    let same_realm_workload = WorkloadIdentity {
        id: "workload-batch".to_string(),
        realm_id: realm.0.clone(),
        spiffe_id: "spiffe://corp.example/workload/batch".to_string(),
        description: Some("Batch workload".to_string()),
        trust_domain: "corp.example".to_string(),
        authorities_json: serde_json::json!({"issuer": "ca-batch"}),
    };
    repo.create_workload_identity(&same_realm_workload)
        .await
        .expect("create same-realm workload identity failed");

    let other_realm = RealmId("realm-workload-other".to_string());
    repo.create_realm(
        &TenantId("tenant-workload-other".to_string()),
        &other_realm,
        "https://other-workload.example.com",
        Some("Other Workload Realm"),
    )
    .await
    .expect("create other workload realm failed");
    let other_workload = WorkloadIdentity {
        id: "workload-other".to_string(),
        realm_id: other_realm.0.clone(),
        spiffe_id: "spiffe://other.example/workload/worker".to_string(),
        description: Some("Other workload".to_string()),
        trust_domain: "other.example".to_string(),
        authorities_json: serde_json::json!({"issuer": "ca-other"}),
    };
    repo.create_workload_identity(&other_workload)
        .await
        .expect("create other workload identity failed");

    for (collision_realm, collision_workload) in [
        (&realm, &same_realm_workload),
        (&other_realm, &other_workload),
    ] {
        let mut collision = certificate.clone();
        collision.realm_id = collision_realm.0.clone();
        collision.workload_id = collision_workload.id.clone();
        collision.spiffe_id = collision_workload.spiffe_id.clone();
        collision.serial_number = format!("collision:{}", collision_workload.id);
        collision.x5t_s256 = "d".repeat(64);
        let err = repo
            .store_workload_certificate(&collision)
            .await
            .expect_err("workload certificate ID collision with another identity must fail");
        assert!(
            matches!(err, qid_core::error::QidError::Conflict { .. }),
            "certificate identity collision must be a conflict, got: {}",
            err.message()
        );
        assert_eq!(
            repo.list_workload_certificates(&realm, Some(&workload.id))
                .await
                .expect("list incumbent workload certificate failed"),
            vec![certificate.clone()],
            "identity collision changed the incumbent certificate"
        );
        assert!(
            repo.list_workload_certificates(collision_realm, Some(&collision_workload.id))
                .await
                .expect("list colliding workload certificates failed")
                .is_empty(),
            "identity collision inserted a certificate for the other workload"
        );
    }

    let invalid_revoked_at = certificate.issued_at - 1;
    let err = repo
        .revoke_workload_certificate(&realm, &certificate.id, invalid_revoked_at)
        .await
        .expect_err("revocation before issuance must fail");
    assert!(
        matches!(
            &err,
            qid_core::error::QidError::BadRequest { message }
                if message == "workload certificate revoked_at must not be before issued_at"
        ),
        "invalid revocation time returned the wrong error: {}",
        err.message()
    );
    assert_eq!(
        repo.list_workload_certificates(&realm, Some(&workload.id))
            .await
            .expect("list certificate after invalid revoke failed"),
        vec![certificate.clone()],
        "invalid revocation changed the incumbent certificate"
    );

    for (revoke_realm, revoke_id) in [
        (&other_realm, certificate.id.as_str()),
        (&realm, "missing-cert"),
    ] {
        let err = repo
            .revoke_workload_certificate(revoke_realm, revoke_id, 1_800_000_100)
            .await
            .expect_err("unknown or foreign-realm certificate must fail");
        assert!(
            matches!(err, qid_core::error::QidError::NotFound { .. }),
            "unknown or foreign-realm certificate must be NotFound, got: {}",
            err.message()
        );
        assert_eq!(
            repo.list_workload_certificates(&realm, Some(&workload.id))
                .await
                .expect("list certificate after failed revoke failed"),
            vec![certificate.clone()],
            "failed revoke changed the incumbent certificate"
        );
    }

    // Equal retries remain successful and valid replacement timestamps keep
    // the existing setter semantics. The high value also exercises the u64
    // ordering preserved by SQL's signed integer representation.
    for revoked_at in [
        certificate.issued_at,
        1_800_000_100,
        1_800_000_100,
        1_800_000_101,
        u64::MAX,
    ] {
        repo.revoke_workload_certificate(&realm, &certificate.id, revoked_at)
            .await
            .expect("valid workload certificate revoke failed");
        let mut expected = certificate.clone();
        expected.revoked_at = Some(revoked_at);
        assert_eq!(
            repo.list_workload_certificates(&realm, Some(&workload.id))
                .await
                .expect("list revoked workload certificates failed"),
            vec![expected]
        );
    }
    assert!(
        !repo
            .has_eligible_cert(&workload, 1_800_000_200)
            .await
            .unwrap(),
        "revoked certificate must not be eligible"
    );
    let mut previously_revoked = certificate.clone();
    previously_revoked.revoked_at = Some(u64::MAX);
    let err = repo
        .revoke_workload_certificate(&realm, &certificate.id, invalid_revoked_at)
        .await
        .expect_err("invalid replacement revocation timestamp must fail");
    assert!(
        matches!(&err, qid_core::error::QidError::BadRequest { .. }),
        "invalid replacement timestamp must be BadRequest, got: {}",
        err.message()
    );
    assert_eq!(
        repo.list_workload_certificates(&realm, Some(&workload.id))
            .await
            .expect("list certificate after invalid replacement failed"),
        vec![previously_revoked.clone()],
        "invalid replacement changed the incumbent revocation"
    );

    let error = repo
        .store_workload_certificate(&certificate)
        .await
        .expect_err("same-ID storage must not clear a terminal revocation");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "same-ID post-revocation storage must conflict, got: {}",
        error.message()
    );
    assert_eq!(
        repo.list_workload_certificates(&realm, Some(&workload.id))
            .await
            .expect("list certificate after refused reactivation failed"),
        vec![previously_revoked.clone()],
        "refused same-ID storage changed the revoked certificate"
    );

    let reissued = WorkloadCertificate {
        id: "cert-api-reissued".to_string(),
        serial_number: "01:02:05".to_string(),
        x5t_s256: "c".repeat(64),
        ..certificate.clone()
    };
    repo.store_workload_certificate(&reissued)
        .await
        .expect("fresh-ID certificate reissue failed");
    assert_eq!(
        repo.list_workload_certificates(&realm, Some(&workload.id))
            .await
            .expect("list certificates after fresh-ID reissue failed"),
        vec![previously_revoked, reissued],
        "fresh-ID reissue must preserve the revoked certificate history"
    );

    let upper_half_certificate = WorkloadCertificate {
        id: "cert-high-timestamp".to_string(),
        workload_id: same_realm_workload.id.clone(),
        spiffe_id: same_realm_workload.spiffe_id.clone(),
        x5t_s256: "f".repeat(64),
        issued_at: u64::MAX - 100,
        not_before: u64::MAX - 100,
        not_after: u64::MAX,
        ..certificate.clone()
    };
    repo.store_workload_certificate(&upper_half_certificate)
        .await
        .expect("store upper-half timestamp certificate failed");
    let invalid_high_revoked_at = upper_half_certificate.issued_at - 1;
    let err = repo
        .revoke_workload_certificate(&realm, &upper_half_certificate.id, invalid_high_revoked_at)
        .await
        .expect_err("upper-half revocation before issuance must fail");
    assert!(
        matches!(
            &err,
            qid_core::error::QidError::BadRequest { message }
                if message == "workload certificate revoked_at must not be before issued_at"
        ),
        "upper-half invalid revocation returned the wrong error: {}",
        err.message()
    );
    assert_eq!(
        repo.list_workload_certificates(&realm, Some(&same_realm_workload.id))
            .await
            .expect("list upper-half certificate after invalid revoke failed"),
        vec![upper_half_certificate.clone()],
        "invalid upper-half revocation changed the incumbent"
    );
    for valid_high_revoked_at in [
        upper_half_certificate.issued_at,
        upper_half_certificate.issued_at + 1,
    ] {
        repo.revoke_workload_certificate(&realm, &upper_half_certificate.id, valid_high_revoked_at)
            .await
            .expect("valid upper-half workload certificate revoke failed");
        let mut expected_upper_half_certificate = upper_half_certificate.clone();
        expected_upper_half_certificate.revoked_at = Some(valid_high_revoked_at);
        assert_eq!(
            repo.list_workload_certificates(&realm, Some(&same_realm_workload.id))
                .await
                .expect("list upper-half revoked certificate failed"),
            vec![expected_upper_half_certificate]
        );
    }
}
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

#[tokio::test]
async fn test_sql_workload_certificate_round_trip() {
    let url = db_url();
    let path = std::path::Path::new(url.strip_prefix("sqlite:").unwrap());
    support::copy_schema_template(path).await;
    let repo = SqlRepository::connect(&url).await.unwrap();
    assert_workload_certificate_round_trip(&repo).await;
    let realm = RealmId::from("realm-workload");
    let expected = repo.list_workload_certificates(&realm, None).await.unwrap();
    repo.close().await;
    let reopened = SqlRepository::connect(&url).await.unwrap();
    assert_eq!(
        reopened
            .list_workload_certificates(&realm, None)
            .await
            .unwrap(),
        expected
    );
    reopened.close().await;
    remove_sqlite_database_files(std::path::Path::new(url.strip_prefix("sqlite:").unwrap()))
        .unwrap();
}

#[tokio::test]
async fn test_file_workload_certificate_round_trip() {
    let path = std::env::temp_dir().join(format!("qid-file-workload-{}.json", ulid::Ulid::new()));
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");

    assert_workload_certificate_round_trip(&repo).await;
    let realm = RealmId::from("realm-workload");
    let expected = repo.list_workload_certificates(&realm, None).await.unwrap();
    drop(repo);
    let reopened = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    assert_eq!(
        reopened
            .list_workload_certificates(&realm, None)
            .await
            .unwrap(),
        expected
    );
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn test_sql_workload_identity_ownership() {
    let repo = sql_repo().await;
    support::assert_workload_identity_ownership(&repo).await;
}

#[tokio::test]
async fn test_file_workload_identity_ownership() {
    let path = std::env::temp_dir().join(format!(
        "qid-file-workload-identity-{}.json",
        ulid::Ulid::new()
    ));
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");

    support::assert_workload_identity_ownership(&repo).await;
}
#[tokio::test]
async fn test_sql_workload_identity_delete_scope() {
    let repo = sql_repo().await;
    support::assert_workload_identity_delete_scope(&repo).await;
}

#[tokio::test]
async fn test_file_workload_identity_delete_scope() {
    let path = std::env::temp_dir().join(format!(
        "qid-file-workload-delete-{}.json",
        ulid::Ulid::new()
    ));
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");

    support::assert_workload_identity_delete_scope(&repo).await;
}

#[tokio::test]
async fn test_scim_user_enterprise_extension_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-scim".into(),
        "https://id.example.com/realms/scim",
        None,
    )
    .await
    .unwrap();
    let user = ScimUser {
        id: "scim-user-1".to_string(),
        realm_id: "realm-scim".to_string(),
        external_id: Some("hr-42".to_string()),
        user_name: "scim@example.com".to_string(),
        name_json: serde_json::json!({"givenName":"Scim"}),
        emails_json: serde_json::json!([{"value":"scim@example.com"}]),
        enterprise_json: serde_json::json!({
            "department": "Engineering",
            "employeeNumber": "E42"
        }),
        custom_attributes: Default::default(),
        directory_provider_id: Some("ad-main".to_string()),
        deprovisioned_at: None,
        active: true,
    };
    repo.create_scim_user(&user)
        .await
        .expect("create scim user failed");
    let fetched = repo
        .get_scim_user("scim-user-1")
        .await
        .unwrap()
        .expect("scim user not found");
    assert_eq!(fetched.external_id, Some("hr-42".to_string()));
    assert_eq!(fetched.enterprise_json["department"], "Engineering");
    assert_eq!(fetched.directory_provider_id, Some("ad-main".to_string()));

    assert_eq!(fetched.deprovisioned_at, None);
    let mut updated = fetched;
    updated.enterprise_json = serde_json::json!({"department":"Platform"});
    updated.directory_provider_id = Some("ad-replica".to_string());
    updated.deprovisioned_at = Some(1_050);
    repo.update_scim_user(&updated)
        .await
        .expect("update scim user failed");
    let fetched = repo.get_scim_user("scim-user-1").await.unwrap().unwrap();
    assert_eq!(fetched.enterprise_json["department"], "Platform");
    assert_eq!(
        fetched.directory_provider_id,
        Some("ad-replica".to_string())
    );
    assert_eq!(fetched.deprovisioned_at, Some(1_050));
}

#[tokio::test]
async fn sql_scim_pages_and_counts_are_stable() {
    let repo = sql_repo().await;
    let realm_id = RealmId::from("realm-scim-page");
    repo.create_realm(
        &TenantId::from("tenant-1"),
        &realm_id,
        "https://id.example.com/realms/scim-page",
        None,
    )
    .await
    .unwrap();

    for id in ["scim-user-c", "scim-user-a", "scim-user-b"] {
        repo.create_scim_user(&ScimUser {
            id: id.to_string(),
            realm_id: realm_id.0.clone(),
            external_id: None,
            user_name: format!("{id}@example.com"),
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: serde_json::json!({}),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: true,
        })
        .await
        .unwrap();
    }
    for id in ["scim-group-c", "scim-group-a", "scim-group-b"] {
        repo.create_scim_group(&ScimGroup {
            external_id: None,
            id: id.to_string(),
            realm_id: realm_id.0.clone(),
            display_name: id.to_string(),
            members_json: serde_json::json!([]),
        })
        .await
        .unwrap();
    }

    let users = repo.list_scim_users_page(&realm_id, 1, 1).await.unwrap();
    let groups = repo.list_scim_groups_page(&realm_id, 1, 1).await.unwrap();

    assert_eq!(repo.count_scim_users(&realm_id).await.unwrap(), 3);
    assert_eq!(repo.count_scim_groups(&realm_id).await.unwrap(), 3);
    assert_eq!(users[0].id, "scim-user-b");
    assert_eq!(groups[0].id, "scim-group-b");
}

#[tokio::test]
async fn sql_scim_deprovisioned_at_persists_and_defaults_to_none() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-scim-deprov".into(),
        "https://id.example.com/realms/scim-deprov",
        None,
    )
    .await
    .unwrap();
    repo.create_scim_user(&ScimUser {
        id: "scim-user-deprov".to_string(),
        realm_id: "realm-scim-deprov".to_string(),
        external_id: Some("hr-deprov".to_string()),
        user_name: "deprov@example.com".to_string(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({"department": "Engineering"}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: Some(1_050),
        active: false,
    })
    .await
    .unwrap();
    let fetched = repo
        .get_scim_user("scim-user-deprov")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.deprovisioned_at, Some(1_050));

    let mut cleared = fetched;
    cleared.deprovisioned_at = None;
    repo.update_scim_user(&cleared).await.unwrap();
    let fetched = repo
        .get_scim_user("scim-user-deprov")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.deprovisioned_at, None);
}
