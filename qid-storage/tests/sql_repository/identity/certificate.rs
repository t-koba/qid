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
