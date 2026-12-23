use super::*;

pub async fn assert_workload_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + WorkloadRepository,
{
    let realm = RealmId("realm-workload-identity".to_string());
    repo.create_realm(
        &TenantId("tenant-workload-identity".to_string()),
        &realm,
        "https://workload-identity.example.com",
        Some("Workload Identity Realm"),
    )
    .await
    .expect("create workload identity realm failed");
    let other_realm = RealmId("realm-workload-identity-other".to_string());
    repo.create_realm(
        &TenantId("tenant-workload-identity-other".to_string()),
        &other_realm,
        "https://workload-identity-other.example.com",
        Some("Other Workload Identity Realm"),
    )
    .await
    .expect("create other workload identity realm failed");

    let identity = WorkloadIdentity {
        id: "workload-identity-api".to_string(),
        realm_id: realm.0.clone(),
        spiffe_id: "spiffe://corp.example/workload/identity-api".to_string(),
        description: Some("API workload".to_string()),
        trust_domain: "corp.example".to_string(),
        authorities_json: serde_json::json!({"issuer": "ca-api"}),
    };
    repo.create_workload_identity(&identity)
        .await
        .expect("create workload identity failed");

    // A second identity for one SPIFFE ID in one realm is refused.
    let duplicate_spiffe = WorkloadIdentity {
        id: "workload-identity-api-duplicate".to_string(),
        ..identity.clone()
    };
    let err = repo
        .create_workload_identity(&duplicate_spiffe)
        .await
        .expect_err("a second identity for one SPIFFE ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::BadRequest { .. }),
        "a second identity for one SPIFFE ID must be a bad request, got: {}",
        err.message()
    );
    assert!(
        err.message()
            .contains("SPIFFE identity already registered in this realm"),
        "the refused registration must name the registered SPIFFE ID, got: {}",
        err.message()
    );
    let listed = repo
        .list_workload_identities(&realm)
        .await
        .expect("list workload identities failed");
    assert_eq!(
        listed.len(),
        1,
        "the refused registration changed the realm identities"
    );
    assert_eq!(listed[0].id, identity.id);

    // An identity ID that belongs to another realm's identity is a conflict.
    let collision = WorkloadIdentity {
        id: identity.id.clone(),
        realm_id: other_realm.0.clone(),
        spiffe_id: "spiffe://other.example/workload/worker".to_string(),
        description: Some("Other workload".to_string()),
        trust_domain: "other.example".to_string(),
        authorities_json: serde_json::json!({"issuer": "ca-other"}),
    };
    let err = repo
        .create_workload_identity(&collision)
        .await
        .expect_err("an identity ID of another realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "an identity ID of another realm must be a conflict, got: {}",
        err.message()
    );
    assert!(
        err.message()
            .contains("workload identity ID belongs to another identity"),
        "the refused collision must name the owner of the ID, got: {}",
        err.message()
    );
    assert!(
        repo.list_workload_identities(&other_realm)
            .await
            .expect("list other realm workload identities failed")
            .is_empty(),
        "the collision created an identity in the other realm"
    );
    let listed = repo
        .list_workload_identities(&realm)
        .await
        .expect("list workload identities failed");
    assert_eq!(
        listed.len(),
        1,
        "the collision changed the incumbent identity"
    );
    assert_eq!(listed[0].realm_id, identity.realm_id);
    assert_eq!(listed[0].spiffe_id, identity.spiffe_id);

    // The same identity may be written again: ID, realm and SPIFFE ID match.
    let mut updated = identity.clone();
    updated.description = Some("API workload (updated)".to_string());
    repo.create_workload_identity(&updated)
        .await
        .expect("re-create of the same workload identity failed");
    let listed = repo
        .list_workload_identities(&realm)
        .await
        .expect("list workload identities failed");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].description, updated.description);
    assert_eq!(
        repo.get_workload_identity_by_spiffe(&realm, &identity.spiffe_id)
            .await
            .expect("get workload identity by SPIFFE ID failed")
            .map(|found| found.id),
        Some(identity.id.clone()),
        "the SPIFFE ID lookup must answer the registered identity"
    );
}

pub async fn assert_workload_identity_delete_scope<R>(repo: &R)
where
    R: RealmRepository + WorkloadRepository,
{
    let realm = RealmId("realm-workload-delete".to_string());
    repo.create_realm(
        &TenantId("tenant-workload-delete".to_string()),
        &realm,
        "https://workload-delete.example.com",
        Some("Workload Delete Realm"),
    )
    .await
    .expect("create workload delete realm failed");
    let other_realm = RealmId("realm-workload-delete-other".to_string());
    repo.create_realm(
        &TenantId("tenant-workload-delete-other".to_string()),
        &other_realm,
        "https://workload-delete-other.example.com",
        Some("Other Workload Delete Realm"),
    )
    .await
    .expect("create other workload delete realm failed");

    let identity = WorkloadIdentity {
        id: "workload-delete-api".to_string(),
        realm_id: realm.0.clone(),
        spiffe_id: "spiffe://corp.example/workload/delete-api".to_string(),
        description: Some("API workload".to_string()),
        trust_domain: "corp.example".to_string(),
        authorities_json: serde_json::json!({"issuer": "ca-api"}),
    };
    repo.create_workload_identity(&identity)
        .await
        .expect("create workload identity failed");
    let certificate = WorkloadCertificate {
        id: "workload-delete-cert".to_string(),
        realm_id: realm.0.clone(),
        workload_id: identity.id.clone(),
        spiffe_id: identity.spiffe_id.clone(),
        serial_number: "01".to_string(),
        x5t_s256: "a".repeat(64),
        public_key_sha256: "b".repeat(64),
        csr_sha256: None,
        certificate_pem: "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----"
            .to_string(),
        issuer_key_ref: "qid-ca://workload/test".to_string(),
        issued_at: 1_800_000_000,
        not_before: 1_800_000_000,
        not_after: 1_800_003_600,
        revoked_at: None,
    };
    repo.store_workload_certificate(&certificate)
        .await
        .expect("store workload certificate failed");

    // Another realm may not delete this identity.
    let err = repo
        .delete_workload_identity(&other_realm, &identity.id)
        .await
        .expect_err("another realm must not delete the identity");
    assert!(
        matches!(err, qid_core::error::QidError::NotFound { .. }),
        "another realm's delete must be not found, got: {}",
        err.message()
    );
    assert_eq!(
        repo.list_workload_identities(&realm)
            .await
            .expect("list workload identities failed")
            .len(),
        1,
        "another realm's delete removed the identity"
    );

    // An unknown identity is not found in its realm.
    let err = repo
        .delete_workload_identity(&realm, "workload-delete-unknown")
        .await
        .expect_err("an unknown identity must not be deleted");
    assert!(
        matches!(err, qid_core::error::QidError::NotFound { .. }),
        "an unknown identity must be not found, got: {}",
        err.message()
    );

    // The owning realm deletes its own identity.
    repo.delete_workload_identity(&realm, &identity.id)
        .await
        .expect("the owning realm must delete its identity");
    assert!(
        repo.list_workload_identities(&realm)
            .await
            .expect("list workload identities failed")
            .is_empty(),
        "the deleted identity is still listed"
    );
    assert!(
        repo.get_workload_identity_by_spiffe(&realm, &identity.spiffe_id)
            .await
            .expect("get workload identity by spiffe failed")
            .is_none(),
        "the deleted identity is still found by its SPIFFE ID"
    );
    let replacement = WorkloadIdentity {
        id: identity.id.clone(),
        realm_id: realm.0.clone(),
        spiffe_id: "spiffe://corp.example/workload/delete-api-reassigned".to_string(),
        description: Some("Reassigned workload".to_string()),
        trust_domain: "corp.example".to_string(),
        authorities_json: serde_json::json!({"issuer": "ca-reassigned"}),
    };
    repo.create_workload_identity(&replacement)
        .await
        .expect("recreate workload identity under a different SPIFFE subject");
    assert_eq!(
        repo.list_workload_certificates(&realm, Some(&replacement.id))
            .await
            .expect("list retained workload certificate")
            .as_slice(),
        &[certificate],
        "deleting or reusing a workload ID must retain its certificate history"
    );
}
