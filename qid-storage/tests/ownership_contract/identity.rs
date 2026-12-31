use super::*;

#[tokio::test]
async fn workload_identity_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_workload_identity_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-workload-identity").await;
    contracts::assert_workload_identity_ownership(&file).await;
}

#[tokio::test]
async fn ciam_consent_grant_owner_conflict_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_ciam_consent_grant_owner_conflict(&sql).await;
    let file = support::file_repo("ownership-contract-ciam-consent-grant").await;
    contracts::assert_ciam_consent_grant_owner_conflict(&file).await;
}

#[tokio::test]
async fn ciam_progressive_profile_contract_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_ciam_progressive_profile_owner_conflict(&sql).await;
    contracts::assert_ciam_progressive_profile_migration_marker_is_preserved(&sql).await;
    let file = support::file_repo("ownership-contract-ciam-progressive-profile").await;
    contracts::assert_ciam_progressive_profile_owner_conflict(&file).await;
    contracts::assert_ciam_progressive_profile_migration_marker_is_preserved(&file).await;
}

#[tokio::test]
async fn ciam_consent_grant_revoke_idempotent_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_ciam_consent_grant_revoke_idempotent(&sql).await;
    use qid_storage::prelude::CiamRepository;
    let (file, path) = support::file_repo_with_path("ownership-contract-ciam-consent-revoke").await;
    let revoked = contracts::assert_ciam_consent_grant_revoke_idempotent(&file).await;
    let mut renewal = revoked.clone();
    renewal.revoked = false;
    support::assert_staging_failure(&path, file.store_ciam_consent_grant(&renewal)).await;
    assert_eq!(
        file.list_ciam_consent_grants(&renewal.realm_id.as_str().into(), &renewal.user_id, None)
            .await
            .unwrap(),
        vec![revoked]
    );
    file.store_ciam_consent_grant(&renewal).await.unwrap();
}

#[tokio::test]
async fn client_id_uniqueness_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_client_id_uniqueness(&sql).await;
    let file = support::file_repo("ownership-contract-client-id-uniqueness").await;
    contracts::assert_client_id_uniqueness(&file).await;
}

#[tokio::test]
async fn client_id_ambiguity_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_client_id_ambiguity(&sql).await;
    let file = support::file_repo("ownership-contract-client-id-ambiguity").await;
    contracts::assert_client_id_ambiguity(&file).await;
}

#[tokio::test]
async fn file_client_lookup_rejects_legacy_ambiguous_identity_without_changes() {
    use qid_core::{
        error::QidError,
        tenant::{RealmId, TenantId},
    };
    use qid_storage::{ClientRepository, FileRepository, RealmRepository};

    let dir = tempfile::tempdir().expect("create isolated client fixture directory");
    let path = dir.path().join("store.json");
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("create file repository");
    repo.migrate().await.expect("migrate file repository");
    let realm = RealmId("realm-client-legacy-ambiguity".to_string());
    repo.create_realm(
        &TenantId("tenant-client-legacy-ambiguity".to_string()),
        &realm,
        "https://client-legacy-ambiguity.example.com",
        Some("Legacy Client Ambiguity Realm"),
    )
    .await
    .expect("create legacy-ambiguity realm");
    let incumbent = support::sample_cross_realm_client(
        "client-legacy-incumbent",
        &realm.0,
        "legacy-ambiguous-app",
    );
    repo.create_client(&incumbent)
        .await
        .expect("create legacy-ambiguity incumbent");
    drop(repo);

    let duplicate = support::sample_cross_realm_client(
        "client-legacy-duplicate",
        &realm.0,
        &incumbent.client_id,
    );
    let mut fixture: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read persisted client fixture"))
            .expect("parse persisted client fixture");
    fixture["store"]["clients"][&duplicate.id] =
        serde_json::to_value(&duplicate).expect("serialize duplicate client");
    let before = serde_json::to_vec(&fixture).expect("serialize ambiguous client fixture");
    std::fs::write(&path, &before).expect("write ambiguous legacy fixture");

    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("reopen ambiguous file repository");
    assert!(matches!(
        repo.get_client_by_client_id(&realm, &incumbent.client_id)
            .await,
        Err(QidError::Conflict { .. })
    ));
    assert_eq!(
        std::fs::read(&path).expect("read client fixture after ambiguity check"),
        before,
        "ambiguous lookup must not rewrite persisted clients"
    );
}

#[tokio::test]
async fn file_store_rejects_duplicate_ciam_profile_ids_across_owners_on_open() {
    use qid_core::tenant::{RealmId, TenantId};
    use qid_storage::{CiamRepository, FileRepository, RealmRepository};

    let dir = tempfile::tempdir().expect("create isolated profile fixture directory");
    let path = dir.path().join("store.json");
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("create file repository");
    repo.migrate().await.expect("migrate file repository");
    let realm = RealmId::from("realm-profile-duplicate-id");
    repo.create_realm(
        &TenantId::from("tenant-profile-duplicate-id"),
        &realm,
        "https://profile-duplicate.example.com",
        Some("Profile Duplicate Realm"),
    )
    .await
    .expect("create profile-duplicate realm");
    let profile = qid_core::CiamProgressiveProfile {
        id: "shared-profile-id".to_string(),
        realm_id: realm.0.clone(),
        user_id: "user-profile-one".to_string(),
        profile_json: serde_json::json!({"name": "One"}),
        passwordless_migrated_at: None,
        created_at: 100,
        updated_at: 100,
    };
    repo.store_ciam_progressive_profile(&profile)
        .await
        .expect("store incumbent profile");
    drop(repo);

    // The same profile ID under a second owner: a shape SQL primary keys
    // cannot represent and puts already refuse for new owners.
    let duplicate_key = format!("{}:{}{}", realm.0.len(), realm.0, "user-profile-two");
    let mut fixture: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read persisted profile fixture"))
            .expect("parse persisted profile fixture");
    let mut duplicate = serde_json::to_value(&profile).expect("serialize duplicate profile");
    duplicate["user_id"] = serde_json::json!("user-profile-two");
    fixture["store"]["ciam_profiles"][&duplicate_key] = duplicate;
    std::fs::write(
        &path,
        serde_json::to_vec(&fixture).expect("serialize fixture"),
    )
    .expect("write duplicate profile fixture");

    let reopened = FileRepository::new(path.to_str().expect("test path is not UTF-8")).await;
    let opened = match reopened {
        Ok(repo) => repo.migrate().await,
        Err(error) => Err(error),
    };
    assert!(
        opened.is_err(),
        "a store with duplicate CIAM profile IDs across owners must not open"
    );
}

#[tokio::test]
async fn totp_user_uniqueness_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_totp_user_uniqueness(&sql).await;
    let file = support::file_repo("ownership-contract-totp-user-uniqueness").await;
    contracts::assert_totp_user_uniqueness(&file).await;
}

#[tokio::test]
async fn file_rejects_duplicate_totp_owners_on_open() {
    use qid_core::{error::QidError, models::TotpCredential};
    use qid_storage::{CredentialRepository, FileRepository};

    let dir = tempfile::tempdir().expect("create isolated TOTP fixture directory");
    let path = dir.path().join("store.json");
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("create file repository");
    repo.migrate().await.expect("migrate file repository");
    let incumbent = TotpCredential {
        id: "totp-incumbent".to_string(),
        user_id: "totp-user".to_string(),
        secret: "JBSWY3DPEHPK3PXP".to_string(),
        algorithm: "SHA1".to_string(),
        digits: 6,
        period: 30,
        enabled: true,
        last_used_step: None,
        created_at: 1,
    };
    repo.store_totp_credential(&incumbent)
        .await
        .expect("create incumbent TOTP credential");
    support::assert_staging_failure(&path, repo.consume_totp_step(&incumbent, 7)).await;
    assert!(repo.consume_totp_step(&incumbent, 7).await.unwrap());
    drop(repo);

    let duplicate = TotpCredential {
        id: "totp-legacy-duplicate".to_string(),
        ..incumbent.clone()
    };
    let mut fixture: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read persisted TOTP fixture"))
            .expect("parse persisted TOTP fixture");
    fixture["store"]["totp_credentials"][&duplicate.id] =
        serde_json::to_value(&duplicate).expect("serialize duplicate TOTP credential");
    let before = serde_json::to_vec(&fixture).expect("serialize ambiguous TOTP fixture");
    std::fs::write(&path, &before).expect("write ambiguous fixture");

    assert!(matches!(
        FileRepository::new(path.to_str().unwrap()).await,
        Err(QidError::Config { .. })
    ));
    assert_eq!(
        std::fs::read(&path).expect("read TOTP fixture after ambiguity check"),
        before,
        "failed open must not rewrite persisted credentials"
    );
}

#[tokio::test]
async fn workload_identity_delete_scope_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_workload_identity_delete_scope(&sql).await;
    let file = support::file_repo("ownership-contract-workload-identity-delete").await;
    contracts::assert_workload_identity_delete_scope(&file).await;
}

#[tokio::test]
async fn user_identity_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_user_identity_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-user-identity").await;
    contracts::assert_user_identity_ownership(&file).await;
}

#[tokio::test]
async fn device_identity_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_device_identity_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-device-identity").await;
    contracts::assert_device_identity_ownership(&file).await;
}

#[tokio::test]
async fn device_heartbeat_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_device_heartbeat_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-device-heartbeat").await;
    contracts::assert_device_heartbeat_ownership(&file).await;
}

#[tokio::test]
async fn fedcm_identity_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_fedcm_identity_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-fedcm-identity").await;
    contracts::assert_fedcm_identity_ownership(&file).await;
}

#[tokio::test]
async fn service_account_identity_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_service_account_identity_ownership(&sql).await;
    use qid_storage::ServiceAccountRepository;
    let (file, path) = support::file_repo_with_path("ownership-contract-service-account").await;
    let account = contracts::assert_service_account_identity_ownership(&file).await;
    support::assert_staging_failure(
        &path,
        file.delete_service_account(Some(&account.realm_id), &account.id),
    )
    .await;
    let restored = file
        .get_service_account_by_client_id(&account.realm_id, &account.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(restored.id, account.id);
}

#[tokio::test]
async fn service_account_realm_delete_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_service_account_realm_delete(&sql).await;
    let file = support::file_repo("ownership-contract-service-account-delete").await;
    contracts::assert_service_account_realm_delete(&file).await;
}

#[tokio::test]
async fn webauthn_credential_ownership_and_counter_acceptance_hold_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_webauthn_credential_ownership_and_counter_acceptance(&sql).await;
    let file = support::file_repo("ownership-contract-webauthn-credential").await;
    contracts::assert_webauthn_credential_ownership_and_counter_acceptance(&file).await;
}

#[tokio::test]
async fn audit_event_identity_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_audit_event_identity_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-audit-event").await;
    contracts::assert_audit_event_identity_ownership(&file).await;
}

#[tokio::test]
async fn audit_event_list_order_and_limit_hold_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_audit_list_order_and_limit(&sql).await;
    let file = support::file_repo("ownership-contract-audit-page").await;
    contracts::assert_audit_list_order_and_limit(&file).await;
}

#[tokio::test]
async fn admin_approval_identity_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_admin_approval_identity_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-admin-approval").await;
    contracts::assert_admin_approval_identity_ownership(&file).await;
}

#[tokio::test]
async fn admin_upsert_preserves_identity_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_admin_upsert_preserves_identity(&sql).await;
    let file = support::file_repo("ownership-contract-admin-upsert").await;
    contracts::assert_admin_upsert_preserves_identity(&file).await;
}

#[tokio::test]
async fn file_admin_roles_survive_failed_update_and_ambiguous_store_is_refused() {
    use qid_core::{error::QidError, models::Admin};
    use qid_storage::{AdminRepository, FileRepository};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    let first = Admin {
        id: "first-admin".into(),
        tenant_id: "tenant".into(),
        subject: "subject".into(),
        roles: vec!["reader".into()],
        created_at: 1,
    };
    repo.upsert_admin(&first).await.unwrap();
    let second = Admin {
        id: "second-admin".into(),
        roles: vec!["auditor".into()],
        created_at: 2,
        ..first.clone()
    };
    support::assert_staging_failure(&path, repo.upsert_admin(&second)).await;
    assert_eq!(
        repo.get_admin(&first.tenant_id, &first.subject)
            .await
            .unwrap()
            .unwrap()
            .roles,
        first.roles
    );
    drop(repo);
    let mut fixture: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    fixture["store"]["admins"][&second.id] = serde_json::to_value(&second).unwrap();
    let before = serde_json::to_vec(&fixture).unwrap();
    std::fs::write(&path, &before).unwrap();
    assert!(matches!(
        FileRepository::new(path.to_str().unwrap()).await,
        Err(QidError::Config { .. })
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[tokio::test]
async fn admin_elevation_identity_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_admin_elevation_identity_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-admin-elevation").await;
    contracts::assert_admin_elevation_identity_ownership(&file).await;
}

#[tokio::test]
async fn ciam_verification_challenge_identity_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_ciam_verification_challenge_identity_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-ciam-verification").await;
    contracts::assert_ciam_verification_challenge_identity_ownership(&file).await;
}

#[tokio::test]
async fn password_reset_token_identity_ownership_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_password_reset_token_identity_ownership(&sql).await;
    let file = support::file_repo("ownership-contract-password-reset").await;
    contracts::assert_password_reset_token_identity_ownership(&file).await;
}

#[tokio::test]
async fn ciam_identity_link_concurrent_subject_holds_in_both_backends() {
    let file = support::file_repo("ownership-contract-ciam-link-race").await;
    contracts::assert_ciam_identity_link_concurrent_subject(&file).await;
    let sql = support::sql_repo().await;
    contracts::assert_ciam_identity_link_concurrent_subject(&sql).await;
    sql.close().await;
}

#[tokio::test]
async fn file_rejects_ambiguous_webauthn_bindings_on_open() {
    use qid_core::{error::QidError, models::WebAuthnCredential};
    use qid_storage::{CredentialRepository, FileRepository};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    let first = WebAuthnCredential {
        id: "shared-record".into(),
        user_id: "alice".into(),
        credential_id: vec![1],
        public_key: vec![2],
        counter: 7,
        aaguid: vec![3; 16],
        device_name: Some("first key".into()),
        created_at: 1,
    };
    repo.migrate().await.unwrap();
    support::assert_staging_failure(&path, repo.store_webauthn_credential(&first)).await;
    assert!(
        repo.get_webauthn_credentials("alice")
            .await
            .unwrap()
            .is_empty()
    );
    repo.store_webauthn_credential(&first).await.unwrap();
    drop(repo);
    let mut fixture: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for second in [
        WebAuthnCredential {
            credential_id: vec![4],
            ..first.clone()
        },
        WebAuthnCredential {
            id: "other".into(),
            ..first.clone()
        },
        WebAuthnCredential {
            id: "other".into(),
            credential_id: vec![4],
            user_id: "bob".into(),
            ..first.clone()
        },
    ] {
        fixture["store"]["webauthn_credentials"]["alice"] = serde_json::json!([first, second]);
        let before = serde_json::to_vec(&fixture).unwrap();
        std::fs::write(&path, &before).unwrap();
        assert!(matches!(
            FileRepository::new(path.to_str().unwrap()).await,
            Err(QidError::Config { .. })
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}

#[tokio::test]
async fn audit_chain_integrity_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_audit_chain_integrity(&sql).await;
    use qid_storage::AuditRepository;
    let (file, path) = support::file_repo_with_path("ownership-contract-audit-chain").await;
    contracts::assert_audit_chain_integrity(&file).await;
    let mut next = file
        .list_audit_events(None, 1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let previous = next.event_hash.clone();
    next.id = "retry-append".into();
    next.created_at += 1;
    support::assert_staging_failure(&path, file.append_audit_event(&next)).await;
    file.append_audit_event(&next).await.unwrap();
    let latest = file
        .list_audit_events(None, 1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(latest.id, next.id);
    assert_eq!(latest.previous_hash, previous);
}

#[tokio::test]
async fn realm_record_counts_hold_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_realm_record_counts(&sql).await;
    let file = support::file_repo("ownership-contract-realm-counts").await;
    contracts::assert_realm_record_counts(&file).await;
}

#[tokio::test]
async fn backend_list_ordering_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_backend_list_ordering(&sql).await;
    let file = support::file_repo("ownership-contract-list-ordering").await;
    contracts::assert_backend_list_ordering(&file).await;
}
