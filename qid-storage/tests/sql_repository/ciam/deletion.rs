use super::super::*;

struct CiamDeletionFixture {
    user: User,
    password: PasswordCredential,
    profile: CiamProgressiveProfile,
    consent: CiamConsentGrant,
    challenge: CiamVerificationChallengeRecord,
    reset: PasswordResetToken,
    link: CiamIdentityLink,
}

impl CiamDeletionFixture {
    fn new(id: &str) -> Self {
        Self {
            user: User {
                id: id.into(),
                realm_id: "realm-ciam-delete".into(),
                email: Some(format!("{id}@example.com")),
                email_verified: true,
                display_name: Some(id.into()),
                failed_login_attempts: 0,
                locked_until: None,
                org: None,
            },
            password: PasswordCredential {
                user_id: id.into(),
                hash: format!("hash-{id}"),
                algorithm: "argon2id".into(),
            },
            profile: CiamProgressiveProfile {
                id: format!("profile-{id}"),
                realm_id: "realm-ciam-delete".into(),
                user_id: id.into(),
                profile_json: serde_json::json!({"name": id}),
                passwordless_migrated_at: Some(200),
                created_at: 100,
                updated_at: 200,
            },
            consent: CiamConsentGrant {
                client_registration_id: Some("client".into()),
                id: format!("consent-{id}"),
                realm_id: "realm-ciam-delete".into(),
                user_id: id.into(),
                client_id: "client".into(),
                granted_claims: vec!["email".into()],
                terms_version: Some("v1".into()),
                granted_at_epoch_seconds: 100,
                revoked: false,
            },
            challenge: CiamVerificationChallengeRecord {
                id: format!("challenge-{id}"),
                realm_id: "realm-ciam-delete".into(),
                user_id: id.into(),
                channel: "email".into(),
                address: format!("{id}@example.com"),
                purpose: "email_verification".into(),
                code_hash: "code-hash".into(),
                attempt_count: 0,
                expires_at_epoch_seconds: 900,
                consumed_at_epoch_seconds: None,
                created_at_epoch_seconds: 100,
            },
            reset: PasswordResetToken {
                id: format!("reset-{id}"),
                realm_id: "realm-ciam-delete".into(),
                user_id: id.into(),
                token_hash: "reset-hash".into(),
                device_id: Some("device".into()),
                recipient_hash: Some(qid_core::util::sha256_base64url(format!(
                    "{id}@example.com"
                ))),
                expires_at_epoch_seconds: 900,
                consumed_at_epoch_seconds: None,
                created_at_epoch_seconds: 100,
            },
            link: CiamIdentityLink {
                id: format!("link-{id}"),
                realm_id: "realm-ciam-delete".into(),
                user_id: id.into(),
                provider: "google".into(),
                external_subject: format!("subject-{id}"),
                external_email: Some(format!("{id}@example.com")),
                profile_json: serde_json::json!({"name": id}),
                linked_at_epoch_seconds: 200,
                verified: true,
            },
        }
    }

    async fn store(&self, repo: &(impl UserRepository + CiamRepository)) {
        repo.create_user(&self.user).await.unwrap();
        repo.store_password_credential(&self.password)
            .await
            .unwrap();
        repo.store_ciam_progressive_profile(&self.profile)
            .await
            .unwrap();
        repo.store_ciam_consent_grant(&self.consent).await.unwrap();
        repo.store_ciam_verification_challenge(&self.challenge)
            .await
            .unwrap();
        repo.store_password_reset_token(&self.reset).await.unwrap();
        repo.store_ciam_identity_link(&self.link).await.unwrap();
    }

    async fn assert_present(&self, repo: &(impl UserRepository + CiamRepository)) {
        let realm = RealmId::from(self.user.realm_id.as_str());
        assert_eq!(
            serde_json::to_value(repo.get_user_by_id(&self.user.id).await.unwrap()).unwrap(),
            serde_json::to_value(Some(&self.user)).unwrap()
        );
        assert_eq!(
            serde_json::to_value(repo.get_password_credential(&self.user.id).await.unwrap())
                .unwrap(),
            serde_json::to_value(Some(&self.password)).unwrap()
        );
        assert_eq!(
            repo.get_ciam_progressive_profile(&realm, &self.user.id)
                .await
                .unwrap(),
            Some(self.profile.clone())
        );
        assert_eq!(
            repo.list_ciam_consent_grants(&realm, &self.user.id, None)
                .await
                .unwrap(),
            vec![self.consent.clone()]
        );
        assert_eq!(
            repo.get_ciam_verification_challenge(&realm, &self.challenge.id)
                .await
                .unwrap(),
            Some(self.challenge.clone())
        );
        assert_eq!(
            repo.get_password_reset_token(&self.reset.id).await.unwrap(),
            Some(self.reset.clone())
        );
        assert_eq!(
            repo.list_ciam_identity_links(&realm, &self.user.id)
                .await
                .unwrap(),
            vec![self.link.clone()]
        );
        assert_eq!(
            repo.get_ciam_identity_link(&realm, &self.link.id)
                .await
                .unwrap(),
            Some(self.link.clone())
        );
        assert_eq!(
            repo.get_ciam_identity_link_by_external_subject(
                &realm,
                &self.link.provider,
                &self.link.external_subject
            )
            .await
            .unwrap(),
            Some(self.link.clone())
        );
    }

    async fn assert_deleted(&self, repo: &(impl UserRepository + CiamRepository)) {
        let realm = RealmId::from(self.user.realm_id.as_str());
        assert!(repo.get_user_by_id(&self.user.id).await.unwrap().is_none());
        assert!(
            repo.get_password_credential(&self.user.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.get_ciam_progressive_profile(&realm, &self.user.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.list_ciam_consent_grants(&realm, &self.user.id, None)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            repo.get_ciam_verification_challenge(&realm, &self.challenge.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.get_password_reset_token(&self.reset.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            repo.list_ciam_identity_links(&realm, &self.user.id)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            repo.get_ciam_identity_link(&realm, &self.link.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !repo
                .list_ciam_passwordless_migrations(&realm)
                .await
                .unwrap()
                .iter()
                .any(|p| p.user_id == self.user.id)
        );
    }
}

async fn assert_ciam_user_deletion(
    repo: &(
         impl RealmRepository
         + ClientRepository
         + UserRepository
         + CiamRepository
         + SaasRepository
         + AuditRepository
     ),
) {
    let realm = RealmId::from("realm-ciam-delete");
    repo.create_realm(
        &"tenant-saas".into(),
        &realm,
        "https://ciam.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "client",
        realm.as_str(),
        "client",
    ))
    .await
    .unwrap();
    let victim = CiamDeletionFixture::new("victim");
    let survivor = CiamDeletionFixture::new("survivor");
    victim.store(repo).await;
    survivor.store(repo).await;
    victim.assert_present(repo).await;
    survivor.assert_present(repo).await;
    let brand = CiamBrand {
        realm_id: realm.0.clone(),
        ..sample_ciam_brand()
    };
    repo.store_ciam_brand(&brand).await.unwrap();
    repo.append_audit_event(&AuditEvent {
        id: "audit-victim".into(),
        realm_id: Some(realm.0.clone()),
        actor: victim.user.id.clone(),
        action: "user.create".into(),
        target_type: "user".into(),
        target_id: victim.user.id.clone(),
        reason: "test".into(),
        metadata_json: serde_json::json!({}),
        created_at: 100,
        previous_hash: None,
        event_hash: None,
    })
    .await
    .unwrap();
    let audit_before = repo.list_audit_events(Some(&realm), 10).await.unwrap();

    repo.delete_user(&victim.user.id, None).await.unwrap();
    victim.assert_deleted(repo).await;
    survivor.assert_present(repo).await;
    assert!(
        repo.get_ciam_identity_link_by_external_subject(
            &realm,
            &victim.link.provider,
            &victim.link.external_subject
        )
        .await
        .unwrap()
        .is_none()
    );
    assert_eq!(
        repo.list_ciam_passwordless_migrations(&realm)
            .await
            .unwrap(),
        vec![survivor.profile.clone()]
    );
    assert_eq!(
        repo.list_ciam_brands(&brand.tenant_id).await.unwrap(),
        vec![brand]
    );
    assert_eq!(
        serde_json::to_value(repo.list_audit_events(Some(&realm), 10).await.unwrap()).unwrap(),
        serde_json::to_value(audit_before).unwrap()
    );
    assert_eq!(
        repo.get_realm_issuer(&realm).await.unwrap().as_deref(),
        Some("https://ciam.example.com")
    );

    let reclaimed = CiamIdentityLink {
        id: "link-reclaimed".into(),
        user_id: survivor.user.id.clone(),
        ..victim.link.clone()
    };
    repo.store_ciam_identity_link(&reclaimed).await.unwrap();
    assert_eq!(
        repo.get_ciam_identity_link_by_external_subject(
            &realm,
            &reclaimed.provider,
            &reclaimed.external_subject
        )
        .await
        .unwrap(),
        Some(reclaimed)
    );
}

#[tokio::test]
async fn test_sql_ciam_user_deletion() {
    assert_ciam_user_deletion(&sql_repo().await).await;
}

#[tokio::test]
async fn test_file_ciam_user_deletion_and_reopen() {
    let path = std::env::temp_dir().join(format!("qid_ciam_delete_{}.json", ulid::Ulid::new()));
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.migrate().await.unwrap();
    assert_ciam_user_deletion(&repo).await;
    drop(repo);

    let reopened = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    CiamDeletionFixture::new("victim")
        .assert_deleted(&reopened)
        .await;
    let realm = RealmId::from("realm-ciam-delete");
    let reclaimed = reopened
        .get_ciam_identity_link_by_external_subject(&realm, "google", "subject-victim")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reclaimed.user_id, "survivor");
    // Remove only the newly claimed link so the survivor's original state can be compared exactly.
    reopened
        .delete_ciam_identity_link(&realm, &reclaimed.id)
        .await
        .unwrap();
    CiamDeletionFixture::new("survivor")
        .assert_present(&reopened)
        .await;
    assert_eq!(
        reopened
            .list_audit_events(Some(&realm), 10)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        reopened
            .list_ciam_brands("tenant-saas")
            .await
            .unwrap()
            .len(),
        1
    );
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}
