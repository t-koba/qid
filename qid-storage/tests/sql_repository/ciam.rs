use super::*;

async fn assert_ciam_repository_round_trip(
    repo: &(impl RealmRepository + ClientRepository + UserRepository + CiamRepository),
) {
    repo.create_realm(
        &"tenant-ciam".into(),
        &"realm-ciam".into(),
        "https://ciam.example.com",
        Some("CIAM realm"),
    )
    .await
    .expect("create CIAM realm failed");
    repo.create_user(&User {
        id: "user-ciam".to_string(),
        realm_id: "realm-ciam".to_string(),
        email: Some("ciam@example.com".to_string()),
        email_verified: false,
        display_name: Some("CIAM User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create CIAM user failed");

    repo.create_client(&sample_cross_realm_client(
        "client-ciam",
        "realm-ciam",
        "client-ciam",
    ))
    .await
    .unwrap();
    let consent = CiamConsentGrant {
        client_registration_id: Some("client-ciam".to_string()),
        id: "consent-1".to_string(),
        realm_id: "realm-ciam".to_string(),
        user_id: "user-ciam".to_string(),
        client_id: "client-ciam".to_string(),
        granted_claims: vec!["email".to_string(), "profile".to_string()],
        terms_version: Some("2026-06".to_string()),
        granted_at_epoch_seconds: 1_800_000_000,
        revoked: false,
    };
    repo.store_ciam_consent_grant(&consent)
        .await
        .expect("store CIAM consent failed");
    let grants = repo
        .list_ciam_consent_grants(
            &RealmId::from("realm-ciam"),
            "user-ciam",
            Some("client-ciam"),
        )
        .await
        .expect("list CIAM consent failed");
    assert_eq!(grants, vec![consent.clone()]);
    repo.revoke_ciam_consent_grant("consent-1", 1_800_000_100)
        .await
        .expect("revoke CIAM consent failed");
    let grants = repo
        .list_ciam_consent_grants(
            &RealmId::from("realm-ciam"),
            "user-ciam",
            Some("client-ciam"),
        )
        .await
        .expect("list revoked CIAM consent failed");
    assert!(grants[0].revoked);

    let challenge = CiamVerificationChallengeRecord {
        id: "verify-1".to_string(),
        realm_id: "realm-ciam".to_string(),
        user_id: "user-ciam".to_string(),
        channel: "email".to_string(),
        address: "ciam@example.com".to_string(),
        purpose: "email_verification".to_string(),
        code_hash: "hash".to_string(),
        attempt_count: 0,
        expires_at_epoch_seconds: 1_800_000_600,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 1_800_000_000,
    };
    repo.store_ciam_verification_challenge(&challenge)
        .await
        .expect("store CIAM verification failed");
    let realm = RealmId::from("realm-ciam");
    let wrong_realm = RealmId::from("realm-other");
    assert!(
        repo.get_ciam_verification_challenge(&wrong_realm, "verify-1")
            .await
            .expect("wrong-realm CIAM verification lookup failed")
            .is_none(),
        "verification challenges must be hidden outside their realm"
    );
    assert!(
        repo.attempt_ciam_verification_challenge(
            &wrong_realm,
            "verify-1",
            &challenge.code_hash,
            false,
            1_800_000_040,
            5,
        )
        .await
        .is_err(),
        "wrong realm must not consume a verification challenge"
    );
    let unconsumed = repo
        .get_ciam_verification_challenge(&realm, "verify-1")
        .await
        .expect("get CIAM verification after wrong-realm attempt failed")
        .expect("CIAM verification missing");
    assert_eq!(unconsumed.consumed_at_epoch_seconds, None);

    repo.attempt_ciam_verification_challenge(
        &realm,
        "verify-1",
        &challenge.code_hash,
        true,
        1_800_000_050,
        5,
    )
    .await
    .expect("consume CIAM verification failed");
    let consumed = repo
        .get_ciam_verification_challenge(&realm, "verify-1")
        .await
        .expect("get CIAM verification failed")
        .expect("CIAM verification missing");
    assert_eq!(consumed.consumed_at_epoch_seconds, Some(1_800_000_050));

    let link = CiamIdentityLink {
        id: "link-1".to_string(),
        realm_id: "realm-ciam".to_string(),
        user_id: "user-ciam".to_string(),
        provider: "google".to_string(),
        external_subject: "google-subject-1".to_string(),
        external_email: Some("social@example.com".to_string()),
        profile_json: serde_json::json!({"name":"Social User"}),
        linked_at_epoch_seconds: 1_800_000_200,
        verified: true,
    };
    repo.store_ciam_identity_link(&link)
        .await
        .expect("store CIAM identity link failed");
    let links = repo
        .list_ciam_identity_links(&RealmId::from("realm-ciam"), "user-ciam")
        .await
        .expect("list CIAM identity links failed");
    assert_eq!(links, vec![link.clone()]);
    let external = repo
        .get_ciam_identity_link_by_external_subject(
            &RealmId::from("realm-ciam"),
            "google",
            "google-subject-1",
        )
        .await
        .expect("lookup CIAM identity link failed")
        .expect("CIAM identity link missing");
    assert_eq!(external.id, "link-1");
    let mut duplicate = link.clone();
    duplicate.id = "link-duplicate".to_string();
    let duplicate_error = repo
        .store_ciam_identity_link(&duplicate)
        .await
        .expect_err("verified duplicate external subject must be rejected");
    assert!(
        matches!(
            duplicate_error,
            qid_core::error::QidError::BadRequest { .. }
        ),
        "duplicate external subject must be BadRequest, got {duplicate_error:?}"
    );
    assert_eq!(
        repo.list_ciam_identity_links(&RealmId::from("realm-ciam"), "user-ciam")
            .await
            .expect("list CIAM links after duplicate rejection failed"),
        vec![link.clone()],
        "duplicate external subject must not mutate the incumbent"
    );
    let mut invalid = link.clone();
    invalid.id = "link-invalid".to_string();
    invalid.profile_json = serde_json::json!(["not", "object"]);
    assert!(repo.store_ciam_identity_link(&invalid).await.is_err());
    repo.delete_ciam_identity_link(&RealmId::from("realm-ciam"), "link-1")
        .await
        .expect("delete CIAM identity link failed");
    assert!(
        repo.get_ciam_identity_link(&RealmId::from("realm-ciam"), "link-1")
            .await
            .expect("get deleted CIAM identity link failed")
            .is_none()
    );

    let reset = PasswordResetToken {
        id: "reset-1".to_string(),
        realm_id: "realm-ciam".to_string(),
        user_id: "user-ciam".to_string(),
        token_hash: "reset-hash".to_string(),
        device_id: Some("device-1".to_string()),
        risk_json: serde_json::json!({"score": 20}),
        expires_at_epoch_seconds: 1_800_000_900,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 1_800_000_000,
    };
    repo.store_password_reset_token(&reset)
        .await
        .expect("store password reset token failed");
    repo.consume_password_reset_token("reset-1", 1_800_000_100)
        .await
        .expect("consume password reset token failed");
    let reset = repo
        .get_password_reset_token("reset-1")
        .await
        .expect("get password reset token failed")
        .expect("password reset token missing");
    assert_eq!(reset.consumed_at_epoch_seconds, Some(1_800_000_100));
}

#[tokio::test]
async fn test_sql_ciam_repository_round_trip() {
    let repo = sql_repo().await;

    assert_ciam_repository_round_trip(&repo).await;
}

#[tokio::test]
async fn test_file_ciam_repository_round_trip() {
    let repo = file_repo("test_ciam").await;

    assert_ciam_repository_round_trip(&repo).await;
}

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
                risk_json: serde_json::json!({"score": 20}),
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

async fn assert_ciam_identity_link_id_binding(
    repo: &(impl RealmRepository + ClientRepository + UserRepository + CiamRepository),
) {
    for realm in ["realm-link", "realm-link-other"] {
        repo.create_realm(
            &"tenant-link".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    for (id, realm) in [
        ("user-link", "realm-link"),
        ("user-link-other", "realm-link"),
        ("user-link-realm", "realm-link-other"),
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
        .unwrap();
    }
    let mut incumbent = CiamIdentityLink {
        id: "link-owner-1".to_string(),
        realm_id: "realm-link".to_string(),
        user_id: "user-link".to_string(),
        provider: "google".to_string(),
        external_subject: "subject-1".to_string(),
        external_email: Some("social@example.com".to_string()),
        profile_json: serde_json::json!({"name": "Original"}),
        linked_at_epoch_seconds: 1_800_000_000,
        verified: false,
    };
    repo.store_ciam_identity_link(&incumbent).await.unwrap();
    // Same-owner contact/profile updates and verification promotion remain supported.
    incumbent.external_email = Some("updated@example.com".to_string());
    incumbent.profile_json = serde_json::json!({"name": "Updated"});
    repo.store_ciam_identity_link(&incumbent).await.unwrap();
    incumbent.verified = true;
    repo.store_ciam_identity_link(&incumbent).await.unwrap();
    incumbent.profile_json = serde_json::json!({"name": "Updated after verification"});
    repo.store_ciam_identity_link(&incumbent).await.unwrap();

    let mut cross_user = incumbent.clone();
    cross_user.user_id = "user-link-other".to_string();
    let mut cross_realm = incumbent.clone();
    cross_realm.realm_id = "realm-link-other".to_string();
    cross_realm.user_id = "user-link-realm".to_string();
    let mut changed_provider = incumbent.clone();
    changed_provider.provider = "github".to_string();
    let mut changed_subject = incumbent.clone();
    changed_subject.external_subject = "subject-2".to_string();

    let mut downgrade = incumbent.clone();
    downgrade.verified = false;
    let error = repo.store_ciam_identity_link(&downgrade).await.unwrap_err();
    assert!(matches!(
        error,
        qid_core::error::QidError::BadRequest { .. }
    ));

    for mut collision in [cross_user, cross_realm, changed_provider, changed_subject] {
        collision.profile_json = serde_json::json!({"name": "Must not persist"});
        for verified in [false, true] {
            collision.verified = verified;
            let error = repo.store_ciam_identity_link(&collision).await.unwrap_err();
            assert!(
                matches!(error, qid_core::error::QidError::Conflict { .. }),
                "owner/key reuse must conflict, got {error:?}"
            );
            assert_eq!(
                repo.get_ciam_identity_link(&"realm-link".into(), &incumbent.id)
                    .await
                    .unwrap(),
                Some(incumbent.clone())
            );
            assert_eq!(
                repo.list_ciam_identity_links(&"realm-link".into(), "user-link")
                    .await
                    .unwrap(),
                vec![incumbent.clone()]
            );
            for (realm, user) in [
                ("realm-link", "user-link-other"),
                ("realm-link-other", "user-link-realm"),
            ] {
                assert!(
                    repo.list_ciam_identity_links(&realm.into(), user)
                        .await
                        .unwrap()
                        .is_empty()
                );
            }
        }
    }
    assert_eq!(
        repo.get_ciam_identity_link_by_external_subject(
            &"realm-link".into(),
            "google",
            "subject-1"
        )
        .await
        .unwrap(),
        Some(incumbent.clone())
    );
    // A different ID still cannot claim the same realm/provider/subject.
    let mut duplicate = incumbent.clone();
    duplicate.id = "link-owner-duplicate".to_string();
    let error = repo.store_ciam_identity_link(&duplicate).await.unwrap_err();
    assert!(matches!(
        error,
        qid_core::error::QidError::BadRequest { .. }
    ));
    assert_eq!(
        repo.list_ciam_identity_links(&"realm-link".into(), "user-link")
            .await
            .unwrap(),
        vec![incumbent]
    );
}

#[tokio::test]
async fn test_sql_ciam_identity_link_id_binding() {
    assert_ciam_identity_link_id_binding(&sql_repo().await).await;
}

#[tokio::test]
async fn test_file_ciam_identity_link_id_binding() {
    assert_ciam_identity_link_id_binding(&file_repo("ciam_link_binding").await).await;
}

async fn assert_ciam_only_verified_subjects_authenticate(
    repo: &(impl RealmRepository + ClientRepository + UserRepository + CiamRepository),
) {
    let realm = RealmId::from("realm-link-trust");
    repo.create_realm(
        &"tenant-link-trust".into(),
        &realm,
        "https://trust.example.com",
        None,
    )
    .await
    .unwrap();
    for id in ["legacy-owner", "trusted-owner"] {
        repo.create_user(&User {
            id: id.to_string(),
            realm_id: realm.0.clone(),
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
    let mut legacy = CiamIdentityLink {
        id: "legacy-link".to_string(),
        realm_id: realm.0.clone(),
        user_id: "legacy-owner".to_string(),
        provider: "google".to_string(),
        external_subject: "shared-subject".to_string(),
        external_email: None,
        profile_json: serde_json::json!({}),
        linked_at_epoch_seconds: 1_800_000_000,
        verified: false,
    };
    repo.store_ciam_identity_link(&legacy).await.unwrap();
    assert_eq!(
        repo.get_ciam_identity_link_by_external_subject(&realm, "google", "shared-subject")
            .await
            .unwrap(),
        None
    );
    let mut trusted = legacy.clone();
    trusted.id = "trusted-link".to_string();
    trusted.user_id = "trusted-owner".to_string();
    trusted.verified = true;
    // An unverified row owned by someone else cannot reserve the provider subject.
    repo.store_ciam_identity_link(&trusted).await.unwrap();
    // Unverified rows can also be stored after a verified mapping exists.
    legacy.id = "second-legacy-link".to_string();
    repo.store_ciam_identity_link(&legacy).await.unwrap();
    assert_eq!(
        repo.get_ciam_identity_link_by_external_subject(&realm, "google", "shared-subject")
            .await
            .unwrap(),
        Some(trusted.clone())
    );
    // Neither a new verified ID nor promotion of a legacy row may steal the subject.
    let mut duplicate = trusted.clone();
    duplicate.id = "duplicate-verified-link".to_string();
    let duplicate_error = repo
        .store_ciam_identity_link(&duplicate)
        .await
        .expect_err("duplicate verified subject must be rejected");
    assert!(matches!(
        duplicate_error,
        qid_core::error::QidError::BadRequest { .. }
    ));
    let mut promoted = legacy.clone();
    promoted.verified = true;
    let promotion_error = repo
        .store_ciam_identity_link(&promoted)
        .await
        .expect_err("promotion must not steal a verified subject");
    assert!(matches!(
        promotion_error,
        qid_core::error::QidError::BadRequest { .. }
    ));
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &legacy.id)
            .await
            .unwrap(),
        Some(legacy)
    );
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &duplicate.id)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        repo.get_ciam_identity_link_by_external_subject(&realm, "google", "shared-subject")
            .await
            .unwrap(),
        Some(trusted)
    );
}

#[tokio::test]
async fn test_sql_ciam_only_verified_subjects_authenticate() {
    assert_ciam_only_verified_subjects_authenticate(&sql_repo().await).await;
}

#[tokio::test]
async fn test_file_ciam_only_verified_subjects_authenticate() {
    assert_ciam_only_verified_subjects_authenticate(&file_repo("ciam_link_trust").await).await;
}

async fn assert_ciam_verified_subject_concurrent_inserts_are_classified(
    repo: &(impl RealmRepository + ClientRepository + UserRepository + CiamRepository + Clone),
) {
    const CONTENDERS: usize = 40;
    let realm = RealmId::from("realm-ciam-identity-race");
    repo.create_realm(
        &TenantId::from("tenant-ciam-identity-race"),
        &realm,
        "https://identity-race.example.com",
        None,
    )
    .await
    .unwrap();
    let candidates: Vec<CiamIdentityLink> = (0..CONTENDERS)
        .map(|index| CiamIdentityLink {
            id: format!("race-link-{index}"),
            realm_id: realm.0.clone(),
            user_id: format!("race-user-{index}"),
            provider: "google".to_string(),
            external_subject: "competing-verified-subject".to_string(),
            external_email: None,
            profile_json: serde_json::json!({}),
            linked_at_epoch_seconds: 1_800_000_000,
            verified: true,
        })
        .collect();
    for candidate in &candidates {
        repo.create_user(&User {
            id: candidate.user_id.clone(),
            realm_id: realm.0.clone(),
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

    let repository: Arc<dyn CiamRepository> = Arc::new(repo.clone());
    // Release all repository calls together to expose the former SQL precheck/write race.
    let start = Arc::new(tokio::sync::Barrier::new(CONTENDERS));
    let mut tasks = tokio::task::JoinSet::new();
    for candidate in candidates.iter().cloned() {
        let repository = Arc::clone(&repository);
        let start = Arc::clone(&start);
        tasks.spawn(async move {
            start.wait().await;
            let result = repository.store_ciam_identity_link(&candidate).await;
            (candidate, result)
        });
    }

    let mut winners = Vec::new();
    let mut bad_request_losers = 0;
    while let Some(result) = tasks.join_next().await {
        let (candidate, result) = result.expect("join concurrent CIAM identity-link writer");
        match result {
            Ok(()) => winners.push(candidate),
            Err(qid_core::error::QidError::BadRequest { .. }) => bad_request_losers += 1,
            Err(error) => panic!("concurrent duplicate must be BadRequest, got {error:?}"),
        }
    }
    assert_eq!(
        winners.len(),
        1,
        "exactly one verified subject contender wins"
    );
    assert_eq!(bad_request_losers, CONTENDERS - 1);
    let winner = winners.pop().unwrap();
    assert_eq!(
        repo.get_ciam_identity_link_by_external_subject(
            &realm,
            "google",
            "competing-verified-subject",
        )
        .await
        .unwrap(),
        Some(winner.clone())
    );
    for candidate in candidates {
        assert_eq!(
            repo.get_ciam_identity_link(&realm, &candidate.id)
                .await
                .unwrap(),
            (candidate.id == winner.id).then_some(winner.clone()),
            "only the successful contender may persist"
        );
    }
}

#[tokio::test]
async fn test_sql_ciam_verified_subject_concurrent_insert_classification() {
    assert_ciam_verified_subject_concurrent_inserts_are_classified(&sql_repo().await).await;
}

#[tokio::test]
async fn test_file_ciam_verified_subject_concurrent_insert_classification() {
    assert_ciam_verified_subject_concurrent_inserts_are_classified(
        &file_repo("ciam_link_verified_race").await,
    )
    .await;
}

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
#[tokio::test]
async fn test_sql_ciam_consent_grant_owner_conflict() {
    let repo = sql_repo().await;
    support::assert_ciam_consent_grant_owner_conflict(&repo).await;
}

#[tokio::test]
async fn test_file_ciam_consent_grant_owner_conflict() {
    let repo = file_repo("test_ciam_consent_owner").await;
    support::assert_ciam_consent_grant_owner_conflict(&repo).await;
}
