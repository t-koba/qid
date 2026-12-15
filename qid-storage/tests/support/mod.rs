#![cfg(test)]
#![allow(dead_code)]

use qid_core::error::QidError;
use qid_core::models::{
    AccessToken, Admin, AdminApproval, AdminElevation, AuditEvent, AuditRetentionConfig,
    AuthorizationCode, BackchannelAuthenticationGrant, CiamBrand, CiamConsentGrant,
    CiamIdentityLink, CiamProgressiveProfile, CiamVerificationChallengeRecord, Client,
    CustomDomain, DelegatedTenantAdmin, Device, DeviceAuthorizationGrant, FedCmIdentity,
    IgaAccessGrantRecord, IgaAccessRequestRecord, IgaAccessReviewCampaignRecord,
    IgaAccessReviewDecisionRecord, IgaApprovalRecord, IgaCertificationRecord, IgaFindingRecord,
    IgaJitPrivilegeGrantRecord, MarketplaceConnector, MarketplaceConnectorType, ParRequest,
    PasswordResetToken, PolicyBundle, RelationshipTuple, ServiceAccount, Session, TokenFamily,
    TokenFormat, TotpCredential, UsageBillingEvent, User, VcCredentialStatusRecord,
    WebAuthnCredential, WorkloadCertificate, WorkloadIdentity,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_storage::{FileRepository, SqlRepository, SsfStreamRecord, prelude::*};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Barrier;

pub mod attestation;

#[path = "sqlite_schema.rs"]
mod sqlite_schema;
pub use sqlite_schema::{copy_schema_template, remove_sqlite_database_files};

pub fn sqlite_main_path(path: &Path) -> PathBuf {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return path.to_path_buf();
    };
    ["-wal", "-shm", "-journal"]
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .map_or_else(|| path.to_path_buf(), |name| path.with_file_name(name))
}

pub fn clean_storage_test_databases(dir: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let database = sqlite_main_path(&entry?.path());
        let name = database
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if name.starts_with("test_") && name.ends_with(".db") {
            remove_sqlite_database_files(&database)?;
        }
    }
    Ok(())
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("qid_storage_{}", ulid::Ulid::new()));
        // Exclusive creation: never reuse or sweep a different process's files.
        std::fs::create_dir(&path).expect("create isolated storage test directory");
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        clean_storage_test_databases(&self.0).expect("remove isolated storage test database files");
        std::fs::remove_dir(&self.0).expect("remove isolated storage test directory");
    }
}

struct TestDatabases {
    directory: TestDirectory,
    repositories: Vec<SqlRepository>,
}

impl Drop for TestDatabases {
    fn drop(&mut self) {
        if !self.repositories.is_empty() {
            // libtest drops this guard after the test future and its runtime.
            // Close SQLite workers before deleting files, including on Windows.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("create storage database cleanup runtime");
            runtime.block_on(async {
                for repo in self.repositories.drain(..) {
                    repo.close().await;
                }
            });
        }
        // TestDirectory removes only this thread's databases and sidecars next.
    }
}

thread_local! {
    // Each libtest thread owns an exclusive namespace, even across binaries.
    // RAII cleans up on normal exit and unwinding; abort/kill may leave files,
    // but no later process will reuse or sweep that abandoned namespace.
    static DATABASES: RefCell<TestDatabases> = RefCell::new(TestDatabases {
        directory: TestDirectory::new(),
        repositories: Vec::new(),
    });
}

pub fn db_url() -> String {
    DATABASES.with(|databases| {
        let path = databases
            .borrow()
            .directory
            .0
            .join(format!("test_{}.db", ulid::Ulid::new()));
        // Reserve this empty database exclusively; fresh-migration callers still
        // start without a schema, and template copies overwrite only our file.
        std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("reserve isolated storage test database");
        format!("sqlite:{}", path.display())
    })
}

pub async fn sql_repo() -> SqlRepository {
    let url = db_url();
    let path = Path::new(
        url.strip_prefix("sqlite:")
            .expect("test database url has sqlite prefix"),
    );
    // Migrations run once in the schema template and fresh-database coverage stays
    // in test_connect_and_migrate; copying keeps every test database isolated
    // without repeating the migration set.
    copy_schema_template(path).await;
    let repo = SqlRepository::connect(&url).await.expect("connect failed");
    DATABASES.with(|databases| databases.borrow_mut().repositories.push(repo.clone()));
    repo
}

pub async fn file_repo(prefix: &str) -> FileRepository {
    file_repo_with_path(prefix).await.0
}

pub async fn file_repo_with_path(prefix: &str) -> (FileRepository, PathBuf) {
    let dir = std::env::temp_dir().join("qid_test");
    std::fs::create_dir_all(&dir).ok();
    let path = dir.join(format!("{prefix}_{}.json", ulid::Ulid::new()));
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");
    (repo, path)
}

/// The owner-bound contract of a user: a record ID names one user and an
/// email names one user inside a realm, so a second user that carries
/// either is refused and the incumbent is left unchanged.
pub async fn assert_user_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + UserRepository,
{
    let realm = RealmId("realm-user-identity".to_string());
    repo.create_realm(
        &TenantId("tenant-user-identity".to_string()),
        &realm,
        "https://user-identity.example.com",
        Some("User Identity Realm"),
    )
    .await
    .expect("create user identity realm failed");
    let other_realm = RealmId("realm-user-identity-other".to_string());
    repo.create_realm(
        &TenantId("tenant-user-identity-other".to_string()),
        &other_realm,
        "https://user-identity-other.example.com",
        Some("Other User Identity Realm"),
    )
    .await
    .expect("create other user identity realm failed");

    let user = User {
        id: "user-identity-alice".to_string(),
        realm_id: realm.0.clone(),
        email: Some("alice@example.com".to_string()),
        email_verified: true,
        display_name: Some("Alice".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await.expect("create user failed");

    // A second user that carries the email in the realm is refused.
    let duplicate_email = User {
        id: "user-identity-alice-duplicate".to_string(),
        ..user.clone()
    };
    let err = repo
        .create_user(&duplicate_email)
        .await
        .expect_err("a second user for one email in a realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second user for one email in a realm must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the incumbent user must still exist");
    assert_eq!(
        stored.email, user.email,
        "the refusal changed the incumbent"
    );
    assert_eq!(stored.display_name, user.display_name);
    assert_eq!(stored.realm_id, user.realm_id);

    // A second user that carries the record ID is refused.
    let duplicate_id = User {
        id: user.id.clone(),
        email: Some("bob@example.com".to_string()),
        ..user.clone()
    };
    let err = repo
        .create_user(&duplicate_id)
        .await
        .expect_err("a second user for one record ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second user for one record ID must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the incumbent user must still exist");
    assert_eq!(
        stored.email, user.email,
        "the refusal changed the incumbent"
    );

    // The same email in another realm names another user, so it is allowed.
    let other = User {
        id: "user-identity-other-alice".to_string(),
        realm_id: other_realm.0.clone(),
        ..user.clone()
    };
    repo.create_user(&other)
        .await
        .expect("the same email in another realm must be allowed");

    // A user ID is global, so an ID another realm holds is refused too.
    let foreign_id = User {
        id: user.id.clone(),
        realm_id: other_realm.0.clone(),
        email: Some("bob@example.com".to_string()),
        ..user.clone()
    };
    let err = repo
        .create_user(&foreign_id)
        .await
        .expect_err("a user ID another realm holds must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a user ID another realm holds must be a conflict, got: {}",
        err.message()
    );

    // NULL email values do not collide, but the primary key still does.
    for id in ["user-no-email-a", "user-no-email-b"] {
        let anonymous = User {
            id: id.to_string(),
            email: None,
            ..user.clone()
        };
        repo.create_user(&anonymous)
            .await
            .expect("NULL emails may repeat");
        let err = repo
            .create_user(&anonymous)
            .await
            .expect_err("IDs may not repeat");
        assert!(
            matches!(err, qid_core::error::QidError::Conflict { message }
            if message == format!("user record ID {id} already exists"))
        );
    }

    // The update path holds the same rule: a user of the realm may not
    // take an email another user of that realm already holds, and both
    // incumbents are left unchanged.
    let bob = User {
        id: "user-identity-bob".to_string(),
        realm_id: realm.0.clone(),
        email: Some("bob@example.com".to_string()),
        ..user.clone()
    };
    repo.create_user(&bob).await.expect("create user failed");
    let mut renamed = bob.clone();
    renamed.email = Some("alice@example.com".to_string());
    let err = repo
        .update_user(&renamed, None)
        .await
        .expect_err("an update that takes another user's email must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "an update that takes another user's email must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_user_by_id(&bob.id)
        .await
        .expect("get user by id failed")
        .expect("the incumbent user must still exist");
    assert_eq!(stored.email, bob.email, "the refusal changed the incumbent");
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the incumbent user must still exist");
    assert_eq!(
        stored.email, user.email,
        "the refusal changed the incumbent"
    );

    // A user may keep its own email.
    let mut unchanged = user.clone();
    unchanged.display_name = Some("Alice (renamed)".to_string());
    repo.update_user(&unchanged, None)
        .await
        .expect("a user keeping its own email must be allowed");
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the user must still exist");
    assert_eq!(stored.email, user.email);
    assert_eq!(stored.display_name, unchanged.display_name);

    // The owner (realm) of a user does not change on update: an input that
    // names another realm is ignored, and the stored realm is unchanged.
    let mut moved = user.clone();
    moved.realm_id = other_realm.0.clone();
    moved.display_name = Some("moved".to_string());
    repo.update_user(&moved, None)
        .await
        .expect("an update may not change the owner, but must still apply");
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the user must still exist");
    assert_eq!(stored.realm_id, user.realm_id, "update changed the owner");
}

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

pub async fn assert_ciam_progressive_profile_owner_conflict<R>(repo: &R)
where
    R: RealmRepository + UserRepository + CiamRepository,
{
    let realm = RealmId::from("realm-ciam-profile-owner");
    repo.create_realm(
        &TenantId::from("tenant-ciam-profile-owner"),
        &realm,
        "https://ciam-profile-owner.example.com",
        Some("CIAM Profile Owner"),
    )
    .await
    .expect("create CIAM progressive-profile owner realm failed");
    let user = User {
        id: "user-ciam-profile-owner".to_string(),
        realm_id: realm.0.clone(),
        email: Some("profile-owner@example.com".to_string()),
        email_verified: false,
        display_name: Some("Profile Owner".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create CIAM progressive-profile owner user failed");
    let other_user = User {
        id: "user-ciam-profile-other".to_string(),
        realm_id: realm.0.clone(),
        email: Some("profile-other@example.com".to_string()),
        display_name: Some("Other Profile User".to_string()),
        ..user.clone()
    };
    repo.create_user(&other_user)
        .await
        .expect("create other CIAM progressive-profile user failed");

    let incumbent = CiamProgressiveProfile {
        id: "ciam-progressive-profile-shared-id".to_string(),
        realm_id: realm.0.clone(),
        user_id: user.id.clone(),
        profile_json: serde_json::json!({"name": "Original"}),
        passwordless_migrated_at: None,
        created_at: 100,
        updated_at: 100,
    };
    repo.store_ciam_progressive_profile(&incumbent)
        .await
        .expect("store initial CIAM progressive profile failed");

    let updated = CiamProgressiveProfile {
        profile_json: serde_json::json!({"name": "Updated"}),
        updated_at: 200,
        ..incumbent.clone()
    };
    repo.store_ciam_progressive_profile(&updated)
        .await
        .expect("same-owner CIAM progressive-profile update failed");
    assert_eq!(
        repo.get_ciam_progressive_profile(&realm, &user.id)
            .await
            .expect("get same-owner CIAM progressive profile failed"),
        Some(updated.clone())
    );

    let changed_identity = CiamProgressiveProfile {
        id: "replacement-ciam-progressive-profile-id".to_string(),
        ..updated.clone()
    };
    let error = repo
        .store_ciam_progressive_profile(&changed_identity)
        .await
        .expect_err("same-owner progressive-profile identity change must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "same-owner identity change must conflict, got {error:?}"
    );

    let foreign_owner = CiamProgressiveProfile {
        realm_id: realm.0.clone(),
        user_id: other_user.id.clone(),
        profile_json: serde_json::json!({"name": "Foreign replacement"}),
        updated_at: 300,
        ..updated.clone()
    };
    let error = repo
        .store_ciam_progressive_profile(&foreign_owner)
        .await
        .expect_err("cross-owner progressive-profile ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-owner ID reuse must conflict, got {error:?}"
    );
    assert_eq!(
        repo.get_ciam_progressive_profile(&realm, &user.id)
            .await
            .expect("get incumbent after refused replacement failed"),
        Some(updated)
    );
    assert!(
        repo.get_ciam_progressive_profile(&realm, &other_user.id)
            .await
            .expect("get foreign profile after refused insert failed")
            .is_none(),
        "cross-owner ID reuse must not create a foreign profile"
    );
}

pub async fn assert_ciam_consent_grant_revoke_idempotent<R>(repo: &R)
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
}

pub async fn assert_client_id_uniqueness<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId("realm-client-unique".to_string());
    repo.create_realm(
        &TenantId("tenant-client-unique".to_string()),
        &realm,
        "https://client-unique.example.com",
        Some("Client Unique Realm"),
    )
    .await
    .expect("create client unique realm failed");
    let other_realm = RealmId("realm-client-unique-other".to_string());
    repo.create_realm(
        &TenantId("tenant-client-unique-other".to_string()),
        &other_realm,
        "https://client-unique-other.example.com",
        Some("Other Client Unique Realm"),
    )
    .await
    .expect("create other client unique realm failed");

    let client = sample_cross_realm_client("client-unique-a", &realm.0, "shared-app");
    repo.create_client(&client)
        .await
        .expect("create client failed");

    // A second client in the same realm cannot carry the same client id.
    let duplicate = sample_cross_realm_client("client-unique-b", &realm.0, "shared-app");
    let err = repo
        .create_client(&duplicate)
        .await
        .expect_err("a second client with one client id must be refused");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a duplicate client id must be a conflict, got: {}",
        err.message()
    );
    let listed = repo
        .list_clients(&realm)
        .await
        .expect("list clients failed");
    assert_eq!(
        listed.len(),
        1,
        "the refused client changed the realm's clients"
    );

    // The same client id in another realm is another client.
    let elsewhere = sample_cross_realm_client("client-unique-c", &other_realm.0, "shared-app");
    repo.create_client(&elsewhere)
        .await
        .expect("the same client id in another realm must be allowed");
    let found = repo
        .find_clients_by_client_id(&[realm.clone(), other_realm.clone()], "shared-app")
        .await
        .expect("find clients by client id failed");
    assert_eq!(found.len(), 2, "one client per realm must be found");

    // A reused storage record ID cannot move the incumbent to another realm
    // or replace its client identity.
    let reused_id = sample_cross_realm_client("client-unique-a", &other_realm.0, "other-app");
    let err = repo
        .create_client(&reused_id)
        .await
        .expect_err("reusing a client record ID for another identity must conflict");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a reused client record ID must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_client_by_client_id(&realm, "shared-app")
        .await
        .expect("get incumbent after refused record-ID reuse failed")
        .expect("the incumbent client must remain stored");
    assert_eq!(
        serde_json::to_value(stored).expect("serialize stored incumbent"),
        serde_json::to_value(&client).expect("serialize original incumbent"),
        "a refused record-ID reuse must preserve every incumbent field"
    );
    assert!(
        repo.get_client_by_client_id(&other_realm, "other-app")
            .await
            .expect("get replacement after refused record-ID reuse failed")
            .is_none(),
        "a refused record-ID reuse must not create the replacement"
    );
}

pub async fn assert_client_id_ambiguity<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId("realm-client-ambiguity".to_string());
    repo.create_realm(
        &TenantId("tenant-client-ambiguity".to_string()),
        &realm,
        "https://client-ambiguity.example.com",
        Some("Client Ambiguity Realm"),
    )
    .await
    .expect("create client ambiguity realm failed");
    let other_realm = RealmId("realm-client-ambiguity-other".to_string());
    repo.create_realm(
        &TenantId("tenant-client-ambiguity-other".to_string()),
        &other_realm,
        "https://client-ambiguity-other.example.com",
        Some("Other Client Ambiguity Realm"),
    )
    .await
    .expect("create other client ambiguity realm failed");

    let client = sample_cross_realm_client("client-ambiguity-a", &realm.0, "shared-app");
    repo.create_client(&client)
        .await
        .expect("create client failed");

    // The id the realm holds is no ambiguity.
    qid_storage::ensure_client_id_unambiguous(
        repo,
        &[realm.clone(), other_realm.clone()],
        "shared-app",
        &realm,
    )
    .await
    .expect("the realm's own client id must be no ambiguity");

    // The same id in another served realm is a refusal that names the
    // realm that holds it.
    let elsewhere = sample_cross_realm_client("client-ambiguity-b", &other_realm.0, "shared-app");
    repo.create_client(&elsewhere)
        .await
        .expect("create the other client failed");
    let error = qid_storage::ensure_client_id_unambiguous(
        repo,
        &[realm.clone(), other_realm.clone()],
        "shared-app",
        &other_realm,
    )
    .await
    .expect_err("an id two served realms hold must be refused");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "the refusal must be a conflict, got: {}",
        error.message()
    );
    assert!(
        error.message().contains("shared-app"),
        "the refusal must name the client id, got: {}",
        error.message()
    );
    assert!(
        error.message().contains(&realm.0),
        "the refusal must name the realm that holds the id, got: {}",
        error.message()
    );

    // A realm the deployment does not serve holds no client of a request,
    // so an id it carries is no ambiguity.
    qid_storage::ensure_client_id_unambiguous(
        repo,
        std::slice::from_ref(&other_realm),
        "shared-app",
        &realm,
    )
    .await
    .expect("an unserved realm must not make the id ambiguous");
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

pub use qid_core::test_helpers::sample_cross_realm_client;

/// WebAuthn record IDs and raw credential IDs are globally unique, so neither
/// can be reused to attach another authenticator, even for the same user.
pub async fn assert_webauthn_credential_ownership_and_counter_acceptance<R>(repo: &R)
where
    R: RealmRepository + UserRepository + CredentialRepository,
{
    let realm = RealmId("realm-webauthn-credential-ownership".to_string());
    repo.create_realm(
        &TenantId("tenant-webauthn-credential-ownership".to_string()),
        &realm,
        "https://webauthn-credential-ownership.example.com",
        Some("WebAuthn Credential Ownership Realm"),
    )
    .await
    .expect("create WebAuthn credential realm failed");
    let user = User {
        id: "user-webauthn-credential-alice".to_string(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: Some("Alice".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create WebAuthn credential user failed");
    let other_user = User {
        id: "user-webauthn-credential-bob".to_string(),
        display_name: Some("Bob".to_string()),
        ..user.clone()
    };
    repo.create_user(&other_user)
        .await
        .expect("create other WebAuthn credential user failed");

    let credential = WebAuthnCredential {
        id: "webauthn-credential-ownership".to_string(),
        user_id: user.id.clone(),
        credential_id: vec![1],
        public_key: vec![2],
        counter: 1,
        aaguid: vec![0; 16],
        device_name: Some("Alice key".to_string()),
        created_at: 1,
    };
    repo.store_webauthn_credential(&credential)
        .await
        .expect("store WebAuthn credential failed");

    let duplicate = WebAuthnCredential {
        user_id: other_user.id.clone(),
        credential_id: vec![3],
        public_key: vec![4],
        device_name: Some("Bob key".to_string()),
        ..credential.clone()
    };
    let err = repo
        .store_webauthn_credential(&duplicate)
        .await
        .expect_err("a second user cannot claim one credential record ID");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second user for one credential record ID must be a conflict, got: {}",
        err.message()
    );
    for owner in [&user.id, &other_user.id] {
        let raw_duplicate = WebAuthnCredential {
            id: "duplicate-raw-id".to_string(),
            user_id: owner.clone(),
            credential_id: credential.credential_id.clone(),
            ..duplicate.clone()
        };
        let error = repo
            .store_webauthn_credential(&raw_duplicate)
            .await
            .expect_err("a raw credential ID cannot be registered under another record ID");
        assert!(matches!(error, QidError::Conflict { .. }), "{error}");
    }
    let stored = repo
        .get_webauthn_credentials(&user.id)
        .await
        .expect("list incumbent WebAuthn credentials failed");
    assert_eq!(stored.len(), 1, "the refusal changed the incumbent list");
    assert_eq!(
        serde_json::to_value(&stored[0]).unwrap(),
        serde_json::to_value(&credential).unwrap(),
        "record-ID or raw-ID refusal changed an incumbent field"
    );
    let listed = repo
        .list_webauthn_credentials(&user.id)
        .await
        .expect("list incumbent WebAuthn credentials failed");
    assert_eq!(
        serde_json::to_value(&listed).unwrap(),
        serde_json::to_value(&stored).unwrap(),
        "list and get must return identical owner-scoped credentials"
    );
    assert!(
        repo.list_webauthn_credentials(&other_user.id)
            .await
            .expect("list duplicate user's WebAuthn credentials failed")
            .is_empty()
    );
    assert!(
        repo.get_webauthn_credentials(&other_user.id)
            .await
            .expect("list duplicate user's WebAuthn credentials failed")
            .is_empty()
    );

    assert!(
        !repo
            .accept_webauthn_credential_counter(
                &other_user.id,
                &credential.id,
                &credential.credential_id,
                7,
            )
            .await
            .expect("wrong-owner counter claim should not be accepted")
    );
    let stored = repo.get_webauthn_credentials(&user.id).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].counter, 1,
        "wrong owner changed incumbent counter"
    );

    assert!(
        repo.accept_webauthn_credential_counter(
            &user.id,
            &credential.id,
            &credential.credential_id,
            8,
        )
        .await
        .expect("owner counter claim failed")
    );
    assert!(
        repo.accept_webauthn_credential_counter(
            &user.id,
            &credential.id,
            &credential.credential_id,
            10,
        )
        .await
        .expect("newer owner counter claim failed")
    );
    assert!(
        !repo
            .accept_webauthn_credential_counter(
                &user.id,
                &credential.id,
                &credential.credential_id,
                9,
            )
            .await
            .expect("stale owner counter claim should be rejected")
    );
    assert!(
        !repo
            .accept_webauthn_credential_counter(&user.id, &credential.id, &[99], 11)
            .await
            .expect("mismatched raw credential ID should not be accepted")
    );
    let stored = repo.get_webauthn_credentials(&user.id).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].counter, 10,
        "stale or mismatched claim changed counter"
    );

    assert!(
        !repo
            .accept_webauthn_credential_counter(
                &user.id,
                "unknown-credential",
                &credential.credential_id,
                11,
            )
            .await
            .expect("unknown credential claim should not be accepted")
    );

    // Two completions with the same stale snapshot and same new counter must
    // have exactly one winner in either storage backend.
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let first_barrier = std::sync::Arc::clone(&barrier);
    let second_barrier = std::sync::Arc::clone(&barrier);
    let first = async {
        first_barrier.wait().await;
        repo.accept_webauthn_credential_counter(
            &user.id,
            &credential.id,
            &credential.credential_id,
            11,
        )
        .await
    };
    let second = async {
        second_barrier.wait().await;
        repo.accept_webauthn_credential_counter(
            &user.id,
            &credential.id,
            &credential.credential_id,
            11,
        )
        .await
    };
    let (first, second) = tokio::join!(first, second);
    assert_eq!(
        [first.unwrap(), second.unwrap()]
            .into_iter()
            .filter(|accepted| *accepted)
            .count(),
        1,
        "concurrent equal counters must have exactly one winner"
    );
    assert_eq!(
        repo.get_webauthn_credentials(&user.id).await.unwrap()[0].counter,
        11
    );

    let counterless = WebAuthnCredential {
        id: "alice-counterless-credential".to_string(),
        credential_id: vec![6],
        counter: 0,
        ..credential.clone()
    };
    repo.store_webauthn_credential(&counterless)
        .await
        .expect("store counterless credential failed");
    for _ in 0..2 {
        assert!(
            repo.accept_webauthn_credential_counter(
                &user.id,
                &counterless.id,
                &counterless.credential_id,
                0,
            )
            .await
            .expect("counterless 0→0 authentication should be accepted")
        );
    }
    repo.delete_webauthn_credential(&user.id, &counterless.id)
        .await
        .expect("remove temporary counterless credential failed");

    let deleted = WebAuthnCredential {
        id: "alice-deleted-credential".to_string(),
        credential_id: vec![7],
        counter: 3,
        ..credential.clone()
    };
    repo.store_webauthn_credential(&deleted)
        .await
        .expect("store deletion-race credential failed");
    let stale_snapshot = repo
        .get_webauthn_credentials(&user.id)
        .await
        .expect("read deletion-race snapshot failed")
        .into_iter()
        .find(|stored| stored.id == deleted.id)
        .expect("deletion-race credential present");
    repo.delete_webauthn_credential(&user.id, &deleted.id)
        .await
        .expect("delete credential before counter claim failed");
    assert!(
        !repo
            .accept_webauthn_credential_counter(
                &user.id,
                &stale_snapshot.id,
                &stale_snapshot.credential_id,
                4,
            )
            .await
            .expect("deleted credential claim should be rejected")
    );

    let sibling = WebAuthnCredential {
        id: "alice-other-credential".to_string(),
        credential_id: vec![5],
        ..credential.clone()
    };
    let other_credential = WebAuthnCredential {
        id: "bob-credential".to_string(),
        ..duplicate
    };
    repo.store_webauthn_credential(&sibling).await.unwrap();
    repo.store_webauthn_credential(&other_credential)
        .await
        .unwrap();
    let alice_before = repo.get_webauthn_credentials(&user.id).await.unwrap();
    let bob_before = repo.get_webauthn_credentials(&other_user.id).await.unwrap();
    repo.delete_webauthn_credential(&other_user.id, &credential.id)
        .await
        .expect("wrong-owner deletion should be a no-op");
    repo.delete_webauthn_credential(&user.id, "unknown-credential")
        .await
        .expect("unknown credential deletion should be a no-op");
    assert_eq!(
        serde_json::to_value(repo.get_webauthn_credentials(&user.id).await.unwrap()).unwrap(),
        serde_json::to_value(&alice_before).unwrap(),
        "no-op deletion changed the incumbent list"
    );
    assert_eq!(
        serde_json::to_value(repo.get_webauthn_credentials(&other_user.id).await.unwrap()).unwrap(),
        serde_json::to_value(&bob_before).unwrap(),
        "no-op deletion changed the other user's list"
    );
    repo.delete_webauthn_credential(&user.id, &credential.id)
        .await
        .expect("owner deletion failed");
    let remaining = repo.get_webauthn_credentials(&user.id).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        serde_json::to_value(&remaining[0]).unwrap(),
        serde_json::to_value(&sibling).unwrap()
    );
    assert_eq!(
        serde_json::to_value(repo.get_webauthn_credentials(&other_user.id).await.unwrap()).unwrap(),
        serde_json::to_value(&bob_before).unwrap(),
        "owner deletion changed the other user's list"
    );
    repo.delete_webauthn_credential(&user.id, &credential.id)
        .await
        .expect("repeated deletion should be a no-op");
    assert_eq!(
        serde_json::to_value(repo.get_webauthn_credentials(&user.id).await.unwrap()).unwrap(),
        serde_json::to_value(&remaining).unwrap()
    );
}

/// A service-account ID and a realm/client pair each name one account.
/// Duplicate creates, including concurrent ones, cannot replace the incumbent;
/// the same client ID in a different realm names an independent account.
pub async fn assert_service_account_identity_ownership<R>(repo: &R)
where
    R: ServiceAccountRepository,
{
    let account = ServiceAccount {
        id: "service-account-ownership".to_string(),
        client_id: "client-alice".to_string(),
        realm_id: "realm-service-account-alice".to_string(),
        description: Some("Alice account".to_string()),
        created_at: 1,
    };
    repo.create_service_account(&account)
        .await
        .expect("create service account failed");

    let duplicate = ServiceAccount {
        client_id: "client-bob".to_string(),
        realm_id: "realm-service-account-bob".to_string(),
        description: Some("Bob account".to_string()),
        ..account.clone()
    };
    let err = repo
        .create_service_account(&duplicate)
        .await
        .expect_err("a second service account for one record ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second service account for one record ID must be a conflict, got: {}",
        err.message()
    );
    let duplicate_identity = ServiceAccount {
        id: "service-account-other-id".into(),
        description: Some("must not replace Alice".into()),
        created_at: 99,
        ..account.clone()
    };
    assert!(matches!(
        repo.create_service_account(&duplicate_identity).await,
        Err(qid_core::error::QidError::Conflict { .. })
    ));
    let other_realm = ServiceAccount {
        id: "service-account-other-realm".into(),
        realm_id: "realm-service-account-other".into(),
        ..account.clone()
    };
    repo.create_service_account(&other_realm).await.unwrap();
    assert_eq!(
        serde_json::to_value(
            repo.get_service_account_by_client_id(&other_realm.realm_id, &other_realm.client_id)
                .await
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(Some(&other_realm)).unwrap()
    );

    let contenders = ["service-race-a", "service-race-b"].map(|id| ServiceAccount {
        id: id.into(),
        client_id: "client-race".into(),
        ..account.clone()
    });
    let results = tokio::join!(
        repo.create_service_account(&contenders[0]),
        repo.create_service_account(&contenders[1]),
    );
    let winner = match results {
        (Ok(()), Err(qid_core::error::QidError::Conflict { .. })) => &contenders[0],
        (Err(qid_core::error::QidError::Conflict { .. }), Ok(())) => &contenders[1],
        other => panic!("exactly one concurrent identity create must succeed: {other:?}"),
    };
    assert_eq!(
        serde_json::to_value(
            repo.get_service_account_by_client_id(&winner.realm_id, &winner.client_id)
                .await
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(Some(winner)).unwrap()
    );
    let accounts = repo.list_service_accounts(&account.realm_id).await.unwrap();
    assert_eq!(accounts.len(), 2, "no refused ID may be inserted");
    assert!(accounts.iter().any(|stored| stored.id == account.id));
    assert!(accounts.iter().any(|stored| stored.id == winner.id));

    let stored = repo
        .get_service_account_by_client_id(&account.realm_id, &account.client_id)
        .await
        .expect("get service account failed")
        .expect("the incumbent service account must still exist");
    assert_eq!(
        stored.id, account.id,
        "the refusal changed the incumbent ID"
    );
    assert_eq!(
        stored.realm_id, account.realm_id,
        "the refusal changed the incumbent owner"
    );
    assert_eq!(
        stored.client_id, account.client_id,
        "the refusal changed the incumbent client"
    );
    assert_eq!(
        stored.description, account.description,
        "the refusal changed the incumbent description"
    );
    assert_eq!(
        stored.created_at, account.created_at,
        "the refusal changed the incumbent creation time"
    );
    assert!(
        repo.get_service_account_by_client_id(&duplicate.realm_id, &duplicate.client_id)
            .await
            .expect("get duplicate service account failed")
            .is_none()
    );
}

/// Scoped service-account deletes refuse missing/foreign rows atomically,
/// while context-free deletes retain their idempotent ID-only behavior.
pub async fn assert_service_account_realm_delete<R>(repo: &R)
where
    R: ServiceAccountRepository,
{
    let account = ServiceAccount {
        id: "service-account-delete".to_string(),
        client_id: "client-service-account-delete".to_string(),
        realm_id: "realm-service-account-delete".to_string(),
        description: Some("Account to delete".to_string()),
        created_at: 1,
    };
    repo.create_service_account(&account)
        .await
        .expect("create service account failed");

    let foreign = repo
        .delete_service_account(Some("another-realm"), &account.id)
        .await
        .expect_err("a foreign realm must not delete the service account");
    assert!(matches!(
        foreign,
        qid_core::error::QidError::NotFound { .. }
    ));
    let missing = repo
        .delete_service_account(Some(&account.realm_id), "missing-service-account")
        .await
        .expect_err("a scoped missing account must be not found");
    assert!(matches!(
        missing,
        qid_core::error::QidError::NotFound { .. }
    ));
    let stored = repo
        .get_service_account_by_client_id(&account.realm_id, &account.client_id)
        .await
        .expect("read the incumbent service account")
        .expect("a foreign delete must leave the account unchanged");
    assert_eq!(stored.realm_id, account.realm_id);
    assert_eq!(stored.client_id, account.client_id);

    repo.delete_service_account(Some(&account.realm_id), &account.id)
        .await
        .expect("the owning realm should delete its account");
    assert!(
        repo.get_service_account_by_client_id(&account.realm_id, &account.client_id)
            .await
            .expect("read deleted service account")
            .is_none()
    );

    repo.create_service_account(&account)
        .await
        .expect("recreate service account for ID-reuse test");
    repo.delete_service_account(None, &account.id)
        .await
        .expect("unscoped delete should retain ID-only behavior");
    let replacement = ServiceAccount {
        realm_id: "replacement-realm".to_string(),
        client_id: "replacement-client".to_string(),
        ..account.clone()
    };
    repo.create_service_account(&replacement)
        .await
        .expect("create replacement using the released ID");
    let stale = repo
        .delete_service_account(Some(&account.realm_id), &account.id)
        .await
        .expect_err("a stale realm must not delete a replacement account");
    assert!(matches!(stale, qid_core::error::QidError::NotFound { .. }));
    let stored = repo
        .get_service_account_by_client_id(&replacement.realm_id, &replacement.client_id)
        .await
        .expect("read replacement service account")
        .expect("stale scoped deletion must preserve the replacement");
    assert_eq!(stored.id, replacement.id);
    assert_eq!(stored.realm_id, replacement.realm_id);
    repo.delete_service_account(None, &replacement.id)
        .await
        .expect("unscoped deletion should remove a replacement");
    repo.delete_service_account(None, &replacement.id)
        .await
        .expect("repeated unscoped missing deletion should be a no-op");
}

/// The owner-bound contract of a device: a record ID names one device, so a
/// second device that carries the same ID is refused and the incumbent is
/// left unchanged.
pub async fn assert_device_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + UserRepository + DeviceRepository,
{
    let realm = RealmId("realm-device-identity".to_string());
    repo.create_realm(
        &TenantId("tenant-device-identity".to_string()),
        &realm,
        "https://device-identity.example.com",
        Some("Device Identity Realm"),
    )
    .await
    .expect("create device identity realm failed");
    let user = qid_core::models::User {
        id: "user-device-identity".to_string(),
        realm_id: realm.0.clone(),
        email: Some("device@example.com".to_string()),
        email_verified: true,
        display_name: Some("Device User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create device user failed");

    let device = Device {
        id: "device-identity-alice".to_string(),
        user_id: user.id.clone(),
        realm_id: realm.0.clone(),
        device_name: Some("Alice device".to_string()),
        device_type: "browser".to_string(),
        posture: vec![],
        registered_at: 1,
        last_seen_at: 1,
    };
    repo.register_device(&device)
        .await
        .expect("register device failed");

    // A second device that carries the record ID is refused.
    let duplicate = Device {
        id: device.id.clone(),
        device_name: Some("duplicate".to_string()),
        ..device.clone()
    };
    let err = repo
        .register_device(&duplicate)
        .await
        .expect_err("a second device for one record ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second device for one record ID must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_device(&device.id)
        .await
        .expect("get device failed")
        .expect("the incumbent device must still exist");
    assert_eq!(
        stored.device_name, device.device_name,
        "the refusal changed the incumbent"
    );
}

/// Heartbeats bind the timestamp write to the existing device's realm and user.
pub async fn assert_device_heartbeat_ownership<R>(repo: &R)
where
    R: RealmRepository + UserRepository + DeviceRepository,
{
    let realm = RealmId("realm-device-heartbeat".to_string());
    repo.create_realm(
        &TenantId("tenant-device-heartbeat".to_string()),
        &realm,
        "https://device-heartbeat.example.com",
        None,
    )
    .await
    .expect("create heartbeat realm");
    let user = User {
        id: "user-device-heartbeat".to_string(),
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
        .expect("create heartbeat user");
    let mut device = Device {
        id: "device-heartbeat".to_string(),
        realm_id: realm.0,
        user_id: user.id,
        device_name: Some("Heartbeat device".to_string()),
        device_type: "browser".to_string(),
        posture: vec!["managed".to_string()],
        registered_at: 1,
        last_seen_at: 1,
    };
    repo.register_device(&device)
        .await
        .expect("register device");
    device.last_seen_at = 2;
    repo.update_device_last_seen(&device)
        .await
        .expect("same-owner heartbeat succeeds");
    let stored = repo.get_device(&device.id).await.unwrap().unwrap();
    assert_eq!(
        stored.last_seen_at, 2,
        "same-owner heartbeat updates timestamp"
    );
    assert_eq!(
        serde_json::to_value(&stored).unwrap(),
        serde_json::to_value(&device).unwrap()
    );

    let stale_snapshot = Device {
        last_seen_at: 1,
        ..device.clone()
    };
    repo.update_device_last_seen(&stale_snapshot)
        .await
        .expect("stale same-owner heartbeat succeeds without rollback");
    let stored = repo.get_device(&device.id).await.unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(&stored).unwrap(),
        serde_json::to_value(&device).unwrap(),
        "stale heartbeat must not roll back the newer timestamp"
    );

    let foreign_realm = Device {
        realm_id: "foreign-realm".to_string(),
        last_seen_at: 3,
        ..device.clone()
    };
    let foreign_user = Device {
        user_id: "foreign-user".to_string(),
        last_seen_at: 4,
        ..device.clone()
    };
    for attempt in [foreign_realm, foreign_user] {
        repo.update_device_last_seen(&attempt)
            .await
            .expect("foreign-owner heartbeat is a silent no-op");
        let incumbent = repo.get_device(&device.id).await.unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(&incumbent).unwrap(),
            serde_json::to_value(&device).unwrap(),
            "foreign-owner heartbeat must leave the entire incumbent unchanged"
        );
    }
    let missing = Device {
        id: "missing-device-heartbeat".to_string(),
        last_seen_at: 5,
        ..device.clone()
    };
    repo.update_device_last_seen(&missing)
        .await
        .expect("missing heartbeat is a silent no-op");
    assert!(repo.get_device(&missing.id).await.unwrap().is_none());
    let incumbent = repo.get_device(&device.id).await.unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(&incumbent).unwrap(),
        serde_json::to_value(&device).unwrap()
    );
}

/// The owner-bound contract of a FedCM identity: a record ID names one
/// identity, so a second identity that carries the same ID is refused and
/// the incumbent is left unchanged.
pub async fn assert_fedcm_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + FedCmRepository,
{
    let realm = RealmId("realm-fedcm-identity".to_string());
    repo.create_realm(
        &TenantId("tenant-fedcm-identity".to_string()),
        &realm,
        "https://fedcm-identity.example.com",
        Some("FedCM Identity Realm"),
    )
    .await
    .expect("create fedcm identity realm failed");

    let identity = FedCmIdentity {
        id: "fedcm-identity-alice".to_string(),
        realm_id: realm.0.clone(),
        account_id: "account-alice".to_string(),
        email: "alice@example.com".to_string(),
        name: Some("Alice".to_string()),
        given_name: Some("Alice".to_string()),
        picture_url: None,
        approved_clients: vec![],
    };
    repo.store_fedcm_identity(&identity)
        .await
        .expect("store fedcm identity failed");

    let duplicate = FedCmIdentity {
        id: identity.id.clone(),
        name: Some("duplicate".to_string()),
        ..identity.clone()
    };
    let err = repo
        .store_fedcm_identity(&duplicate)
        .await
        .expect_err("a second fedcm identity for one record ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second fedcm identity for one record ID must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_fedcm_identities(&realm, "account-alice")
        .await
        .expect("get fedcm identities failed");
    let incumbent = stored
        .iter()
        .find(|i| i.id == identity.id)
        .expect("incumbent must exist");
    assert_eq!(
        incumbent.name, identity.name,
        "the refusal changed the incumbent"
    );
}

/// Audit event IDs are globally unique even though each immutable event belongs
/// to one realm's append-only hash chain; collisions never change that history.
pub async fn assert_audit_event_identity_ownership<R>(repo: &R)
where
    R: AuditRepository + RealmRepository,
{
    let realm = RealmId("realm-audit-event-ownership".to_string());
    repo.create_realm(
        &TenantId("tenant-audit-event-ownership".to_string()),
        &realm,
        "https://audit-event-ownership.example.com",
        Some("Audit Event Ownership Realm"),
    )
    .await
    .expect("create audit event realm failed");
    let other_realm = RealmId("realm-audit-event-ownership-other".to_string());
    repo.create_realm(
        &TenantId("tenant-audit-event-ownership-other".to_string()),
        &other_realm,
        "https://audit-event-ownership-other.example.com",
        Some("Other Audit Event Ownership Realm"),
    )
    .await
    .expect("create other audit event realm failed");

    let incumbent = AuditEvent {
        id: "audit-event-ownership".to_string(),
        realm_id: Some(realm.0.clone()),
        actor: "incumbent-actor".to_string(),
        action: "incumbent-action".to_string(),
        target_type: "user".to_string(),
        target_id: "user-1".to_string(),
        reason: "original event".to_string(),
        metadata_json: serde_json::json!({"state": "original"}),
        created_at: 1_700_000_000,
        previous_hash: None,
        event_hash: None,
    };
    repo.append_audit_event(&incumbent)
        .await
        .expect("append incumbent audit event failed");

    // A duplicate ID in the same stream is refused and cannot replace the
    // immutable event or append a second history entry.
    let duplicate = AuditEvent {
        actor: "replacement-actor".to_string(),
        action: "replacement-action".to_string(),
        reason: "attempted replacement".to_string(),
        ..incumbent.clone()
    };
    let err = repo
        .append_audit_event(&duplicate)
        .await
        .expect_err("a duplicate audit event ID in one realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a duplicate audit event ID must be a conflict, got: {}",
        err.message()
    );

    // The database key is global, so another realm cannot claim the ID.
    let cross_owner = AuditEvent {
        realm_id: Some(other_realm.0.clone()),
        actor: "other-realm-actor".to_string(),
        ..duplicate
    };
    let err = repo
        .append_audit_event(&cross_owner)
        .await
        .expect_err("an audit event ID held by another realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-realm audit event ID must be a conflict, got: {}",
        err.message()
    );

    let events = repo
        .list_audit_events(Some(&realm), 10)
        .await
        .expect("list audit events failed");
    assert_eq!(
        events.len(),
        1,
        "a refused event changed append-only history"
    );
    assert_eq!(events[0].id, incumbent.id);
    assert_eq!(events[0].actor, incumbent.actor);
    assert_eq!(events[0].action, incumbent.action);
    assert_eq!(events[0].reason, incumbent.reason);
    assert_eq!(events[0].metadata_json, incumbent.metadata_json);
    assert!(
        repo.verify_audit_chain(Some(&realm))
            .await
            .expect("verify audit chain failed")
            .valid,
        "refused duplicate IDs must leave the audit chain valid"
    );
    assert!(
        repo.list_audit_events(Some(&other_realm), 10)
            .await
            .expect("list other realm audit events failed")
            .is_empty(),
        "a refused cross-realm ID collision created a foreign event"
    );
}

/// Admin approval IDs are global and one-shot: collision retries must not
/// replace an approval or reset its consumed state.
pub async fn assert_admin_approval_identity_ownership<R>(repo: &R)
where
    R: AdminRepository,
{
    let incumbent_approver = Admin {
        id: "admin-approval-incumbent-approver".to_string(),
        tenant_id: "tenant-admin-approval-incumbent".to_string(),
        subject: "incumbent-approver".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    let incumbent_target = Admin {
        id: "admin-approval-incumbent-target".to_string(),
        tenant_id: incumbent_approver.tenant_id.clone(),
        subject: "incumbent-target".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&incumbent_approver)
        .await
        .expect("create incumbent approver failed");
    repo.upsert_admin(&incumbent_target)
        .await
        .expect("create incumbent target failed");

    let other_approver = Admin {
        id: "admin-approval-other-approver".to_string(),
        tenant_id: "tenant-admin-approval-other".to_string(),
        subject: "other-approver".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    let other_target = Admin {
        id: "admin-approval-other-target".to_string(),
        tenant_id: other_approver.tenant_id.clone(),
        subject: "other-target".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&other_approver)
        .await
        .expect("create other approver failed");
    repo.upsert_admin(&other_target)
        .await
        .expect("create other target failed");

    let approval = AdminApproval {
        id: "admin-approval-ownership".to_string(),
        tenant_id: incumbent_approver.tenant_id.clone(),
        approver_admin_id: incumbent_approver.id.clone(),
        target_admin_id: incumbent_target.id.clone(),
        reason: Some("original approval".to_string()),
        approved_at: 1_700_000_001,
        expires_at: 1_700_000_100,
        consumed: false,
    };
    repo.store_admin_approval(&approval)
        .await
        .expect("store incumbent approval failed");
    assert!(
        repo.consume_admin_approval_if_unconsumed(&approval.id)
            .await
            .expect("consume incumbent approval failed"),
        "the incumbent approval should be consumable once"
    );

    // Replaying its original unconsumed form cannot reset the lifecycle.
    let duplicate = AdminApproval {
        reason: Some("attempted replacement".to_string()),
        ..approval.clone()
    };
    let err = repo
        .store_admin_approval(&duplicate)
        .await
        .expect_err("a duplicate approval ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a duplicate approval ID must be a conflict, got: {}",
        err.message()
    );

    // Approval IDs are global; another tenant cannot claim the same ID.
    let cross_owner = AdminApproval {
        tenant_id: other_approver.tenant_id.clone(),
        approver_admin_id: other_approver.id,
        target_admin_id: other_target.id,
        consumed: false,
        ..duplicate
    };
    let err = repo
        .store_admin_approval(&cross_owner)
        .await
        .expect_err("an approval ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant approval ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .get_admin_approval(&approval.id)
        .await
        .expect("get incumbent approval failed")
        .expect("incumbent approval must remain stored");
    assert_eq!(stored.tenant_id, approval.tenant_id);
    assert_eq!(stored.approver_admin_id, approval.approver_admin_id);
    assert_eq!(stored.target_admin_id, approval.target_admin_id);
    assert_eq!(stored.reason, approval.reason);
    assert!(stored.consumed, "the duplicate store reset consumed state");
    assert!(
        !repo
            .consume_admin_approval_if_unconsumed(&approval.id)
            .await
            .expect("second consumption attempt failed"),
        "a duplicate store made the approval reusable"
    );
}

/// Admin IDs cannot move identities; membership updates change only roles and preserve references.
pub async fn assert_admin_upsert_preserves_identity<R>(repo: &R)
where
    R: AdminRepository,
{
    let incumbent = Admin {
        id: "admin-1".to_string(),
        tenant_id: "tenant-admin-upsert".to_string(),
        subject: "user-1".to_string(),
        roles: vec!["reader".to_string()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&incumbent).await.unwrap();
    let elevation = AdminElevation {
        id: "admin-upsert-elevation".to_string(),
        tenant_id: incumbent.tenant_id.clone(),
        admin_id: incumbent.id.clone(),
        source_session_id: None,
        acr: Some("urn:example:loa:2".to_string()),
        amr: vec!["pwd".to_string(), "otp".to_string()],
        elevation_expires_at: 1_700_000_100,
        created_at: 1_700_000_001,
    };
    repo.store_admin_elevation(&elevation).await.unwrap();
    let approval = AdminApproval {
        id: "admin-upsert-approval".to_string(),
        tenant_id: incumbent.tenant_id.clone(),
        approver_admin_id: incumbent.id.clone(),
        target_admin_id: incumbent.id.clone(),
        reason: Some("preserve both references".to_string()),
        approved_at: 1_700_000_001,
        expires_at: 1_700_000_100,
        consumed: true,
    };
    repo.store_admin_approval(&approval).await.unwrap();
    for (index, (tenant_id, subject)) in [
        ("other-tenant", incumbent.subject.as_str()),
        (incumbent.tenant_id.as_str(), "other-subject"),
        ("other-tenant", "other-subject"),
    ]
    .into_iter()
    .enumerate()
    {
        let collision = Admin {
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            roles: vec!["admin".to_string()],
            created_at: 1_700_000_002,
            ..incumbent.clone()
        };
        // Exercise both a new natural identity (PK violation) and an existing
        // natural identity (the upsert must not silently update its roles).
        let other = Admin {
            id: format!("admin-other-{index}"),
            roles: vec!["reader".to_string()],
            ..collision.clone()
        };
        for natural_identity_exists in [false, true] {
            if natural_identity_exists {
                repo.upsert_admin(&other).await.unwrap();
            }
            let err = repo.upsert_admin(&collision).await.unwrap_err();
            assert!(matches!(err, QidError::Conflict { .. }), "{err:?}");
            assert_eq!(
                serde_json::to_value(repo.get_admin_by_id(&incumbent.id).await.unwrap()).unwrap(),
                serde_json::to_value(Some(&incumbent)).unwrap(),
            );
            assert_eq!(
                serde_json::to_value(repo.get_admin(tenant_id, subject).await.unwrap()).unwrap(),
                serde_json::to_value(natural_identity_exists.then_some(&other)).unwrap(),
            );
            assert_eq!(
                serde_json::to_value(repo.get_admin_elevation(&elevation.id).await.unwrap())
                    .unwrap(),
                serde_json::to_value(Some(&elevation)).unwrap(),
            );
            assert_eq!(
                serde_json::to_value(repo.get_admin_approval(&approval.id).await.unwrap()).unwrap(),
                serde_json::to_value(Some(&approval)).unwrap(),
            );
        }
    }
    // Supplying the incumbent ID is also a role-only update, not replacement.
    let same_id = Admin {
        roles: vec!["auditor".to_string()],
        created_at: 1_700_000_002,
        ..incumbent.clone()
    };
    repo.upsert_admin(&same_id).await.unwrap();
    let same_id_stored = repo.get_admin_by_id(&incumbent.id).await.unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(same_id_stored).unwrap(),
        serde_json::to_value(Admin {
            roles: same_id.roles,
            ..incumbent.clone()
        })
        .unwrap(),
    );
    let incoming = Admin {
        id: "admin-2".to_string(),
        roles: vec!["admin".to_string(), "auditor".to_string()],
        created_at: 1_700_000_002,
        ..incumbent.clone()
    };
    assert!(repo.get_admin_by_id(&incoming.id).await.unwrap().is_none());
    repo.upsert_admin(&incoming).await.unwrap();

    let stored = repo
        .get_admin(&incumbent.tenant_id, &incumbent.subject)
        .await
        .unwrap()
        .expect("membership must remain stored");
    assert_eq!(stored.id, incumbent.id);
    assert_eq!(stored.tenant_id, incumbent.tenant_id);
    assert_eq!(stored.subject, incumbent.subject);
    assert_eq!(stored.created_at, incumbent.created_at);
    assert_eq!(stored.roles, incoming.roles);
    assert!(repo.get_admin_by_id(&incoming.id).await.unwrap().is_none());
    let stored_elevation = repo
        .get_admin_elevation(&elevation.id)
        .await
        .unwrap()
        .expect("elevation must remain stored");
    assert_eq!(stored_elevation.admin_id, incumbent.id);
    let owner = repo
        .get_admin_by_id(&stored_elevation.admin_id)
        .await
        .unwrap()
        .expect("elevation owner must still resolve");
    assert_eq!(owner.id, incumbent.id);
    assert_eq!(owner.tenant_id, incumbent.tenant_id);
    assert_eq!(owner.subject, incumbent.subject);
    assert_eq!(owner.created_at, incumbent.created_at);
    assert_eq!(owner.roles, incoming.roles);
    assert_eq!(
        serde_json::to_value(repo.get_admin_elevation(&elevation.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&elevation)).unwrap(),
    );
    assert_eq!(
        serde_json::to_value(repo.get_admin_approval(&approval.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&approval)).unwrap(),
    );
}

/// An admin-elevation ID names one identity-bound context and must never
/// replace or move the incumbent to another tenant.
pub async fn assert_admin_elevation_identity_ownership<R>(repo: &R)
where
    R: AdminRepository,
{
    let admin = Admin {
        id: "admin-elevation-owner".to_string(),
        tenant_id: "tenant-admin-elevation".to_string(),
        subject: "owner".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&admin)
        .await
        .expect("create admin elevation owner failed");
    let other_admin = Admin {
        id: "admin-elevation-other-owner".to_string(),
        tenant_id: "tenant-admin-elevation-other".to_string(),
        subject: "other-owner".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&other_admin)
        .await
        .expect("create other admin elevation owner failed");

    let elevation = AdminElevation {
        id: "admin-elevation-identity".to_string(),
        tenant_id: admin.tenant_id.clone(),
        admin_id: admin.id.clone(),
        source_session_id: Some("browser-session-admin-elevation".to_string()),
        acr: Some("urn:example:loa:2".to_string()),
        amr: vec!["pwd".to_string(), "otp".to_string()],
        elevation_expires_at: 1_700_000_100,
        created_at: 1_700_000_001,
    };
    repo.store_admin_elevation(&elevation)
        .await
        .expect("store incumbent admin elevation failed");

    let duplicate = AdminElevation {
        acr: Some("urn:example:loa:1".to_string()),
        amr: vec!["pwd".to_string()],
        elevation_expires_at: 1_700_000_200,
        ..elevation.clone()
    };
    let err = repo
        .store_admin_elevation(&duplicate)
        .await
        .expect_err("a duplicate admin elevation ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a duplicate admin elevation ID must be a conflict, got: {}",
        err.message()
    );

    let cross_owner = AdminElevation {
        tenant_id: other_admin.tenant_id.clone(),
        admin_id: other_admin.id,
        acr: Some("urn:example:loa:3".to_string()),
        ..duplicate
    };
    let err = repo
        .store_admin_elevation(&cross_owner)
        .await
        .expect_err("an elevation ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant admin elevation ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .get_admin_elevation(&elevation.id)
        .await
        .expect("get incumbent admin elevation failed")
        .expect("incumbent admin elevation must remain stored");
    assert_eq!(stored.tenant_id, elevation.tenant_id);
    assert_eq!(stored.admin_id, elevation.admin_id);
    assert_eq!(stored.source_session_id, elevation.source_session_id);
    assert_eq!(stored.acr, elevation.acr);
    assert_eq!(stored.amr, elevation.amr);
    assert_eq!(stored.elevation_expires_at, elevation.elevation_expires_at);
    assert_eq!(stored.created_at, elevation.created_at);
}

/// A challenge ID is immutable so a duplicate cannot reset its single-use state.
pub async fn assert_ciam_verification_challenge_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + UserRepository + CiamRepository,
{
    let realm = RealmId("realm-ciam-verification-owner".to_string());
    repo.create_realm(
        &TenantId("tenant-ciam-verification-owner".to_string()),
        &realm,
        "https://ciam-verification-owner.example.com",
        Some("CIAM Verification Owner"),
    )
    .await
    .expect("create CIAM verification owner realm failed");
    let other_realm = RealmId("realm-ciam-verification-other".to_string());
    repo.create_realm(
        &TenantId("tenant-ciam-verification-other".to_string()),
        &other_realm,
        "https://ciam-verification-other.example.com",
        Some("Other CIAM Verification Realm"),
    )
    .await
    .expect("create other CIAM verification realm failed");

    let user = User {
        id: "user-ciam-verification-owner".to_string(),
        realm_id: realm.0.clone(),
        email: Some("owner@example.com".to_string()),
        email_verified: false,
        display_name: Some("Owner".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create CIAM verification owner user failed");
    let other_user = User {
        id: "user-ciam-verification-other".to_string(),
        realm_id: other_realm.0.clone(),
        email: Some("other@example.com".to_string()),
        email_verified: false,
        display_name: Some("Other".to_string()),
        ..user.clone()
    };
    repo.create_user(&other_user)
        .await
        .expect("create other CIAM verification user failed");

    let challenge = CiamVerificationChallengeRecord {
        id: "ciam-verification-identity".to_string(),
        realm_id: realm.0.clone(),
        user_id: user.id.clone(),
        channel: "email".to_string(),
        address: "owner@example.com".to_string(),
        purpose: "verify_email".to_string(),
        code_hash: "incumbent-code-hash".to_string(),
        attempt_count: 0,
        expires_at_epoch_seconds: 1_700_000_100,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 1_700_000_000,
    };
    repo.store_ciam_verification_challenge(&challenge)
        .await
        .expect("store incumbent CIAM verification challenge failed");
    for (attempt_realm, id) in [(&realm, "unknown-challenge"), (&other_realm, &challenge.id)] {
        let err = repo
            .attempt_ciam_verification_challenge(
                attempt_realm,
                id,
                &challenge.code_hash,
                false,
                1_700_000_040,
                5,
            )
            .await
            .expect_err("unknown or foreign-realm challenge consumption must fail");
        assert!(
            matches!(err, qid_core::error::QidError::NotFound { .. }),
            "unknown or foreign-realm consumption must be NotFound, got: {}",
            err.message()
        );
        assert_eq!(
            repo.get_ciam_verification_challenge(&realm, &challenge.id)
                .await
                .expect("get challenge after rejected consumption failed"),
            Some(challenge.clone())
        );
    }
    let err = repo
        .attempt_ciam_verification_challenge(
            &realm,
            &challenge.id,
            &challenge.code_hash,
            false,
            1_700_000_101,
            5,
        )
        .await
        .expect_err("an expired challenge must not be consumed");
    assert!(matches!(err, qid_core::error::QidError::Conflict { .. }));
    assert_eq!(
        repo.get_ciam_verification_challenge(&realm, &challenge.id)
            .await
            .expect("get challenge after expired consumption failed"),
        Some(challenge.clone()),
        "expired consumption must leave the challenge unchanged"
    );
    repo.attempt_ciam_verification_challenge(
        &realm,
        &challenge.id,
        &challenge.code_hash,
        true,
        1_700_000_100,
        5,
    )
    .await
    .expect("a challenge is valid at the inclusive expiry second");
    for (attempt_realm, is_owner) in [(&realm, true), (&other_realm, false)] {
        let err = repo
            .attempt_ciam_verification_challenge(
                attempt_realm,
                &challenge.id,
                &challenge.code_hash,
                true,
                1_700_000_100,
                5,
            )
            .await
            .expect_err("consumed challenge must not be consumed again");
        assert!(
            if is_owner {
                matches!(err, qid_core::error::QidError::Conflict { .. })
            } else {
                matches!(err, qid_core::error::QidError::NotFound { .. })
            },
            "repeat must be Conflict for owner and NotFound for foreign realm, got: {}",
            err.message()
        );
    }

    let bounded = CiamVerificationChallengeRecord {
        id: "ciam-verification-bounded".to_string(),
        realm_id: realm.0.clone(),
        user_id: user.id.clone(),
        channel: "email".to_string(),
        address: "owner@example.com".to_string(),
        purpose: "verify_email".to_string(),
        code_hash: "bounded-code-hash".to_string(),
        attempt_count: 0,
        expires_at_epoch_seconds: 1_700_000_100,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 1_700_000_000,
    };
    repo.store_ciam_verification_challenge(&bounded)
        .await
        .expect("store bounded CIAM challenge failed");
    let err = repo
        .attempt_ciam_verification_challenge(
            &realm,
            &bounded.id,
            "stale-code-hash",
            false,
            1_700_000_010,
            2,
        )
        .await
        .expect_err("an attempt against a stale challenge hash must fail");
    assert!(matches!(err, qid_core::error::QidError::Conflict { .. }));
    for attempted_at in [1_700_000_010, 1_700_000_020] {
        repo.attempt_ciam_verification_challenge(
            &realm,
            &bounded.id,
            &bounded.code_hash,
            false,
            attempted_at,
            2,
        )
        .await
        .expect("wrong codes should be counted until the configured limit");
    }
    let exhausted = repo
        .get_ciam_verification_challenge(&realm, &bounded.id)
        .await
        .expect("read exhausted CIAM challenge failed")
        .expect("bounded CIAM challenge missing");
    assert_eq!(exhausted.attempt_count, 2);
    assert_eq!(exhausted.consumed_at_epoch_seconds, None);
    let err = repo
        .attempt_ciam_verification_challenge(
            &realm,
            &bounded.id,
            &bounded.code_hash,
            false,
            1_700_000_030,
            2,
        )
        .await
        .expect_err("an exhausted CIAM challenge must refuse further attempts");
    assert!(matches!(err, qid_core::error::QidError::Conflict { .. }));
    assert_eq!(
        repo.get_ciam_verification_challenge(&realm, &bounded.id)
            .await
            .expect("re-read exhausted CIAM challenge failed"),
        Some(exhausted),
        "an exhausted attempt must not mutate the challenge"
    );

    let concurrent = CiamVerificationChallengeRecord {
        id: "ciam-verification-concurrent".to_string(),
        code_hash: "concurrent-code-hash".to_string(),
        attempt_count: 0,
        consumed_at_epoch_seconds: None,
        ..bounded
    };
    repo.store_ciam_verification_challenge(&concurrent)
        .await
        .expect("store concurrent CIAM challenge failed");
    let (a, b, c, d, e) = tokio::join!(
        repo.attempt_ciam_verification_challenge(
            &realm,
            &concurrent.id,
            &concurrent.code_hash,
            false,
            1_700_000_010,
            3
        ),
        repo.attempt_ciam_verification_challenge(
            &realm,
            &concurrent.id,
            &concurrent.code_hash,
            false,
            1_700_000_010,
            3
        ),
        repo.attempt_ciam_verification_challenge(
            &realm,
            &concurrent.id,
            &concurrent.code_hash,
            false,
            1_700_000_010,
            3
        ),
        repo.attempt_ciam_verification_challenge(
            &realm,
            &concurrent.id,
            &concurrent.code_hash,
            false,
            1_700_000_010,
            3
        ),
        repo.attempt_ciam_verification_challenge(
            &realm,
            &concurrent.id,
            &concurrent.code_hash,
            false,
            1_700_000_010,
            3
        ),
    );
    assert_eq!(
        [&a, &b, &c, &d, &e]
            .iter()
            .filter(|result| result.is_ok())
            .count(),
        3,
        "the cross-backend attempt limit must be atomic under concurrency"
    );
    for result in [&a, &b, &c, &d, &e] {
        if let Err(error) = result {
            assert!(
                matches!(error, qid_core::error::QidError::Conflict { .. }),
                "exhausted concurrent attempts must conflict, got: {}",
                error.message()
            );
        }
    }
    assert_eq!(
        repo.get_ciam_verification_challenge(&realm, &concurrent.id)
            .await
            .expect("read concurrent CIAM challenge failed")
            .expect("concurrent CIAM challenge missing")
            .attempt_count,
        3
    );

    let same_realm_duplicate = CiamVerificationChallengeRecord {
        code_hash: "replacement-code-hash".to_string(),
        consumed_at_epoch_seconds: None,
        ..challenge.clone()
    };
    let err = repo
        .store_ciam_verification_challenge(&same_realm_duplicate)
        .await
        .expect_err("a duplicate challenge ID in one realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-realm duplicate challenge ID must be a conflict, got: {}",
        err.message()
    );

    let cross_realm_duplicate = CiamVerificationChallengeRecord {
        realm_id: other_realm.0.clone(),
        user_id: other_user.id,
        address: "other@example.com".to_string(),
        code_hash: "foreign-code-hash".to_string(),
        consumed_at_epoch_seconds: None,
        ..challenge.clone()
    };
    let err = repo
        .store_ciam_verification_challenge(&cross_realm_duplicate)
        .await
        .expect_err("a challenge ID held by another realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-realm duplicate challenge ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .get_ciam_verification_challenge(&realm, &challenge.id)
        .await
        .expect("get incumbent CIAM verification challenge failed")
        .expect("incumbent CIAM verification challenge must remain stored");
    assert_eq!(
        stored,
        CiamVerificationChallengeRecord {
            attempt_count: 1,
            consumed_at_epoch_seconds: Some(1_700_000_100),
            ..challenge
        }
    );
    assert!(
        repo.get_ciam_verification_challenge(&other_realm, &same_realm_duplicate.id)
            .await
            .expect("get foreign-realm challenge failed")
            .is_none()
    );
}

/// A password-reset token ID is immutable so retries cannot clear consumption.
pub async fn assert_password_reset_token_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + UserRepository + CiamRepository,
{
    let realm = RealmId("realm-password-reset-owner".to_string());
    repo.create_realm(
        &TenantId("tenant-password-reset-owner".to_string()),
        &realm,
        "https://password-reset-owner.example.com",
        Some("Password Reset Owner"),
    )
    .await
    .expect("create password reset owner realm failed");
    let other_realm = RealmId("realm-password-reset-other".to_string());
    repo.create_realm(
        &TenantId("tenant-password-reset-other".to_string()),
        &other_realm,
        "https://password-reset-other.example.com",
        Some("Other Password Reset Realm"),
    )
    .await
    .expect("create other password reset realm failed");

    let user = User {
        id: "user-password-reset-owner".to_string(),
        realm_id: realm.0.clone(),
        email: Some("owner@example.com".to_string()),
        email_verified: true,
        display_name: Some("Owner".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create password reset owner user failed");
    let other_user = User {
        id: "user-password-reset-other".to_string(),
        realm_id: other_realm.0.clone(),
        email: Some("other@example.com".to_string()),
        email_verified: true,
        display_name: Some("Other".to_string()),
        ..user.clone()
    };
    repo.create_user(&other_user)
        .await
        .expect("create other password reset user failed");

    let token = PasswordResetToken {
        id: "password-reset-identity".to_string(),
        realm_id: realm.0.clone(),
        user_id: user.id.clone(),
        token_hash: "incumbent-token-hash".to_string(),
        device_id: Some("device-owner".to_string()),
        risk_json: serde_json::json!({"score": 4}),
        expires_at_epoch_seconds: 1_700_000_100,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 1_700_000_000,
    };
    repo.store_password_reset_token(&token)
        .await
        .expect("store incumbent password reset token failed");
    let err = repo
        .consume_password_reset_token("unknown-password-reset", 1_700_000_040)
        .await
        .expect_err("unknown password reset token consumption must fail");
    assert!(
        matches!(err, qid_core::error::QidError::NotFound { .. }),
        "unknown consumption must be NotFound, got: {}",
        err.message()
    );
    assert_eq!(
        repo.get_password_reset_token(&token.id)
            .await
            .expect("get token after rejected consumption failed"),
        Some(token.clone())
    );
    repo.consume_password_reset_token(&token.id, 1_700_000_050)
        .await
        .expect("consume incumbent password reset token failed");
    let err = repo
        .consume_password_reset_token(&token.id, 1_700_000_060)
        .await
        .expect_err("consumed password reset token must not be consumed again");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "repeat consumption must be Conflict, got: {}",
        err.message()
    );
    assert_eq!(
        repo.get_password_reset_token(&token.id)
            .await
            .expect("get token after repeat consumption failed")
            .expect("incumbent password reset token must remain stored")
            .consumed_at_epoch_seconds,
        Some(1_700_000_050)
    );

    let same_realm_duplicate = PasswordResetToken {
        token_hash: "replacement-token-hash".to_string(),
        consumed_at_epoch_seconds: None,
        ..token.clone()
    };
    let err = repo
        .store_password_reset_token(&same_realm_duplicate)
        .await
        .expect_err("a duplicate token ID in one realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-realm duplicate token ID must be a conflict, got: {}",
        err.message()
    );

    let cross_realm_duplicate = PasswordResetToken {
        realm_id: other_realm.0,
        user_id: other_user.id,
        token_hash: "foreign-token-hash".to_string(),
        consumed_at_epoch_seconds: None,
        ..token.clone()
    };
    let err = repo
        .store_password_reset_token(&cross_realm_duplicate)
        .await
        .expect_err("a token ID held by another realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-realm duplicate token ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .get_password_reset_token(&token.id)
        .await
        .expect("get incumbent password reset token failed")
        .expect("incumbent password reset token must remain stored");
    assert_eq!(
        stored,
        PasswordResetToken {
            consumed_at_epoch_seconds: Some(1_700_000_050),
            ..token
        }
    );
}

/// A review-decision ID is immutable so a retry cannot rewrite an audited decision.
pub async fn assert_iga_access_review_decision_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let decision = IgaAccessReviewDecisionRecord {
        id: "iga-review-decision-identity".to_string(),
        tenant_id: "tenant-iga-review".to_string(),
        campaign_id: "campaign-iga-review".to_string(),
        subject: "user-reviewed".to_string(),
        reviewer: "admin-reviewer".to_string(),
        decision: "revoke".to_string(),
        reason: Some("Access is no longer required".to_string()),
        decided_at_epoch_seconds: 1_700_000_000,
    };
    repo.store_iga_access_review_decision(&decision)
        .await
        .expect("store incumbent IGA review decision failed");

    let same_tenant_duplicate = IgaAccessReviewDecisionRecord {
        subject: "different-user".to_string(),
        decision: "certify".to_string(),
        reason: Some("Replacement decision".to_string()),
        decided_at_epoch_seconds: 1_700_000_100,
        ..decision.clone()
    };
    let err = repo
        .store_iga_access_review_decision(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate review-decision ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant review-decision ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaAccessReviewDecisionRecord {
        tenant_id: "tenant-iga-review-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_access_review_decision(&cross_tenant_duplicate)
        .await
        .expect_err("a review-decision ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant review-decision ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .list_iga_access_review_decisions(&decision.tenant_id, &decision.campaign_id)
        .await
        .expect("list incumbent IGA review decisions failed");
    assert_eq!(stored, vec![decision]);
    assert!(
        repo.list_iga_access_review_decisions("tenant-iga-review-other", "campaign-iga-review")
            .await
            .expect("list other-tenant IGA review decisions failed")
            .is_empty()
    );
}

/// A certification ID is immutable so retries cannot rewrite evidence or decisions.
pub async fn assert_iga_certification_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let certification = IgaCertificationRecord {
        id: "iga-certification-identity".to_string(),
        tenant_id: "tenant-iga-certification".to_string(),
        certification_type: "manager".to_string(),
        campaign_id: Some("campaign-iga-certification".to_string()),
        subject: "user-certified".to_string(),
        entitlement: "crm:admin".to_string(),
        certifier: "manager-certifier".to_string(),
        decision: "certify".to_string(),
        reason: Some("Access remains required".to_string()),
        evidence_json: serde_json::json!({"source": "original"}),
        decided_at_epoch_seconds: 1_700_000_000,
    };
    repo.store_iga_certification(&certification)
        .await
        .expect("store incumbent IGA certification failed");

    let same_tenant_duplicate = IgaCertificationRecord {
        decision: "revoke".to_string(),
        reason: Some("Replacement certification".to_string()),
        evidence_json: serde_json::json!({"source": "replacement"}),
        decided_at_epoch_seconds: 1_700_000_100,
        ..certification.clone()
    };
    let err = repo
        .store_iga_certification(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate certification ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant certification ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaCertificationRecord {
        tenant_id: "tenant-iga-certification-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_certification(&cross_tenant_duplicate)
        .await
        .expect_err("a certification ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant certification ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .list_iga_certifications(&certification.tenant_id, Some("manager"))
        .await
        .expect("list incumbent IGA certifications failed");
    assert_eq!(stored, vec![certification]);
    assert!(
        repo.list_iga_certifications("tenant-iga-certification-other", Some("manager"))
            .await
            .expect("list other-tenant IGA certifications failed")
            .is_empty()
    );
}

/// Duplicate stores cannot reset the monotonic resolved state or replace finding evidence.
pub async fn assert_iga_finding_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let finding = IgaFindingRecord {
        id: "iga-finding-identity".to_string(),
        tenant_id: "tenant-iga-finding".to_string(),
        finding_type: "dormant_account".to_string(),
        subject: "user-flagged".to_string(),
        severity: "high".to_string(),
        evidence_json: serde_json::json!({"source": "original"}),
        detected_at_epoch_seconds: 1_700_000_000,
        resolved: false,
    };
    repo.store_iga_finding(&finding)
        .await
        .expect("store incumbent IGA finding failed");
    repo.resolve_iga_finding("tenant-iga-finding-other", &finding.id)
        .await
        .expect("wrong-tenant resolve of IGA finding failed");
    let stored = repo
        .list_iga_findings(&finding.tenant_id, Some("dormant_account"))
        .await
        .expect("list IGA findings after wrong-tenant resolve failed");
    assert_eq!(
        stored,
        vec![finding.clone()],
        "a wrong-tenant resolve must leave the incumbent unchanged"
    );
    repo.resolve_iga_finding(&finding.tenant_id, "no-such-finding")
        .await
        .expect("unknown-ID resolve of IGA finding failed");
    let stored = repo
        .list_iga_findings(&finding.tenant_id, Some("dormant_account"))
        .await
        .expect("list IGA findings after unknown-ID resolve failed");
    assert_eq!(
        stored,
        vec![finding.clone()],
        "an unknown-ID resolve must leave the incumbent unchanged"
    );
    repo.resolve_iga_finding(&finding.tenant_id, &finding.id)
        .await
        .expect("resolve incumbent IGA finding failed");
    repo.resolve_iga_finding("tenant-iga-finding-other", &finding.id)
        .await
        .expect("wrong-tenant resolve after resolution failed");
    let stored = repo
        .list_iga_findings(&finding.tenant_id, Some("dormant_account"))
        .await
        .expect("list IGA findings after correct resolve failed");
    let mut resolved = finding.clone();
    resolved.resolved = true;
    assert_eq!(
        stored,
        vec![resolved],
        "the owning tenant resolves the finding exactly once"
    );
    repo.resolve_iga_finding(&finding.tenant_id, &finding.id)
        .await
        .expect("repeat resolve of IGA finding failed");

    let same_tenant_duplicate = IgaFindingRecord {
        subject: "different-user".to_string(),
        evidence_json: serde_json::json!({"source": "replacement"}),
        detected_at_epoch_seconds: 1_700_000_100,
        resolved: false,
        ..finding.clone()
    };
    let err = repo
        .store_iga_finding(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate finding ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant finding ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaFindingRecord {
        tenant_id: "tenant-iga-finding-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_finding(&cross_tenant_duplicate)
        .await
        .expect_err("a finding ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant finding ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .list_iga_findings(&finding.tenant_id, Some("dormant_account"))
        .await
        .expect("list incumbent IGA findings failed");
    let mut incumbent = finding;
    incumbent.resolved = true;
    assert_eq!(stored, vec![incumbent]);
    assert!(
        repo.list_iga_findings("tenant-iga-finding-other", Some("dormant_account"))
            .await
            .expect("list other-tenant IGA findings failed")
            .is_empty()
    );
}

/// Duplicate access-request stores cannot erase lifecycle or approval state.
pub async fn assert_iga_access_request_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let request = IgaAccessRequestRecord {
        id: "iga-access-request-identity".to_string(),
        tenant_id: "tenant-iga-access-request".to_string(),
        subject: "user-requesting".to_string(),
        entitlement: "crm:admin".to_string(),
        reason: Some("Need elevated access".to_string()),
        status: "pending".to_string(),
        approval_steps_json: serde_json::json!([{"approver": "manager", "status": "pending"}]),
        violations_json: serde_json::json!([{"policy": "separation-of-duties"}]),
        package_entitlement_ids_json: serde_json::json!(["entitlement-package-entry"]),
        expires_at_epoch_seconds: Some(1_700_086_400),
        created_at_epoch_seconds: 1_700_000_000,
    };
    repo.store_iga_access_request(&request)
        .await
        .expect("store incumbent IGA access request failed");
    repo.update_iga_access_request_status(&request.tenant_id, &request.id, "approved")
        .await
        .expect("advance incumbent IGA access request status failed");

    let same_tenant_duplicate = IgaAccessRequestRecord {
        subject: "replacement-user".to_string(),
        status: "pending".to_string(),
        approval_steps_json: serde_json::json!([]),
        violations_json: serde_json::json!([]),
        package_entitlement_ids_json: serde_json::json!([]),
        ..request.clone()
    };
    let err = repo
        .store_iga_access_request(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate access-request ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant access-request ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaAccessRequestRecord {
        tenant_id: "tenant-iga-access-request-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_access_request(&cross_tenant_duplicate)
        .await
        .expect_err("an access-request ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant access-request ID must be a conflict, got: {}",
        err.message()
    );

    let mut incumbent = request;
    incumbent.status = "approved".to_string();
    assert_eq!(
        repo.get_iga_access_request(&incumbent.tenant_id, &incumbent.id)
            .await
            .expect("get incumbent IGA access request failed"),
        Some(incumbent)
    );
    assert!(
        repo.get_iga_access_request(
            "tenant-iga-access-request-other",
            "iga-access-request-identity"
        )
        .await
        .expect("get other-tenant IGA access request failed")
        .is_none()
    );
}

/// Duplicate IGA approvals cannot replace immutable decision evidence.
pub async fn assert_iga_approval_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let approval = IgaApprovalRecord {
        id: "iga-approval-identity".to_string(),
        tenant_id: "tenant-iga-approval".to_string(),
        request_id: "request-iga-approval".to_string(),
        approver: "manager".to_string(),
        decision: "approved".to_string(),
        approved_at_epoch_seconds: 1_700_000_000,
        expires_at_epoch_seconds: Some(1_700_086_400),
        reason: Some("Approved for the requested work".to_string()),
    };
    repo.store_iga_approval(&approval)
        .await
        .expect("store incumbent IGA approval failed");

    let same_tenant_duplicate = IgaApprovalRecord {
        decision: "rejected".to_string(),
        approver: "replacement-approver".to_string(),
        reason: Some("Replacement evidence".to_string()),
        ..approval.clone()
    };
    let err = repo
        .store_iga_approval(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate approval ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant approval ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaApprovalRecord {
        tenant_id: "tenant-iga-approval-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_approval(&cross_tenant_duplicate)
        .await
        .expect_err("an approval ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant approval ID must be a conflict, got: {}",
        err.message()
    );

    assert_eq!(
        repo.list_iga_approvals(&approval.tenant_id, &approval.request_id)
            .await
            .expect("list incumbent IGA approvals failed"),
        vec![approval]
    );
    assert!(
        repo.list_iga_approvals("tenant-iga-approval-other", "request-iga-approval")
            .await
            .expect("list other-tenant IGA approvals failed")
            .is_empty()
    );
}

/// Duplicate stores cannot undo a grant's revoked state.
pub async fn assert_iga_access_grant_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let grant = IgaAccessGrantRecord {
        id: "iga-access-grant-identity".to_string(),
        tenant_id: "tenant-iga-access-grant".to_string(),
        request_id: "request-iga-access-grant".to_string(),
        subject: "user-iga-access-grant".to_string(),
        entitlement: "crm:admin".to_string(),
        granted_at_epoch_seconds: 1_700_000_000,
        expires_at_epoch_seconds: Some(1_700_086_400),
        approval_ids: vec!["approval-iga-access-grant".to_string()],
        revoked: false,
    };
    repo.store_iga_access_grant(&grant)
        .await
        .expect("store incumbent IGA access grant failed");
    repo.revoke_iga_access_grant(&grant.tenant_id, &grant.id)
        .await
        .expect("revoke incumbent IGA access grant failed");

    let same_tenant_duplicate = IgaAccessGrantRecord {
        revoked: false,
        entitlement: "replacement-entitlement".to_string(),
        ..grant.clone()
    };
    let err = repo
        .store_iga_access_grant(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate access-grant ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant access-grant ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaAccessGrantRecord {
        tenant_id: "tenant-iga-access-grant-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_access_grant(&cross_tenant_duplicate)
        .await
        .expect_err("an access-grant ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant access-grant ID must be a conflict, got: {}",
        err.message()
    );

    let mut incumbent = grant;
    incumbent.revoked = true;
    assert_eq!(
        repo.list_iga_access_grants(&incumbent.tenant_id, Some(&incumbent.subject))
            .await
            .expect("list incumbent IGA access grant failed"),
        vec![incumbent]
    );
    assert!(
        repo.list_iga_access_grants("tenant-iga-access-grant-other", None)
            .await
            .expect("list other-tenant IGA access grants failed")
            .is_empty()
    );
}

/// Duplicate stores cannot undo a JIT privilege grant's revoked state.
pub async fn assert_iga_jit_privilege_grant_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let grant = IgaJitPrivilegeGrantRecord {
        id: "iga-jit-grant-identity".to_string(),
        tenant_id: "tenant-iga-jit-grant".to_string(),
        subject: "user-iga-jit-grant".to_string(),
        entitlement: "crm:admin".to_string(),
        requested_by: "user-iga-jit-grant".to_string(),
        approved_by: Some("manager-iga-jit-grant".to_string()),
        reason: "Emergency access".to_string(),
        issued_at_epoch_seconds: 1_700_000_000,
        expires_at_epoch_seconds: 1_700_000_900,
        revoked: false,
        constraints_json: serde_json::json!({"ticket": "INC-jit"}),
    };
    repo.store_iga_jit_privilege_grant(&grant)
        .await
        .expect("store incumbent IGA JIT grant failed");
    repo.revoke_iga_jit_privilege_grant(&grant.tenant_id, &grant.id)
        .await
        .expect("revoke incumbent IGA JIT grant failed");

    let same_tenant_duplicate = IgaJitPrivilegeGrantRecord {
        revoked: false,
        entitlement: "replacement-entitlement".to_string(),
        ..grant.clone()
    };
    let err = repo
        .store_iga_jit_privilege_grant(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate JIT grant ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant JIT grant ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaJitPrivilegeGrantRecord {
        tenant_id: "tenant-iga-jit-grant-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_jit_privilege_grant(&cross_tenant_duplicate)
        .await
        .expect_err("a JIT grant ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant JIT grant ID must be a conflict, got: {}",
        err.message()
    );

    let mut incumbent = grant;
    incumbent.revoked = true;
    assert_eq!(
        repo.list_iga_jit_privilege_grants(&incumbent.tenant_id, Some(&incumbent.subject))
            .await
            .expect("list incumbent IGA JIT grant failed"),
        vec![incumbent]
    );
    assert!(
        repo.list_iga_jit_privilege_grants("tenant-iga-jit-grant-other", None)
            .await
            .expect("list other-tenant IGA JIT grants failed")
            .is_empty()
    );
}

/// Duplicate campaign IDs cannot reopen a closed campaign in either tenant.
pub async fn assert_iga_access_review_campaign_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let campaign = IgaAccessReviewCampaignRecord {
        id: "iga-campaign-identity".to_string(),
        tenant_id: "tenant-iga-campaign".to_string(),
        reviewer: "reviewer-iga-campaign".to_string(),
        subjects_json: serde_json::json!(["user-iga-campaign"]),
        status: "open".to_string(),
        created_at_epoch_seconds: 1_700_000_000,
        due_at_epoch_seconds: Some(1_700_086_400),
    };
    repo.store_iga_access_review_campaign(&campaign)
        .await
        .expect("store incumbent IGA campaign failed");
    assert!(
        repo.close_iga_access_review_campaign(&campaign.tenant_id, &campaign.id)
            .await
            .expect("close incumbent IGA campaign failed")
    );
    let same_tenant_duplicate = IgaAccessReviewCampaignRecord {
        status: "open".to_string(),
        ..campaign.clone()
    };
    let err = repo
        .store_iga_access_review_campaign(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate campaign ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant campaign ID must be a conflict, got: {}",
        err.message()
    );
    let cross_tenant_duplicate = IgaAccessReviewCampaignRecord {
        tenant_id: "tenant-iga-campaign-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_access_review_campaign(&cross_tenant_duplicate)
        .await
        .expect_err("a campaign ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant campaign ID must be a conflict, got: {}",
        err.message()
    );
    let mut incumbent = campaign;
    incumbent.status = "closed".to_string();
    assert_eq!(
        repo.get_iga_access_review_campaign(&incumbent.tenant_id, &incumbent.id)
            .await
            .expect("get incumbent IGA campaign failed"),
        Some(incumbent.clone())
    );
    assert_eq!(
        repo.list_iga_access_review_campaigns(&incumbent.tenant_id)
            .await
            .expect("list incumbent IGA campaigns failed"),
        vec![incumbent]
    );
    assert!(
        repo.get_iga_access_review_campaign("tenant-iga-campaign-other", "iga-campaign-identity")
            .await
            .expect("get other-tenant IGA campaign failed")
            .is_none()
    );
    assert!(
        repo.list_iga_access_review_campaigns("tenant-iga-campaign-other")
            .await
            .expect("list other-tenant IGA campaigns failed")
            .is_empty()
    );
}

/// Realm IDs and issuers are globally unique and refusals preserve ownership.
pub async fn assert_realm_identity_ownership<R>(repo: &R)
where
    R: RealmRepository,
{
    let owner = TenantId("tenant-realm-owner".to_string());
    let realm = RealmId("realm-owner".to_string());
    let issuer = "https://realm-owner.example.com";
    repo.create_realm(&owner, &realm, issuer, Some("Owner realm"))
        .await
        .expect("create incumbent realm failed");

    let other_tenant = TenantId("tenant-realm-other".to_string());
    let duplicate_id = repo
        .create_realm(
            &other_tenant,
            &realm,
            "https://realm-attacker.example.com",
            Some("Other tenant realm"),
        )
        .await
        .expect_err("a realm ID held by another tenant must fail");
    assert!(
        matches!(duplicate_id, qid_core::error::QidError::Conflict { .. }),
        "duplicate realm ID must be a conflict, got: {}",
        duplicate_id.message()
    );
    assert_eq!(
        repo.get_realm_issuer(&realm)
            .await
            .expect("get incumbent issuer failed")
            .as_deref(),
        Some(issuer),
        "duplicate realm ID changed the incumbent issuer"
    );
    assert_eq!(
        repo.get_realm_tenant(&realm)
            .await
            .expect("get incumbent tenant failed")
            .as_deref(),
        Some(owner.as_str()),
        "duplicate realm ID changed the incumbent tenant"
    );

    let duplicate_issuer_realm = RealmId("realm-duplicate-issuer".to_string());
    let duplicate_issuer = repo
        .create_realm(
            &other_tenant,
            &duplicate_issuer_realm,
            issuer,
            Some("Duplicate issuer realm"),
        )
        .await
        .expect_err("a realm issuer already held by another ID must fail");
    assert!(
        matches!(duplicate_issuer, qid_core::error::QidError::Conflict { .. }),
        "duplicate realm issuer must be a conflict, got: {}",
        duplicate_issuer.message()
    );
    assert!(
        repo.get_realm_issuer(&duplicate_issuer_realm)
            .await
            .expect("get rejected realm issuer failed")
            .is_none(),
        "duplicate issuer created another realm"
    );
    assert!(
        repo.get_realm_tenant(&duplicate_issuer_realm)
            .await
            .expect("get rejected realm tenant failed")
            .is_none(),
        "duplicate issuer created another tenant binding"
    );

    let unrelated = RealmId("realm-unrelated".to_string());
    repo.create_realm(
        &other_tenant,
        &unrelated,
        "https://realm-unrelated.example.com",
        Some("Unrelated realm"),
    )
    .await
    .expect("a distinct realm identity must be allowed");
    assert_eq!(
        repo.get_realm_tenant(&unrelated)
            .await
            .expect("get unrelated realm tenant failed")
            .as_deref(),
        Some(other_tenant.as_str())
    );
}

/// The owner-bound contract of a policy bundle: a record ID names one bundle
/// globally and a name names one bundle in a realm, so a create that carries
/// either taken key is refused with `Conflict` and the incumbent is unchanged.
pub async fn assert_policy_bundle_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + PolicyRepository,
{
    let realm = RealmId("realm-policy-bundle".to_string());
    repo.create_realm(
        &TenantId("tenant-policy-bundle".to_string()),
        &realm,
        "https://policy-bundle.example.com",
        Some("Policy Bundle Realm"),
    )
    .await
    .expect("create policy bundle realm failed");
    let other_realm = RealmId("realm-policy-bundle-other".to_string());
    repo.create_realm(
        &TenantId("tenant-policy-bundle-other".to_string()),
        &other_realm,
        "https://policy-bundle-other.example.com",
        Some("Other Policy Bundle Realm"),
    )
    .await
    .expect("create other policy bundle realm failed");

    assert!(
        repo.get_active_policy_bundle(&realm)
            .await
            .unwrap()
            .is_none()
    );
    let bundle = PolicyBundle {
        id: "policy-bundle-a".to_string(),
        realm_id: realm.0.clone(),
        name: "allow".to_string(),
        source_hash: "hash-a".to_string(),
        compiled_json: serde_json::json!({"rules": []}),
        version: 1,
        active: true,
    };
    repo.create_policy_bundle(&bundle)
        .await
        .expect("create policy bundle failed");
    assert_eq!(
        serde_json::to_value(repo.get_active_policy_bundle(&realm).await.unwrap()).unwrap(),
        serde_json::json!(bundle),
        "one active bundle must be returned intact"
    );

    let replay = repo
        .create_policy_bundle(&bundle)
        .await
        .expect_err("even an identical create replay must be refused");
    assert!(
        matches!(replay, qid_core::error::QidError::Conflict { .. }),
        "an identical create replay must be a conflict, got: {}",
        replay.message()
    );
    assert_eq!(
        serde_json::to_value(repo.list_policy_bundles(&realm).await.unwrap()).unwrap(),
        serde_json::json!([bundle]),
        "an identical replay changed the incumbent"
    );

    // Refuse a taken name, a same-owner ID and a foreign-owner ID.
    for duplicate in [
        PolicyBundle {
            id: "policy-bundle-b".to_string(),
            ..bundle.clone()
        },
        PolicyBundle {
            name: "other".to_string(),
            ..bundle.clone()
        },
        PolicyBundle {
            realm_id: other_realm.0.clone(),
            name: "other".to_string(),
            ..bundle.clone()
        },
    ] {
        let changed = PolicyBundle {
            source_hash: "changed".to_string(),
            compiled_json: serde_json::json!({"rules": ["changed"]}),
            version: 2,
            active: false,
            ..duplicate
        };
        let err = repo
            .create_policy_bundle(&changed)
            .await
            .expect_err("taken key must fail");
        assert!(
            matches!(err, qid_core::error::QidError::Conflict { .. }),
            "{}",
            err.message()
        );
        let listed = repo.list_policy_bundles(&realm).await.unwrap();
        assert_eq!(
            serde_json::to_value(listed).unwrap(),
            serde_json::json!([bundle])
        );
        assert!(
            repo.list_policy_bundles(&other_realm)
                .await
                .unwrap()
                .is_empty()
        );
    }

    // The same name in another realm names another bundle, so it is allowed.
    let elsewhere = PolicyBundle {
        id: "policy-bundle-elsewhere".to_string(),
        realm_id: other_realm.0.clone(),
        ..bundle.clone()
    };
    repo.create_policy_bundle(&elsewhere)
        .await
        .expect("the same bundle name in another realm must be allowed");
    let listed_elsewhere = repo
        .list_policy_bundles(&other_realm)
        .await
        .expect("list other-realm bundles failed");
    assert_eq!(listed_elsewhere.len(), 1);
    assert_eq!(
        serde_json::to_value(listed_elsewhere).unwrap(),
        serde_json::json!([elsewhere]),
        "the allowed cross-realm create must persist the complete bundle"
    );

    // A distinct name in the same realm is another bundle, so it is allowed.
    let distinct = PolicyBundle {
        id: "policy-bundle-distinct".to_string(),
        name: "deny".to_string(),
        source_hash: "hash-deny".to_string(),
        ..bundle.clone()
    };
    repo.create_policy_bundle(&distinct)
        .await
        .expect("a distinct bundle name in the same realm must be allowed");
    let err = repo
        .get_active_policy_bundle(&realm)
        .await
        .expect_err("multiple active bundles must fail closed");
    assert!(matches!(err, qid_core::error::QidError::Conflict { .. }));
    assert_eq!(
        serde_json::to_value(repo.get_active_policy_bundle(&other_realm).await.unwrap()).unwrap(),
        serde_json::json!(elsewhere),
        "ambiguity must be scoped to the requested realm"
    );
    let listed = repo
        .list_policy_bundles(&realm)
        .await
        .expect("list policy bundles failed");
    assert_eq!(
        listed.len(),
        2,
        "both distinct realm bundles must be listed"
    );
    for expected in [&bundle, &distinct] {
        assert!(
            listed.iter().any(|stored| {
                serde_json::to_value(stored).unwrap() == serde_json::to_value(expected).unwrap()
            }),
            "the allowed same-realm create must persist the full bundle {}",
            expected.id
        );
    }
}

pub async fn assert_client_delete_realm_scope<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId::from("realm-client-delete");
    repo.create_realm(
        &TenantId::from("tenant-client-delete"),
        &realm,
        "https://client-delete.example.com",
        Some("Client Delete Realm"),
    )
    .await
    .expect("create client delete realm failed");
    let other_realm = RealmId::from("realm-client-delete-other");
    repo.create_realm(
        &TenantId::from("tenant-client-delete-other"),
        &other_realm,
        "https://client-delete-other.example.com",
        Some("Other Client Delete Realm"),
    )
    .await
    .expect("create other client delete realm failed");

    let client = sample_cross_realm_client("client-delete-a", realm.as_str(), "delete-app");
    repo.create_client(&client)
        .await
        .expect("create client for delete contract failed");

    repo.delete_client(&other_realm, &client.id)
        .await
        .expect("foreign-realm client delete must be a no-op");
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "delete-app")
                .await
                .expect("get client after foreign delete failed"),
        )
        .expect("serialize client after foreign delete failed"),
        serde_json::to_value(Some(client.clone())).expect("serialize expected client failed"),
        "a foreign-realm delete must leave the incumbent unchanged"
    );

    repo.delete_client(&realm, "missing-client-delete-id")
        .await
        .expect("missing client delete must be a no-op");
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "delete-app")
                .await
                .expect("get client after missing delete failed"),
        )
        .expect("serialize client after missing delete failed"),
        serde_json::to_value(Some(client.clone())).expect("serialize expected client failed"),
        "a missing-ID delete must leave the incumbent unchanged"
    );

    repo.delete_client(&realm, &client.id)
        .await
        .expect("same-realm client delete failed");
    assert!(
        repo.get_client_by_client_id(&realm, "delete-app")
            .await
            .expect("get client after authorized delete failed")
            .is_none(),
        "a same-realm delete must remove the client"
    );
}

/// A missing client record cannot be updated on either backend; no record is created.
pub async fn assert_client_missing_update_fails<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId("realm-client-missing-update".to_string());
    repo.create_realm(
        &TenantId("tenant-client-missing-update".to_string()),
        &realm,
        "https://client-missing-update.example.com",
        Some("Client Missing Update Realm"),
    )
    .await
    .expect("create client missing-update realm failed");
    let client = sample_cross_realm_client("client-missing-update", &realm.0, "missing-update-app");

    let error = repo
        .update_client(&client)
        .await
        .expect_err("updating a missing client must fail on both backends");
    assert!(
        matches!(error, QidError::NotFound { .. }),
        "a missing record must not be inserted or silently accepted: {}",
        error.message()
    );
    let stored = repo
        .get_client_by_client_id(&realm, &client.client_id)
        .await
        .expect("get missing-update client failed");
    assert!(stored.is_none(), "a failed update must not create a client");
}

/// A missing-ID update cannot replace the incumbent holding the client id.
pub async fn assert_client_missing_update_preserves_unique_identity<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId("realm-client-update-duplicate".to_string());
    repo.create_realm(
        &TenantId("tenant-client-update-duplicate".to_string()),
        &realm,
        "https://client-update-duplicate.example.com",
        Some("Client Update Duplicate Realm"),
    )
    .await
    .expect("create duplicate-update realm failed");
    let incumbent = sample_cross_realm_client(
        "client-update-duplicate-incumbent",
        &realm.0,
        "duplicate-update-app",
    );
    repo.create_client(&incumbent)
        .await
        .expect("create duplicate-update incumbent failed");
    let duplicate = sample_cross_realm_client(
        "client-update-duplicate-missing",
        &realm.0,
        &incumbent.client_id,
    );
    let error = repo
        .update_client(&duplicate)
        .await
        .expect_err("a missing record must not be inserted by an update");
    assert!(
        matches!(error, QidError::NotFound { .. }),
        "a missing record must be refused: {}",
        error.message()
    );
    let clients = repo
        .find_clients_by_client_id(std::slice::from_ref(&realm), &incumbent.client_id)
        .await
        .expect("read duplicate-update identity failed");
    assert_eq!(
        clients.len(),
        1,
        "a missing-ID update must leave exactly one client"
    );
    assert_eq!(
        clients[0].id, incumbent.id,
        "a missing-ID update must leave the incumbent client intact"
    );
}

/// The stable update identity of a client: an existing record ID accepts only
/// the same `(realm_id, client_id)` binding, and a mismatched binding is a
/// conflict that changes no field.
pub async fn assert_client_update_identity<R>(repo: &R)
where
    R: RealmRepository + ClientRepository,
{
    let realm = RealmId("realm-client-update".to_string());
    repo.create_realm(
        &TenantId("tenant-client-update".to_string()),
        &realm,
        "https://client-update.example.com",
        Some("Client Update Realm"),
    )
    .await
    .expect("create client update realm failed");
    let other_realm = RealmId("realm-client-update-other".to_string());
    repo.create_realm(
        &TenantId("tenant-client-update-other".to_string()),
        &other_realm,
        "https://client-update-other.example.com",
        Some("Other Client Update Realm"),
    )
    .await
    .expect("create other client update realm failed");

    let client = sample_cross_realm_client("client-update-a", &realm.0, "update-app");
    repo.create_client(&client)
        .await
        .expect("create client failed");

    // A same-identity metadata update succeeds.
    let mut updated = client.clone();
    updated.client_name = Some("Updated App".to_string());
    repo.update_client(&updated)
        .await
        .expect("a same-identity metadata update must succeed");
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "update-app")
                .await
                .expect("get updated client failed")
        )
        .expect("serialize updated client failed"),
        serde_json::to_value(Some(updated.clone())).expect("serialize expected failed"),
        "the metadata update must persist"
    );

    // An identical retry succeeds.
    repo.update_client(&updated)
        .await
        .expect("an identical update must succeed");
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "update-app")
                .await
                .expect("get retried client failed")
        )
        .expect("serialize retried client failed"),
        serde_json::to_value(Some(updated.clone())).expect("serialize expected failed"),
        "the identical update must leave the client unchanged"
    );

    // The other realm is seeded but holds no client, so only the identity
    // check can refuse the move below.
    assert!(
        repo.get_client_by_client_id(&other_realm, "update-app")
            .await
            .expect("get other-realm client failed")
            .is_none(),
        "the other realm must hold no client before the move"
    );

    // Moving the record ID to another realm is refused without changing it.
    let mut moved = updated.clone();
    moved.realm_id = other_realm.0.clone();
    moved.client_name = Some("Moved App".to_string());
    let err = repo
        .update_client(&moved)
        .await
        .expect_err("moving a client to another realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "moving a client to another realm must be a conflict, got: {}",
        err.message()
    );
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "update-app")
                .await
                .expect("get incumbent client failed")
        )
        .expect("serialize incumbent client failed"),
        serde_json::to_value(Some(updated.clone())).expect("serialize expected failed"),
        "the refused move changed the incumbent"
    );
    assert!(
        repo.get_client_by_client_id(&other_realm, "update-app")
            .await
            .expect("get other-realm client failed")
            .is_none(),
        "the refused move created a client in the other realm"
    );

    // Renaming the client ID to an otherwise unused ID is refused likewise.
    // The unused ID guarantees no unique violation can mask the check.
    let mut renamed = updated.clone();
    renamed.client_id = "update-app-unused".to_string();
    renamed.client_name = Some("Renamed App".to_string());
    let err = repo
        .update_client(&renamed)
        .await
        .expect_err("renaming a client ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "renaming a client ID must be a conflict, got: {}",
        err.message()
    );
    assert_eq!(
        serde_json::to_value(
            repo.get_client_by_client_id(&realm, "update-app")
                .await
                .expect("get incumbent client failed")
        )
        .expect("serialize incumbent client failed"),
        serde_json::to_value(Some(updated.clone())).expect("serialize expected failed"),
        "the refused rename changed the incumbent"
    );
    assert!(
        repo.get_client_by_client_id(&realm, "update-app-unused")
            .await
            .expect("get renamed client failed")
            .is_none(),
        "the refused rename created a client under the new ID"
    );
}

pub async fn assert_rebac_tuple_identity_conflict<R>(repo: &R)
where
    R: RebacRepository,
{
    let tuple = RelationshipTuple {
        namespace: "rebac-contract".into(),
        object_id: "document-1".into(),
        relation: "viewer".into(),
        subject_namespace: "user".into(),
        subject_id: "user-1".into(),
        subject_relation: String::new(),
        created_at_epoch_seconds: 1,
    };
    repo.create_relationship_tuple(&tuple)
        .await
        .expect("create initial relationship tuple");

    let mut duplicate = tuple.clone();
    duplicate.created_at_epoch_seconds = 2;
    let error = repo
        .create_relationship_tuple(&duplicate)
        .await
        .expect_err("duplicate tuple identity must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate tuple identity returned {error:?}"
    );

    let stored = repo
        .list_relationship_tuples("rebac-contract", "document-1", Some("viewer"))
        .await
        .expect("list relationship tuples");
    assert_eq!(stored, vec![tuple], "duplicate changed the incumbent tuple");
}

pub async fn assert_rebac_tuple_delete_namespace_isolated<R>(repo: &R)
where
    R: RebacRepository,
{
    let tenant_a = RelationshipTuple {
        namespace: "tenant-a::document".into(),
        object_id: "document-1".into(),
        relation: "viewer".into(),
        subject_namespace: "tenant-a::user".into(),
        subject_id: "user-1".into(),
        subject_relation: String::new(),
        created_at_epoch_seconds: 1,
    };
    let tenant_a_other_subject = RelationshipTuple {
        subject_id: "user-2".into(),
        created_at_epoch_seconds: 2,
        ..tenant_a.clone()
    };
    let tenant_b = RelationshipTuple {
        namespace: "tenant-b::document".into(),
        subject_namespace: "tenant-b::user".into(),
        ..tenant_a.clone()
    };

    for tuple in [&tenant_a, &tenant_a_other_subject, &tenant_b] {
        repo.create_relationship_tuple(tuple)
            .await
            .expect("create relationship tuple for deletion contract");
    }

    repo.delete_relationship_tuple(&tenant_a)
        .await
        .expect("delete exact tenant A relationship tuple");

    let tenant_a_remaining = repo
        .list_relationship_tuples("tenant-a::document", "document-1", None)
        .await
        .expect("list tenant A relationship tuples after deletion");
    assert_eq!(
        tenant_a_remaining,
        vec![tenant_a_other_subject],
        "deleting one tuple must preserve other identities in the same namespace"
    );

    let tenant_b_remaining = repo
        .list_relationship_tuples("tenant-b::document", "document-1", None)
        .await
        .expect("list tenant B relationship tuples after tenant A deletion");
    assert_eq!(
        tenant_b_remaining,
        vec![tenant_b],
        "deleting tenant A's tuple must preserve the same-shaped tenant B tuple"
    );
}

pub async fn assert_par_request_consumption<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + TokenRepository,
{
    repo.create_realm(
        &"tenant".into(),
        &"realm-par-consumption".into(),
        "https://fixture.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "client-par-consumption",
        "realm-par-consumption",
        "client-par-consumption",
    ))
    .await
    .unwrap();
    let mut expected = ParRequest {
        client_registration_id: Some("client-par-consumption".into()),
        request_uri: "urn:par:consumption-contract".into(),
        client_id: "client-par-consumption".into(),
        realm_id: "realm-par-consumption".into(),
        params_json: serde_json::json!({"scope": "read", "state": "preserved"}),
        expires_at: 3000,
        used: false,
        created_at: 1,
    };
    let error = repo
        .mark_par_request_used(&expected.request_uri)
        .await
        .expect_err("missing PAR request must return NotFound");
    assert!(matches!(
        error,
        QidError::NotFound { resource }
            if resource == format!("PAR request {}", expected.request_uri)
    ));
    assert!(
        repo.get_par_request(&expected.request_uri)
            .await
            .unwrap()
            .is_none()
    );

    repo.store_par_request(&expected).await.unwrap();
    repo.mark_par_request_used(&expected.request_uri)
        .await
        .expect("first consumption must succeed");
    expected.used = true;
    let consumed = repo
        .get_par_request(&expected.request_uri)
        .await
        .unwrap()
        .expect("consumed PAR request must remain stored");
    assert_eq!(
        serde_json::to_value(&consumed).unwrap(),
        serde_json::to_value(&expected).unwrap(),
        "first consumption must change only used"
    );

    let error = repo
        .mark_par_request_used(&expected.request_uri)
        .await
        .expect_err("replay must conflict");
    assert!(matches!(
        error,
        QidError::Conflict { message } if message == "PAR request already consumed"
    ));
    let after_replay = repo.get_par_request(&expected.request_uri).await.unwrap();
    assert_eq!(
        serde_json::to_value(&after_replay).unwrap(),
        serde_json::to_value(Some(&consumed)).unwrap(),
        "replay must preserve the entire incumbent"
    );
}

pub async fn assert_par_request_identity_conflict<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + TokenRepository,
{
    repo.create_realm(
        &"tenant".into(),
        &"realm-par-contract".into(),
        "https://fixture.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "client-par-contract",
        "realm-par-contract",
        "client-par-contract",
    ))
    .await
    .unwrap();
    let initial = ParRequest {
        client_registration_id: Some("client-par-contract".into()),
        request_uri: "urn:par:identity-contract".into(),
        client_id: "client-par-contract".into(),
        realm_id: "realm-par-contract".into(),
        params_json: serde_json::json!({"scope": "read"}),
        expires_at: 3000,
        used: false,
        created_at: 1,
    };
    repo.store_par_request(&initial)
        .await
        .expect("store initial PAR request");
    repo.mark_par_request_used(&initial.request_uri)
        .await
        .expect("consume initial PAR request");

    repo.create_realm(
        &"tenant".into(),
        &"other-realm".into(),
        "https://other-fixture.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "other-client",
        "other-realm",
        "other-client",
    ))
    .await
    .unwrap();
    let duplicate = ParRequest {
        client_registration_id: Some("other-client".into()),
        request_uri: initial.request_uri.clone(),
        client_id: "other-client".into(),
        realm_id: "other-realm".into(),
        params_json: serde_json::json!({"scope": "admin"}),
        expires_at: 4000,
        used: false,
        created_at: 2,
    };
    let error = repo
        .store_par_request(&duplicate)
        .await
        .expect_err("duplicate request URI must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate PAR request URI returned {error:?}"
    );

    let stored = repo
        .get_par_request(&initial.request_uri)
        .await
        .expect("get incumbent PAR request")
        .expect("incumbent PAR request missing");
    assert_eq!(stored.request_uri, initial.request_uri);
    assert_eq!(stored.client_id, initial.client_id);
    assert_eq!(stored.realm_id, initial.realm_id);
    assert_eq!(stored.params_json, initial.params_json);
    assert_eq!(stored.expires_at, initial.expires_at);
    assert_eq!(stored.created_at, initial.created_at);
    assert!(stored.used, "duplicate reset the consumed PAR request");
}

/// The create-only contract of a device authorization grant: the device code
/// hash names one grant and the user code names one grant globally, so a
/// second grant that carries either is refused with `Conflict` and the
/// incumbent keeps its owner, payload and lifecycle state.
pub async fn assert_device_authorization_grant_create_only<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + TokenRepository,
{
    let realm = RealmId("realm-device-contract".to_string());
    repo.create_realm(
        &TenantId("tenant-device-contract".to_string()),
        &realm,
        "https://device-contract.example.com",
        Some("Device Contract Realm"),
    )
    .await
    .expect("create device contract realm failed");
    let approver = User {
        id: "user-device-contract".to_string(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&approver)
        .await
        .expect("create device contract user failed");

    repo.create_client(&sample_cross_realm_client(
        "client-device-contract",
        "realm-device-contract",
        "client-device-contract",
    ))
    .await
    .unwrap();
    let incumbent = DeviceAuthorizationGrant {
        client_registration_id: Some("client-device-contract".into()),
        resource: vec!["https://api.example.com/device".into()],
        audience: vec!["api://device".into()],
        device_code_hash: "device-code-contract".into(),
        user_code: "DEVICE-CONTRACT".into(),
        client_id: "client-device-contract".into(),
        realm_id: "realm-device-contract".into(),
        scopes: vec!["read".to_string()],
        user_id: None,
        expires_at: 3000,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    repo.store_device_authorization_grant(&incumbent)
        .await
        .expect("store initial device grant");
    repo.record_device_authorization_poll(&incumbent.device_code_hash, 1100, 10)
        .await
        .expect("poll initial device grant");
    repo.approve_device_authorization_grant(&incumbent.user_code, "user-device-contract", 1200)
        .await
        .expect("approve initial device grant");
    repo.consume_device_authorization_grant(&incumbent.device_code_hash)
        .await
        .expect("consume initial device grant");

    // A second grant for the same device code hash is refused, even with a
    // changed owner and payload and reset lifecycle fields.
    repo.create_realm(
        &"tenant".into(),
        &"other-realm".into(),
        "https://other-fixture.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "other-client",
        "other-realm",
        "other-client",
    ))
    .await
    .unwrap();
    let duplicate_hash = DeviceAuthorizationGrant {
        client_registration_id: Some("other-client".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: incumbent.device_code_hash.clone(),
        user_code: "DEVICE-OTHER".into(),
        client_id: "other-client".into(),
        realm_id: "other-realm".into(),
        scopes: vec!["admin".to_string()],
        user_id: None,
        expires_at: 4000,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 2,
    };
    let error = repo
        .store_device_authorization_grant(&duplicate_hash)
        .await
        .expect_err("duplicate device code hash must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate device code hash returned {error:?}"
    );
    let stored = repo
        .get_device_authorization_grant(&incumbent.device_code_hash)
        .await
        .expect("get incumbent device grant")
        .expect("incumbent device grant missing");
    assert_eq!(stored.realm_id, incumbent.realm_id);
    assert_eq!(stored.client_id, incumbent.client_id);
    assert_eq!(stored.user_code, incumbent.user_code);
    assert_eq!(stored.scopes, incumbent.scopes);
    assert_eq!(stored.resource, incumbent.resource);
    assert_eq!(stored.audience, incumbent.audience);
    assert_eq!(stored.user_id.as_deref(), Some("user-device-contract"));
    assert_eq!(stored.approved_at, Some(1200));
    assert!(stored.consumed, "duplicate reset the consumed device grant");
    assert_eq!(stored.last_poll_at, Some(1100));
    assert_eq!(stored.poll_interval_seconds, 10);

    // A second grant that carries the incumbent user code under a distinct
    // hash is refused, and the new hash stays absent.
    let duplicate_code = DeviceAuthorizationGrant {
        client_registration_id: Some("other-client".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: "device-code-contract-other".into(),
        user_code: incumbent.user_code.clone(),
        client_id: "other-client".into(),
        realm_id: "other-realm".into(),
        scopes: vec!["admin".to_string()],
        user_id: None,
        expires_at: 4000,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 2,
    };
    let error = repo
        .store_device_authorization_grant(&duplicate_code)
        .await
        .expect_err("duplicate user code must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate user code returned {error:?}"
    );
    assert!(
        repo.get_device_authorization_grant(&duplicate_code.device_code_hash)
            .await
            .expect("get duplicate user-code hash")
            .is_none(),
        "the refused user-code grant must stay absent"
    );
    let stored = repo
        .get_device_authorization_grant(&incumbent.device_code_hash)
        .await
        .expect("get incumbent device grant")
        .expect("incumbent device grant missing");
    assert_eq!(stored.realm_id, incumbent.realm_id);
    assert_eq!(stored.client_id, incumbent.client_id);
    assert_eq!(stored.user_code, incumbent.user_code);
    assert_eq!(stored.user_id.as_deref(), Some("user-device-contract"));
    assert_eq!(stored.approved_at, Some(1200));
    assert!(stored.consumed, "duplicate reset the consumed device grant");
    assert_eq!(stored.last_poll_at, Some(1100));
}

/// A device authorization grant is approved once: a second approval from a
/// different user conflicts and leaves the first approver and user code intact.
pub async fn assert_device_authorization_grant_approval_is_one_time<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + TokenRepository,
{
    let realm = RealmId("realm-device-approval-contract".to_string());
    repo.create_realm(
        &TenantId("tenant-device-approval-contract".to_string()),
        &realm,
        "https://device-approval-contract.example.com",
        None,
    )
    .await
    .expect("create device approval contract realm failed");
    for (id, email) in [
        ("device-approval-first", "device-approval-first@example.com"),
        (
            "device-approval-second",
            "device-approval-second@example.com",
        ),
    ] {
        repo.create_user(&User {
            id: id.to_string(),
            realm_id: realm.0.clone(),
            email: Some(email.to_string()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("create device approval contract user failed");
    }
    repo.create_client(&sample_cross_realm_client(
        "device-approval-contract-client",
        realm.as_str(),
        "device-approval-contract-client",
    ))
    .await
    .unwrap();
    let grant = DeviceAuthorizationGrant {
        client_registration_id: Some("device-approval-contract-client".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: "device-approval-contract-hash".into(),
        user_code: "DEVICE-APPROVAL-CONTRACT".into(),
        client_id: "device-approval-contract-client".into(),
        realm_id: realm.0.clone(),
        scopes: vec!["read".to_string()],
        user_id: None,
        expires_at: 3000,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    repo.store_device_authorization_grant(&grant)
        .await
        .expect("store pending device grant");

    repo.approve_device_authorization_grant(&grant.user_code, "device-approval-first", 1200)
        .await
        .expect("first approval must succeed");
    let error = repo
        .approve_device_authorization_grant(&grant.user_code, "device-approval-second", 1300)
        .await
        .expect_err("second approval must conflict");
    assert!(
        matches!(error, QidError::Conflict { .. }),
        "second approval returned {error:?}"
    );
    let stored = repo
        .get_device_authorization_grant_by_user_code(&grant.user_code)
        .await
        .expect("get approved device grant")
        .expect("approved device grant missing");
    assert_eq!(stored.device_code_hash, grant.device_code_hash);
    assert_eq!(stored.user_code, grant.user_code);
    assert_eq!(stored.user_id.as_deref(), Some("device-approval-first"));
    assert_eq!(stored.approved_at, Some(1200));
    assert!(!stored.consumed);

    // A second, still-pending grant is approved by two users at the same
    // time. The barrier releases both futures before either reaches the
    // repository, so an atomic one-time approval must still yield one winner
    // and one conflict regardless of which future is polled first.
    let concurrent_grant = DeviceAuthorizationGrant {
        client_registration_id: Some("device-approval-contract-client".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: "device-approval-contract-concurrent-hash".into(),
        user_code: "DEVICE-APPROVAL-CONCURRENT-CONTRACT".into(),
        client_id: "device-approval-contract-client".into(),
        realm_id: realm.0.clone(),
        scopes: vec!["read".to_string()],
        user_id: None,
        expires_at: 3000,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 2,
    };
    repo.store_device_authorization_grant(&concurrent_grant)
        .await
        .expect("store concurrent pending device grant");
    let barrier = Arc::new(Barrier::new(2));
    let first_barrier = Arc::clone(&barrier);
    let second_barrier = Arc::clone(&barrier);
    let (first, second) = tokio::join!(
        async {
            first_barrier.wait().await;
            repo.approve_device_authorization_grant(
                &concurrent_grant.user_code,
                "device-approval-first",
                2200,
            )
            .await
        },
        async {
            second_barrier.wait().await;
            repo.approve_device_authorization_grant(
                &concurrent_grant.user_code,
                "device-approval-second",
                2300,
            )
            .await
        },
    );
    let (winner, loser) = match (first, second) {
        (Ok(()), Err(error)) => (("device-approval-first", 2200), error),
        (Err(error), Ok(())) => (("device-approval-second", 2300), error),
        (first, second) => {
            panic!("expected exactly one overlapping approval to win: {first:?} vs {second:?}")
        }
    };
    assert!(
        matches!(loser, QidError::Conflict { .. }),
        "losing overlapping approval returned {loser:?}"
    );
    let stored = repo
        .get_device_authorization_grant_by_user_code(&concurrent_grant.user_code)
        .await
        .expect("get concurrently approved device grant")
        .expect("concurrently approved device grant missing");
    assert_eq!(stored.device_code_hash, concurrent_grant.device_code_hash);
    assert_eq!(stored.user_code, concurrent_grant.user_code);
    assert_eq!(stored.user_id.as_deref(), Some(winner.0));
    assert_eq!(stored.approved_at, Some(winner.1));
    assert!(!stored.consumed);

    let error = repo
        .approve_device_authorization_grant(
            "DEVICE-APPROVAL-UNKNOWN",
            "device-approval-second",
            1400,
        )
        .await
        .expect_err("approval of an unknown user code must fail");
    assert!(
        matches!(error, QidError::NotFound { .. }),
        "unknown user code returned {error:?}"
    );
}

/// Approval is live-only: a consumed, expired or registration-orphaned
/// device grant refuses with `Conflict` and keeps its pending state.
pub async fn assert_device_authorization_grant_approval_requires_live_grant<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + TokenRepository,
{
    let realm = RealmId("realm-device-approval-liveness".to_string());
    repo.create_realm(
        &TenantId("tenant-device-approval-liveness".to_string()),
        &realm,
        "https://device-approval-liveness.example.com",
        None,
    )
    .await
    .expect("create liveness realm failed");
    repo.create_user(&User {
        id: "device-liveness-user".to_string(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create liveness user failed");
    repo.create_client(&sample_cross_realm_client(
        "device-liveness-reg",
        realm.as_str(),
        "device-liveness-client",
    ))
    .await
    .unwrap();
    // Expired grant: expiry is checked against the approval instant.
    let expired = DeviceAuthorizationGrant {
        client_registration_id: Some("device-liveness-reg".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: "device-liveness-expired-hash".into(),
        user_code: "DEVICE-LIVENESS-EXPIRED".into(),
        client_id: "device-liveness-client".into(),
        realm_id: realm.0.clone(),
        scopes: vec![],
        user_id: None,
        expires_at: 1000,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    repo.store_device_authorization_grant(&expired)
        .await
        .expect("store expired grant");
    let error = repo
        .approve_device_authorization_grant(&expired.user_code, "device-liveness-user", 1200)
        .await
        .expect_err("expired grant must not approve");
    assert!(
        matches!(error, QidError::Conflict { .. }),
        "expired grant approval returned {error:?}"
    );
    // Consumed grant: the deletion sweep leaves rows consumed for audit.
    let consumed = DeviceAuthorizationGrant {
        device_code_hash: "device-liveness-consumed-hash".into(),
        user_code: "DEVICE-LIVENESS-CONSUMED".into(),
        expires_at: 3000,
        created_at: 1,
        ..expired.clone()
    };
    repo.store_device_authorization_grant(&consumed)
        .await
        .expect("store consumable grant");
    repo.consume_device_authorization_grant(&consumed.device_code_hash)
        .await
        .expect("consume grant");
    let error = repo
        .approve_device_authorization_grant(&consumed.user_code, "device-liveness-user", 1200)
        .await
        .expect_err("consumed grant must not approve");
    assert!(
        matches!(error, QidError::Conflict { .. }),
        "consumed grant approval returned {error:?}"
    );
    // Orphaned registration: deleting the client sweeps the grant, so the
    // surviving row is both consumed and unbound; approval must refuse.
    let orphan = DeviceAuthorizationGrant {
        device_code_hash: "device-liveness-orphan-hash".into(),
        user_code: "DEVICE-LIVENESS-ORPHAN".into(),
        expires_at: 3000,
        created_at: 1,
        ..expired.clone()
    };
    repo.store_device_authorization_grant(&orphan)
        .await
        .expect("store orphanable grant");
    repo.delete_client(&realm, "device-liveness-reg")
        .await
        .expect("delete client");
    let error = repo
        .approve_device_authorization_grant(&orphan.user_code, "device-liveness-user", 1200)
        .await
        .expect_err("orphaned grant must not approve");
    assert!(
        matches!(error, QidError::Conflict { .. }),
        "orphaned grant approval returned {error:?}"
    );
}

/// The create-only contract of a backchannel authentication grant: the
/// `auth_req_id_hash` names one grant, so a second grant with the same hash
/// is refused with `Conflict` and the incumbent keeps its owner, payload,
/// approval, consumed and poll state.
pub async fn assert_backchannel_authentication_grant_create_only<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + TokenRepository,
{
    let realm = RealmId("realm-backchannel-contract".to_string());
    repo.create_realm(
        &TenantId("tenant-backchannel-contract".to_string()),
        &realm,
        "https://backchannel-contract.example.com",
        Some("Backchannel Contract Realm"),
    )
    .await
    .expect("create backchannel contract realm failed");
    let approver = User {
        id: "user-backchannel-contract".to_string(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&approver)
        .await
        .expect("create backchannel contract user failed");

    repo.create_client(&sample_cross_realm_client(
        "client-backchannel-contract",
        "realm-backchannel-contract",
        "client-backchannel-contract",
    ))
    .await
    .unwrap();
    let incumbent = BackchannelAuthenticationGrant {
        client_registration_id: Some("client-backchannel-contract".into()),
        resource: vec!["https://api.example.com/ciba".into()],
        audience: vec!["api://ciba".into()],
        auth_req_id_hash: "auth-req-contract".into(),
        client_id: "client-backchannel-contract".into(),
        realm_id: "realm-backchannel-contract".into(),
        login_hint: "user@example.com".into(),
        binding_message: Some("bind-one".into()),
        scopes: vec!["openid".to_string()],
        user_id: None,
        expires_at: 3000,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    repo.store_backchannel_authentication_grant(&incumbent)
        .await
        .expect("store initial backchannel grant");
    repo.record_backchannel_authentication_poll(&incumbent.auth_req_id_hash, 1100, 10)
        .await
        .expect("poll initial backchannel grant");
    repo.approve_backchannel_authentication_grant(
        &incumbent.auth_req_id_hash,
        "user-backchannel-contract",
        1200,
    )
    .await
    .expect("approve initial backchannel grant");
    repo.consume_backchannel_authentication_grant(&incumbent.auth_req_id_hash)
        .await
        .expect("consume initial backchannel grant");

    // A second grant for the same hash is refused, even with a changed owner
    // and payload and reset lifecycle fields.
    repo.create_realm(
        &"tenant".into(),
        &"other-realm".into(),
        "https://other-fixture.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "other-client",
        "other-realm",
        "other-client",
    ))
    .await
    .unwrap();
    let duplicate = BackchannelAuthenticationGrant {
        client_registration_id: Some("other-client".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        auth_req_id_hash: incumbent.auth_req_id_hash.clone(),
        client_id: "other-client".into(),
        realm_id: "other-realm".into(),
        login_hint: "other@example.com".into(),
        binding_message: Some("other-bind".into()),
        scopes: vec!["admin".to_string()],
        user_id: None,
        expires_at: 4000,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 2,
    };
    let error = repo
        .store_backchannel_authentication_grant(&duplicate)
        .await
        .expect_err("duplicate auth request ID must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate auth request ID returned {error:?}"
    );
    let stored = repo
        .get_backchannel_authentication_grant(&incumbent.auth_req_id_hash)
        .await
        .expect("get incumbent backchannel grant")
        .expect("incumbent backchannel grant missing");
    assert_eq!(stored.realm_id, incumbent.realm_id);
    assert_eq!(stored.client_id, incumbent.client_id);
    assert_eq!(stored.login_hint, incumbent.login_hint);
    assert_eq!(stored.binding_message, incumbent.binding_message);
    assert_eq!(stored.scopes, incumbent.scopes);
    assert_eq!(stored.resource, incumbent.resource);
    assert_eq!(stored.audience, incumbent.audience);
    assert_eq!(stored.user_id.as_deref(), Some("user-backchannel-contract"));
    assert_eq!(stored.approved_at, Some(1200));
    assert!(
        stored.consumed,
        "duplicate reset the consumed backchannel grant"
    );
    assert_eq!(stored.last_poll_at, Some(1100));
    assert_eq!(stored.poll_interval_seconds, 10);
    assert_eq!(stored.expires_at, incumbent.expires_at);
    assert_eq!(stored.created_at, incumbent.created_at);
}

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
}

/// SSF stream IDs are namespaced by realm: same-realm upserts replace the
/// incumbent, while updates and deletes in one realm leave another realm's
/// stream with the same ID unchanged.
pub async fn assert_ssf_stream_realm_ownership<R>(repo: &R)
where
    R: RealmRepository + SsfRepository,
{
    let realm_a = RealmId("realm-ssf-stream-owner-a".to_string());
    repo.create_realm(
        &TenantId("tenant-ssf-stream-owner-a".to_string()),
        &realm_a,
        "https://ssf-stream-owner-a.example.com",
        Some("SSF stream owner A"),
    )
    .await
    .expect("create SSF stream owner A realm failed");
    let realm_b = RealmId("realm-ssf-stream-owner-b".to_string());
    repo.create_realm(
        &TenantId("tenant-ssf-stream-owner-b".to_string()),
        &realm_b,
        "https://ssf-stream-owner-b.example.com",
        Some("SSF stream owner B"),
    )
    .await
    .expect("create SSF stream owner B realm failed");

    let stream_a = SsfStreamRecord {
        outbound_transmission: true,
        realm_id: realm_a.0.clone(),
        stream_id: "shared-stream-id".to_string(),
        delivery_json: serde_json::json!({"url": "https://owner-a.example.com/ssf"}),
        events_requested: vec!["session-revoked".to_string()],
        transmitter_issuer: "https://transmitter.example.com".to_string(),
        transmitter_jwks_json: serde_json::json!({"keys": []}),
        transmitter_alg: "ES256".to_string(),
        audience: "owner-a".to_string(),
        status: "active".to_string(),
        created_at: 1,
        updated_at: 1,
    };
    let stream_b = SsfStreamRecord {
        realm_id: realm_b.0.clone(),
        delivery_json: serde_json::json!({"url": "https://owner-b.example.com/ssf"}),
        audience: "owner-b".to_string(),
        ..stream_a.clone()
    };
    repo.upsert_ssf_stream(&stream_a)
        .await
        .expect("create SSF stream for owner A failed");
    repo.upsert_ssf_stream(&stream_b)
        .await
        .expect("same stream ID in owner B must be independent");

    assert_eq!(
        repo.get_ssf_stream(&realm_a.0, &stream_a.stream_id)
            .await
            .expect("get SSF stream for owner A failed"),
        Some(stream_a.clone()),
        "creating owner B's same-ID stream changed owner A's stream"
    );
    assert_eq!(
        repo.get_ssf_stream(&realm_b.0, &stream_b.stream_id)
            .await
            .expect("get SSF stream for owner B failed"),
        Some(stream_b.clone())
    );

    let updated_a = SsfStreamRecord {
        outbound_transmission: false,
        audience: "owner-a-updated".to_string(),
        status: "disabled".to_string(),
        updated_at: 2,
        ..stream_a.clone()
    };
    repo.upsert_ssf_stream(&updated_a)
        .await
        .expect("same-owner SSF stream upsert failed");
    assert_eq!(
        repo.get_ssf_stream(&realm_a.0, &stream_a.stream_id)
            .await
            .expect("get updated SSF stream for owner A failed"),
        Some(updated_a)
    );
    assert_eq!(
        repo.get_ssf_stream(&realm_b.0, &stream_b.stream_id)
            .await
            .expect("get SSF stream for owner B after owner A update failed"),
        Some(stream_b.clone()),
        "owner A's upsert changed owner B's stream"
    );

    assert!(
        repo.delete_ssf_stream(&realm_a.0, &stream_a.stream_id)
            .await
            .expect("delete SSF stream for owner A failed"),
        "owner A's stream should be deleted"
    );
    assert_eq!(
        repo.get_ssf_stream(&realm_a.0, &stream_a.stream_id)
            .await
            .expect("get deleted SSF stream for owner A failed"),
        None
    );
    assert_eq!(
        repo.get_ssf_stream(&realm_b.0, &stream_b.stream_id)
            .await
            .expect("get SSF stream for owner B after owner A deletion failed"),
        Some(stream_b),
        "owner A's delete removed owner B's stream"
    );
}

/// SSF SET replay identity is scoped by realm and stream, with entries
/// becoming reusable at their expiry boundary.
pub async fn assert_ssf_set_jti_replay_key<R>(repo: &R)
where
    R: RealmRepository + SsfRepository,
{
    let realm_a = RealmId("realm-ssf-jti-owner-a".to_string());
    repo.create_realm(
        &TenantId("tenant-ssf-jti-owner-a".to_string()),
        &realm_a,
        "https://ssf-jti-owner-a.example.com",
        Some("SSF JTI owner A"),
    )
    .await
    .expect("create SSF JTI owner A realm failed");
    let realm_b = RealmId("realm-ssf-jti-owner-b".to_string());
    repo.create_realm(
        &TenantId("tenant-ssf-jti-owner-b".to_string()),
        &realm_b,
        "https://ssf-jti-owner-b.example.com",
        Some("SSF JTI owner B"),
    )
    .await
    .expect("create SSF JTI owner B realm failed");

    let issuer = "https://transmitter.example.com";
    let stream_id = "shared-stream";
    let jti = "shared-jti";
    assert!(
        repo.record_ssf_set_jti(&realm_a.0, issuer, stream_id, jti, 10, 1)
            .await
            .expect("admit initial SSF SET JTI failed")
    );
    assert!(
        !repo
            .record_ssf_set_jti(&realm_a.0, issuer, stream_id, jti, 10, 2)
            .await
            .expect("check exact SSF SET JTI replay failed")
    );

    assert!(
        repo.record_ssf_set_jti(&realm_b.0, issuer, stream_id, jti, 10, 2)
            .await
            .expect("same SSF SET JTI in another realm must be independent")
    );
    assert!(
        repo.record_ssf_set_jti(&realm_a.0, issuer, "other-stream", jti, 10, 2)
            .await
            .expect("same SSF SET JTI in another stream must be independent")
    );

    assert!(
        repo.record_ssf_set_jti(&realm_a.0, issuer, stream_id, jti, 20, 10)
            .await
            .expect("expired SSF SET JTI must be reusable at its expiry boundary")
    );
    assert!(
        !repo
            .record_ssf_set_jti(&realm_a.0, issuer, stream_id, jti, 20, 10)
            .await
            .expect("check replay after SSF SET JTI renewal failed")
    );

    for expires_at in [i64::MAX as u64, u64::MAX] {
        let jti = expires_at.to_string();
        assert!(
            repo.record_ssf_set_jti(&realm_a.0, issuer, stream_id, &jti, expires_at, 20)
                .await
                .expect("admit SSF SET JTI with maximum expiration failed")
        );
        for now in [21, i64::MAX as u64 - 1] {
            assert!(
                !repo
                    .record_ssf_set_jti(&realm_a.0, issuer, stream_id, &jti, expires_at, now)
                    .await
                    .expect("maximum expiration must not re-enable SSF SET JTI replay")
            );
        }
        assert!(
            repo.record_ssf_set_jti(
                &realm_a.0,
                issuer,
                stream_id,
                &jti,
                expires_at,
                i64::MAX as u64
            )
            .await
            .expect("SSF SET JTI expiration must clamp to the maximum signed timestamp")
        );
    }
}

/// Custom-domain IDs remain tenant-owned through lifecycle updates and deletes.
pub async fn assert_delegated_admin_lifecycle<R>(repo: &R)
where
    R: SaasRepository + RealmRepository,
{
    let tenant_a = "tenant-delegated-a";
    let tenant_b = "tenant-delegated-b";
    let realm_a = "realm-delegated-a";
    let realm_b = "realm-delegated-b";
    for (tenant, realm, issuer) in [
        (tenant_a, realm_a, "https://delegated-a.example.com"),
        (tenant_b, realm_b, "https://delegated-b.example.com"),
    ] {
        repo.create_realm(
            &TenantId::from(tenant),
            &RealmId::from(realm),
            issuer,
            Some("Delegated-admin ownership realm"),
        )
        .await
        .expect("create delegated-admin ownership realm failed");
    }

    let admin = DelegatedTenantAdmin {
        id: "delegated-admin-shared".into(),
        tenant_id: tenant_a.into(),
        subject: "admin@example.com".into(),
        roles: vec!["app.admin".into(), "auditor".into()],
        allowed_realm_ids: vec![realm_a.into()],
        granted_by: "owner@example.com".into(),
        granted_at: 1_800_000_000,
        expires_at: Some(1_860_000_000),
        revoked: false,
    };
    repo.store_delegated_tenant_admin(&admin)
        .await
        .expect("store delegated admin failed");
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![admin.clone()]
    );

    // A same-owner active update replaces every mutable field.
    let mut updated = admin.clone();
    updated.subject = "updated@example.com".into();
    updated.roles = vec!["realm.admin".into()];
    updated.granted_at = 1_800_000_100;
    updated.expires_at = None;
    repo.store_delegated_tenant_admin(&updated)
        .await
        .expect("same-owner delegated admin update failed");
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![updated.clone()]
    );

    // Reusing the global ID under another tenant is refused and leaves the incumbent.
    let mut foreign = updated.clone();
    foreign.tenant_id = tenant_b.into();
    foreign.allowed_realm_ids = vec![realm_b.into()];
    let error = repo
        .store_delegated_tenant_admin(&foreign)
        .await
        .expect_err("cross-tenant delegated admin ID must conflict");
    assert!(matches!(error, QidError::Conflict { .. }), "{error:?}");
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![updated.clone()]
    );
    assert!(
        repo.list_delegated_tenant_admins(tenant_b)
            .await
            .unwrap()
            .is_empty()
    );

    // Allowed realms must exist and belong to the granting tenant.
    let mut cross_tenant = updated.clone();
    cross_tenant.allowed_realm_ids = vec![realm_b.into()];
    let error = repo
        .store_delegated_tenant_admin(&cross_tenant)
        .await
        .expect_err("cross-tenant allowed realm must fail");
    assert!(
        matches!(error, QidError::BadRequest { ref message } if message.contains("belongs to another tenant")),
        "{error:?}"
    );
    let mut missing = updated.clone();
    missing.allowed_realm_ids = vec!["realm-delegated-missing".into()];
    let error = repo
        .store_delegated_tenant_admin(&missing)
        .await
        .expect_err("missing allowed realm must fail");
    assert!(
        matches!(error, QidError::BadRequest { ref message } if message.contains("does not exist")),
        "{error:?}"
    );
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![updated.clone()]
    );

    // Revocation is tenant-scoped, idempotent, and terminal for the grant ID.
    let error = repo
        .revoke_delegated_tenant_admin(tenant_b, &updated.id)
        .await
        .expect_err("cross-tenant delegated admin revoke must fail");
    assert!(matches!(error, QidError::NotFound { .. }), "{error:?}");
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![updated.clone()]
    );
    repo.revoke_delegated_tenant_admin(tenant_a, &updated.id)
        .await
        .expect("delegated admin revoke failed");
    repo.revoke_delegated_tenant_admin(tenant_a, &updated.id)
        .await
        .expect("repeated delegated admin revoke must succeed");
    let mut revoked = updated.clone();
    revoked.revoked = true;
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![revoked.clone()]
    );
    let error = repo
        .store_delegated_tenant_admin(&updated)
        .await
        .expect_err("a revoked delegated admin ID must not be reusable");
    assert!(matches!(error, QidError::Conflict { .. }), "{error:?}");
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![revoked]
    );
}

pub async fn assert_custom_domain_tenant_ownership<R>(repo: &R)
where
    R: SaasRepository + RealmRepository,
{
    let tenant_a = "tenant-custom-domain-owner-a";
    let tenant_b = "tenant-custom-domain-owner-b";
    let realm_a = "realm-custom-domain-owner-a";
    let realm_b = "realm-custom-domain-owner-b";
    let realm_a_second = "realm-custom-domain-owner-a-second";
    for (tenant, realm, issuer) in [
        (
            tenant_a,
            realm_a,
            "https://custom-domain-owner-a.example.com",
        ),
        (
            tenant_b,
            realm_b,
            "https://custom-domain-owner-b.example.com",
        ),
        (
            tenant_a,
            realm_a_second,
            "https://custom-domain-owner-a-second.example.com",
        ),
    ] {
        repo.create_realm(
            &TenantId::from(tenant),
            &RealmId::from(realm),
            issuer,
            Some("Custom-domain ownership realm"),
        )
        .await
        .expect("create custom-domain ownership realm failed");
    }

    let domain = CustomDomain {
        id: "custom-domain-owner-shared-id".to_string(),
        tenant_id: tenant_a.to_string(),
        realm_id: realm_a.to_string(),
        hostname: "login.custom-domain-owner-a.example.com".to_string(),
        certificate_ref: "kms://certificates/custom-domain-owner-a".to_string(),
        verified: true,
        verification_status: "active".to_string(),
        dns_challenge_name: Some("_qid.login.custom-domain-owner-a.example.com".to_string()),
        dns_challenge_value: Some("custom-domain-owner-proof".to_string()),
        certificate_expires_at: Some(1_900_000_000),
        certificate_renew_after: Some(1_880_000_000),
        last_verified_at: Some(1_800_000_000),
    };
    repo.store_custom_domain(&domain)
        .await
        .expect("store custom domain failed");
    let mut updated = domain.clone();
    updated.certificate_ref = "kms://certificates/custom-domain-owner-a-renewed".to_string();
    updated.last_verified_at = Some(1_810_000_000);
    repo.store_custom_domain(&updated)
        .await
        .expect("same-tenant custom-domain update failed");
    assert_eq!(
        repo.list_custom_domains(tenant_a)
            .await
            .expect("list updated custom domain failed"),
        vec![updated.clone()]
    );

    let rebinding = CustomDomain {
        realm_id: realm_a_second.to_string(),
        hostname: "login.custom-domain-owner-a-updated.example.com".to_string(),
        certificate_ref: "kms://certificates/custom-domain-owner-a-rebinding".to_string(),
        verified: false,
        verification_status: "pending".to_string(),
        dns_challenge_name: Some(
            "_qid.login.custom-domain-owner-a-updated.example.com".to_string(),
        ),
        dns_challenge_value: Some("custom-domain-owner-updated-proof".to_string()),
        certificate_expires_at: Some(1_920_000_000),
        certificate_renew_after: Some(1_900_000_000),
        last_verified_at: Some(1_820_000_000),
        ..updated.clone()
    };
    repo.store_custom_domain(&rebinding)
        .await
        .expect("same-tenant custom-domain rebinding update failed");
    updated = CustomDomain {
        realm_id: realm_a.to_string(),
        ..rebinding
    };
    assert_eq!(
        repo.list_custom_domains(tenant_a)
            .await
            .expect("list custom domain after rebinding attempt failed"),
        vec![updated.clone()]
    );

    let collision = CustomDomain {
        tenant_id: tenant_b.to_string(),
        realm_id: realm_b.to_string(),
        hostname: "login.custom-domain-owner-b.example.com".to_string(),
        certificate_ref: "kms://certificates/custom-domain-owner-b".to_string(),
        ..updated.clone()
    };
    let error = repo
        .store_custom_domain(&collision)
        .await
        .expect_err("cross-tenant custom-domain ID collision must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "custom-domain ID collision must return Conflict, got {error:?}"
    );
    assert_eq!(
        repo.list_custom_domains(tenant_a)
            .await
            .expect("list incumbent after collision failed"),
        vec![updated.clone()]
    );
    assert!(
        repo.list_custom_domains(tenant_b)
            .await
            .expect("list foreign tenant custom domains failed")
            .is_empty()
    );

    repo.delete_custom_domain(tenant_b, &domain.id)
        .await
        .expect("foreign-tenant custom-domain delete failed");
    assert_eq!(
        repo.list_custom_domains(tenant_a)
            .await
            .expect("list incumbent after foreign-tenant delete failed"),
        vec![updated]
    );
}

/// CIAM brand IDs remain tenant-owned through mutable updates and deletes.
pub async fn assert_ciam_brand_tenant_ownership<R>(repo: &R)
where
    R: SaasRepository + RealmRepository,
{
    let suffix = ulid::Ulid::new();
    let tenant_a = format!("tenant-ciam-brand-a-{suffix}");
    let tenant_b = format!("tenant-ciam-brand-b-{suffix}");
    let realm_a = format!("realm-ciam-brand-a-{suffix}");
    let realm_a_update = format!("realm-ciam-brand-a-update-{suffix}");
    let realm_b = format!("realm-ciam-brand-b-{suffix}");
    for (tenant, realm, issuer) in [
        (&tenant_a, &realm_a, "https://brand-a.example.com"),
        (
            &tenant_a,
            &realm_a_update,
            "https://brand-a-update.example.com",
        ),
        (&tenant_b, &realm_b, "https://brand-b.example.com"),
    ] {
        repo.create_realm(
            &TenantId::from(tenant.as_str()),
            &RealmId::from(realm.as_str()),
            issuer,
            Some("CIAM brand ownership realm"),
        )
        .await
        .expect("create CIAM brand ownership realm failed");
    }

    let brand = CiamBrand {
        id: format!("ciam-brand-shared-{suffix}"),
        tenant_id: tenant_a.clone(),
        realm_id: realm_a.clone(),
        display_name: "Customer Blue".to_string(),
        primary_color: "#2f6fed".to_string(),
        logo_uri: Some("https://cdn.example.com/logo.svg".to_string()),
        privacy_policy_uri: Some("https://www.example.com/privacy".to_string()),
        support_uri: Some("https://support.example.com".to_string()),
        terms_version: Some("2026-06".to_string()),
        active: true,
    };
    repo.store_ciam_brand(&brand)
        .await
        .expect("store CIAM brand failed");
    let mut update_attempt = brand.clone();
    update_attempt.display_name = "Updated Customer Blue".to_string();
    update_attempt.primary_color = "#123456".to_string();
    update_attempt.terms_version = Some("2026-07".to_string());
    update_attempt.active = false;
    update_attempt.realm_id = realm_a_update;
    repo.store_ciam_brand(&update_attempt)
        .await
        .expect("same-tenant CIAM brand update failed");
    let mut updated = update_attempt;
    updated.realm_id = realm_a;
    assert_eq!(
        repo.list_ciam_brands(&tenant_a)
            .await
            .expect("list updated CIAM brand failed"),
        vec![updated.clone()]
    );

    let collision = CiamBrand {
        tenant_id: tenant_b.clone(),
        realm_id: realm_b,
        display_name: "Foreign Customer".to_string(),
        ..updated.clone()
    };
    let error = repo
        .store_ciam_brand(&collision)
        .await
        .expect_err("cross-tenant CIAM brand ID collision must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "CIAM brand ID collision must return Conflict, got {error:?}"
    );
    assert_eq!(
        repo.list_ciam_brands(&tenant_a)
            .await
            .expect("list incumbent after collision failed"),
        vec![updated.clone()]
    );
    assert!(
        repo.list_ciam_brands(&tenant_b)
            .await
            .expect("list foreign tenant CIAM brands failed")
            .is_empty()
    );

    repo.delete_ciam_brand(&tenant_b, &brand.id)
        .await
        .expect("foreign-tenant CIAM brand delete failed");
    assert_eq!(
        repo.list_ciam_brands(&tenant_a)
            .await
            .expect("list incumbent after foreign-tenant delete failed"),
        vec![updated]
    );
}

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

/// Marketplace connector IDs are create-only and remain tenant-owned on delete.
pub async fn assert_marketplace_connector_tenant_ownership<R: SaasRepository>(repo: &R) {
    let suffix = ulid::Ulid::new();
    let tenant_a = format!("tenant-marketplace-connector-a-{suffix}");
    let tenant_b = format!("tenant-marketplace-connector-b-{suffix}");
    let connector = MarketplaceConnector {
        id: format!("marketplace-connector-shared-{suffix}"),
        tenant_id: tenant_a.clone(),
        provider: "example-crm".to_string(),
        connector_type: MarketplaceConnectorType::Scim,
        config_json: serde_json::json!({
            "base_url": "https://crm.example.com/scim/v2",
            "token_ref": "kms://secrets/crm-scim-token"
        }),
        enabled: true,
    };
    repo.store_marketplace_connector(&connector)
        .await
        .expect("store marketplace connector failed");
    assert_eq!(
        repo.list_marketplace_connectors(&tenant_a)
            .await
            .expect("list created marketplace connector failed"),
        vec![connector.clone()]
    );

    for tenant in [&tenant_a, &tenant_b] {
        let duplicate = MarketplaceConnector {
            tenant_id: tenant.clone(),
            provider: "changed-crm".to_string(),
            config_json: serde_json::json!({
                "base_url": "https://changed.example.com/scim/v2",
                "token_ref": "kms://secrets/changed-scim-token"
            }),
            enabled: false,
            ..connector.clone()
        };
        let error = repo
            .store_marketplace_connector(&duplicate)
            .await
            .expect_err("same-tenant or cross-tenant marketplace connector ID reuse must conflict");
        assert!(
            matches!(error, qid_core::error::QidError::Conflict { .. }),
            "marketplace connector ID reuse for {tenant} must return Conflict, got {error:?}"
        );
        assert_eq!(
            repo.list_marketplace_connectors(&tenant_a)
                .await
                .expect("list incumbent after connector ID reuse failed"),
            vec![connector.clone()]
        );
        assert!(
            repo.list_marketplace_connectors(&tenant_b)
                .await
                .expect("list foreign tenant marketplace connectors failed")
                .is_empty()
        );
    }

    repo.delete_marketplace_connector(&tenant_b, &connector.id)
        .await
        .expect("foreign-tenant marketplace connector delete failed");
    assert_eq!(
        repo.list_marketplace_connectors(&tenant_a)
            .await
            .expect("list incumbent after foreign-tenant connector delete failed"),
        vec![connector]
    );
}

/// Usage event IDs are globally create-only; idempotency keys are tenant-scoped.
pub async fn assert_usage_billing_event_tenant_ownership<R: SaasRepository>(repo: &R) {
    let suffix = ulid::Ulid::new();
    let tenant_a = format!("tenant-usage-event-a-{suffix}");
    let tenant_b = format!("tenant-usage-event-b-{suffix}");
    let sample_event = |name: &str, occurred_at| UsageBillingEvent {
        id: format!("usage-{name}-{suffix}"),
        tenant_id: tenant_a.clone(),
        meter: "active_users".to_string(),
        quantity: 42,
        occurred_at,
        idempotency_key: format!("{tenant_a}:{name}:{suffix}"),
        dimensions: std::collections::BTreeMap::from([(
            "realm".to_string(),
            "realm-saas".to_string(),
        )]),
    };
    let older = sample_event("a-older", 100);
    let newer = sample_event("z-newer", 200);
    repo.store_usage_billing_event(&older)
        .await
        .expect("store older usage billing event failed");
    repo.store_usage_billing_event(&newer)
        .await
        .expect("store newer usage billing event failed");
    let history = vec![newer.clone(), older];
    assert_eq!(
        repo.list_usage_billing_events(&tenant_a, 10)
            .await
            .expect("list ordered usage history failed"),
        history
    );

    let duplicate_key = UsageBillingEvent {
        idempotency_key: newer.idempotency_key.clone(),
        ..sample_event("duplicate-key", 300)
    };
    let error = repo
        .store_usage_billing_event(&duplicate_key)
        .await
        .expect_err("duplicate tenant idempotency key must be rejected");
    assert!(
        matches!(error, qid_core::error::QidError::Storage { .. }),
        "duplicate tenant idempotency key must return Storage, got {error:?}"
    );
    assert_eq!(
        repo.list_usage_billing_events(&tenant_a, 10)
            .await
            .expect("list usage history after idempotency key reuse failed"),
        history
    );

    let cross_tenant_same_key = UsageBillingEvent {
        id: format!("usage-cross-tenant-same-key-{suffix}"),
        tenant_id: tenant_b.clone(),
        idempotency_key: newer.idempotency_key.clone(),
        occurred_at: 150,
        ..newer.clone()
    };
    repo.store_usage_billing_event(&cross_tenant_same_key)
        .await
        .expect("the same idempotency key should be reusable in another tenant");
    let tenant_b_history = vec![cross_tenant_same_key.clone()];
    assert_eq!(
        repo.list_usage_billing_events(&tenant_a, 10)
            .await
            .expect("list tenant-A history after cross-tenant key reuse failed"),
        history
    );
    assert_eq!(
        repo.list_usage_billing_events(&tenant_b, 10)
            .await
            .expect("list tenant-B history after cross-tenant key reuse failed"),
        tenant_b_history
    );

    let same_tenant_duplicate = UsageBillingEvent {
        quantity: 999,
        ..newer.clone()
    };
    let error = repo
        .store_usage_billing_event(&same_tenant_duplicate)
        .await
        .expect_err("same-tenant usage billing event ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "same-tenant usage billing event ID reuse must return Conflict, got {error:?}"
    );
    assert_eq!(
        repo.list_usage_billing_events(&tenant_a, 10)
            .await
            .expect("list usage history after same-tenant ID reuse failed"),
        history
    );

    let cross_tenant_collision = UsageBillingEvent {
        tenant_id: tenant_b.clone(),
        idempotency_key: format!("{tenant_b}:collision:{suffix}"),
        ..same_tenant_duplicate
    };
    let error = repo
        .store_usage_billing_event(&cross_tenant_collision)
        .await
        .expect_err("cross-tenant usage billing event ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-tenant usage billing event ID reuse must return Conflict, got {error:?}"
    );
    assert_eq!(
        repo.list_usage_billing_events(&tenant_a, 10)
            .await
            .expect("list incumbent usage history after cross-tenant ID reuse failed"),
        history
    );
    assert_eq!(
        repo.list_usage_billing_events(&tenant_b, 10)
            .await
            .expect("list foreign tenant usage history failed"),
        tenant_b_history
    );
}

/// VC status records are globally create-once by credential ID, independent of realm payload.
pub async fn assert_vc_credential_status_identity_collision<R>(repo: &R)
where
    R: VcRepository,
{
    let incumbent = VcCredentialStatusRecord {
        credential_id: "credential-vc-owner".to_string(),
        realm_id: "realm-vc-owner".to_string(),
        subject: "user-vc-owner".to_string(),
        issuer: "https://issuer.example.com/owner".to_string(),
        status_list_uri: "https://issuer.example.com/status/owner".to_string(),
        issued_at: 1_000,
        expires_at: 2_000,
        revoked: false,
        revocation_reason: None,
        revoked_at: None,
        status_list_index: None,
    };
    repo.store_vc_credential_status(&incumbent)
        .await
        .expect("store incumbent VC credential status failed");
    // The store assigns the first per-issuer index; later assertions compare
    // against the persisted assignment, not the unassigned input.
    let incumbent = VcCredentialStatusRecord {
        status_list_index: Some(0),
        ..incumbent
    };

    let collision = VcCredentialStatusRecord {
        realm_id: "realm-vc-other".to_string(),
        subject: "user-vc-other".to_string(),
        issuer: "https://issuer.example.com/other".to_string(),
        status_list_uri: "https://issuer.example.com/status/other".to_string(),
        issued_at: 3_000,
        expires_at: 4_000,
        revoked: true,
        revocation_reason: Some("foreign payload".to_string()),
        revoked_at: Some(3_500),
        ..incumbent.clone()
    };
    assert!(
        repo.store_vc_credential_status(&collision).await.is_err(),
        "a different realm's VC status must not reuse an existing credential ID"
    );
    assert_eq!(
        repo.get_vc_credential_status(&incumbent.credential_id)
            .await
            .expect("get incumbent VC credential status after collision failed"),
        Some(incumbent.clone()),
        "a credential-ID collision changed the incumbent status record"
    );

    let distinct = VcCredentialStatusRecord {
        credential_id: "credential-vc-distinct".to_string(),
        status_list_uri: "https://issuer.example.com/status/distinct".to_string(),
        status_list_index: None,
        ..incumbent.clone()
    };
    repo.store_vc_credential_status(&distinct)
        .await
        .expect("a distinct VC credential ID must be storable");
    let distinct = VcCredentialStatusRecord {
        status_list_index: Some(1),
        ..distinct
    };
    assert_eq!(
        repo.get_vc_credential_status(&distinct.credential_id)
            .await
            .expect("get distinct VC credential status failed"),
        Some(distinct),
        "distinct VC credential status did not round-trip"
    );
}

/// Retention replaces one stream without changing the global or other realm streams.
pub async fn assert_audit_retention_stream_identity<R: AuditRepository>(repo: &R) {
    let mut configs = [None, Some("realm-a"), Some("realm-b"), Some("__global__")].map(|realm| {
        AuditRetentionConfig {
            realm_id: realm.map(str::to_owned),
            retention_days: 30,
            legal_hold: false,
            updated_by: "admin".into(),
            reason: "initial".into(),
            updated_at: 100,
        }
    });
    for config in &configs {
        assert_eq!(
            repo.get_audit_retention_config(config.realm_id.as_deref().map(RealmId::from).as_ref())
                .await
                .unwrap(),
            None
        );
        repo.set_audit_retention_config(config).await.unwrap();
    }
    // Replace every stream, exercising both write orders of the former sentinel
    // collision, while comparing all stored fields on every unaffected stream.
    for index in [3, 2, 1, 0] {
        configs[index].retention_days = 90 + index as u64;
        configs[index].legal_hold = true;
        configs[index].updated_by = "replacement-admin".into();
        configs[index].reason = "replacement".into();
        configs[index].updated_at = 200 + index as u64;
        repo.set_audit_retention_config(&configs[index])
            .await
            .unwrap();
        for expected in &configs {
            let realm = expected.realm_id.as_deref().map(RealmId::from);
            assert_eq!(
                repo.get_audit_retention_config(realm.as_ref())
                    .await
                    .unwrap(),
                Some(expected.clone())
            );
        }
    }
}

/// Concurrent creates have one winner; duplicates never replace its payload.
pub async fn assert_concurrent_session_creation<R>(repo: &R)
where
    R: RealmRepository + UserRepository + SessionRepository + Clone,
{
    repo.create_realm(
        &"tenant-session-create".into(),
        &"realm-session-create".into(),
        "https://id.example.com/realms/session-create",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-session-create".into(),
        realm_id: "realm-session-create".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    // Fixed work and a start barrier, not sleeps or timing-sensitive assertions.
    for round in 0..20 {
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(12));
        let mut tasks = tokio::task::JoinSet::new();
        for contender in 0..12 {
            let repo = repo.clone();
            let barrier = barrier.clone();
            tasks.spawn(async move {
                let session = Session {
                    id: format!("session-create-{round}"),
                    realm_id: "realm-session-create".into(),
                    user_id: "user-session-create".into(),
                    auth_time: 1000,
                    acr: Some("urn:qid:acr:password".into()),
                    amr: vec!["pwd".into()],
                    idle_expires_at: 2000,
                    absolute_expires_at: 10000,
                    revoked: false,
                    created_at: 1000 + contender,
                    cnf: Some(serde_json::json!({"jkt": format!("key-{contender}")})),
                };
                barrier.wait().await;
                let result = repo.create_session(&session).await;
                (session, result)
            });
        }
        let mut winner = None;
        let mut duplicates = 0;
        while let Some(result) = tasks.join_next().await {
            let (session, result) = result.expect("session creation task panicked");
            match result {
                Ok(()) => {
                    assert!(winner.is_none(), "more than one session create succeeded");
                    winner = Some(session);
                }
                Err(qid_core::error::QidError::BadRequest { .. }) => duplicates += 1,
                Err(error) => panic!("unexpected session create error: {error:?}"),
            }
        }
        let winner = winner.expect("one session create must succeed");
        assert_eq!(duplicates, 11);
        let expected = serde_json::to_value(&winner).unwrap();
        // The established sequential duplicate result must also remain unchanged.
        assert!(matches!(
            repo.create_session(&winner).await,
            Err(qid_core::error::QidError::BadRequest { .. })
        ));
        let stored = repo.get_session(&winner.id).await.unwrap().unwrap();
        assert_eq!(serde_json::to_value(stored).unwrap(), expected);
        let sessions = repo.list_sessions(&winner.realm_id, None).await.unwrap();
        assert_eq!(sessions.len(), round + 1);
        let matching: Vec<_> = sessions.iter().filter(|s| s.id == winner.id).collect();
        assert_eq!(matching.len(), 1);
        assert_eq!(serde_json::to_value(matching[0]).unwrap(), expected);
    }
}

/// Missing elevation provenance remains unavailable in both storage backends.
pub async fn assert_admin_elevation_without_source_session<R>(repo: &R)
where
    R: AdminRepository,
{
    let admin = Admin {
        id: "admin-elevation-unbound-owner".to_string(),
        tenant_id: "tenant-admin-elevation-unbound".to_string(),
        subject: "unbound-owner".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&admin)
        .await
        .expect("create unbound elevation owner failed");
    let elevation = AdminElevation {
        id: "admin-elevation-unbound".to_string(),
        tenant_id: admin.tenant_id,
        admin_id: admin.id,
        source_session_id: None,
        acr: None,
        amr: Vec::new(),
        elevation_expires_at: 1_700_000_100,
        created_at: 1_700_000_001,
    };
    repo.store_admin_elevation(&elevation)
        .await
        .expect("store unbound elevation failed");
    let stored = repo
        .get_admin_elevation(&elevation.id)
        .await
        .expect("get unbound elevation failed")
        .expect("unbound elevation must remain stored");
    assert_eq!(
        stored.source_session_id, None,
        "storage must not invent source-session provenance"
    );
}

/// Deleting a registration ends only the refresh families bound to its public
/// client id in its realm, so recreating that id cannot revive old grants.
pub async fn assert_client_delete_ends_refresh_families<R>(repo: &R)
where
    R: RealmRepository + UserRepository + ClientRepository + TokenRepository,
{
    let realm = RealmId::from("realm-client-delete-refresh");
    let other_realm = RealmId::from("realm-client-delete-refresh-other");
    for (owner, id, issuer) in [
        (
            "tenant-client-delete-refresh",
            &realm,
            "https://client-delete-refresh.example.com",
        ),
        (
            "tenant-client-delete-refresh-other",
            &other_realm,
            "https://client-delete-refresh-other.example.com",
        ),
    ] {
        repo.create_realm(&TenantId::from(owner), id, issuer, None)
            .await
            .expect("create client refresh delete realm failed");
    }
    let user = User {
        id: "client-delete-refresh-user".into(),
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
        .expect("create refresh delete user failed");

    let old = sample_cross_realm_client("client-delete-refresh-old", realm.as_str(), "reused-app");
    let neighbour = sample_cross_realm_client(
        "client-delete-refresh-neighbour",
        realm.as_str(),
        "other-app",
    );
    let across = sample_cross_realm_client(
        "client-delete-refresh-across",
        other_realm.as_str(),
        "reused-app",
    );
    for client in [&old, &neighbour, &across] {
        repo.create_client(client)
            .await
            .expect("create client for refresh delete contract failed");
    }

    fn family(id: &str, client: &Client, hash: &str) -> TokenFamily {
        TokenFamily {
            client_registration_id: Some(client.id.clone()),
            userinfo_verified_claims: Some(serde_json::from_str("{}").unwrap()),
            id: id.into(),
            user_id: "client-delete-refresh-user".into(),
            client_id: client.client_id.clone(),
            realm_id: client.realm_id.clone(),
            current_refresh_hash: hash.into(),
            scopes: vec!["read".into()],
            auth_time: Some(100),
            acr: None,
            amr: Vec::new(),
            audience: Vec::new(),
            resource: Vec::new(),
            authorization_details: None,
            sender_constraint: None,
            issued_at: 100,
            refresh_expires_at: Some(200),
            session_id: None,
            pairwise_subject: None,
            revoked: false,
        }
    }

    let old_family = family("client-delete-refresh-old-family", &old, "old");
    let neighbour_family = family(
        "client-delete-refresh-neighbour-family",
        &neighbour,
        "neighbour",
    );
    let across_family = family("client-delete-refresh-across-family", &across, "across");
    for family in [&old_family, &neighbour_family, &across_family] {
        repo.create_token_family(family)
            .await
            .expect("create refresh family failed");
    }
    // The old family is live before the registration is deleted.
    repo.update_token_family_refresh_hash(
        &old_family.id,
        realm.as_str(),
        "old",
        "old-rotated",
        200,
    )
    .await
    .expect("rotate live family before delete failed");

    // Neither a foreign realm nor a missing record ID ends any family.
    repo.delete_client(&other_realm, &old.id)
        .await
        .expect("foreign-realm client delete must be a no-op");
    repo.delete_client(&realm, "missing-client-delete-refresh")
        .await
        .expect("missing client delete must be a no-op");
    assert!(
        !repo
            .get_token_family(&old_family.id)
            .await
            .expect("get family after no-op deletes failed")
            .expect("old family must survive no-op deletes")
            .revoked,
        "a no-op delete must not revoke families"
    );

    repo.delete_client(&realm, &old.id)
        .await
        .expect("delete client registration failed");
    let stale = family("client-delete-refresh-fresh", &old, "fresh");
    assert!(matches!(
        repo.create_token_family(&stale).await,
        Err(QidError::Conflict { .. })
    ));
    let replacement =
        sample_cross_realm_client("client-delete-refresh-new", realm.as_str(), "reused-app");
    repo.create_client(&replacement)
        .await
        .expect("recreate client with the same public id failed");
    assert!(matches!(
        repo.create_token_family(&stale).await,
        Err(QidError::Conflict { .. })
    ));
    assert_eq!(
        repo.get_client_by_client_id(&realm, "reused-app")
            .await
            .expect("look up replacement client failed")
            .expect("replacement client must exist")
            .id,
        replacement.id,
        "the public client id must now name the replacement registration"
    );

    let err = repo
        .update_token_family_refresh_hash(
            &old_family.id,
            realm.as_str(),
            "old-rotated",
            "after-delete",
            200,
        )
        .await
        .expect_err("a deleted client's refresh credential must stay invalid");
    assert!(
        matches!(err, QidError::Conflict { .. }),
        "old family rotation must be a revocation conflict, got: {}",
        err.message()
    );
    let ended = repo
        .get_token_family(&old_family.id)
        .await
        .expect("get deleted client's family failed")
        .expect("deletion must keep the family record for revocation history");
    assert!(ended.userinfo_verified_claims.is_none());
    assert!(ended.revoked, "deleted client's family must be revoked");
    assert_eq!(
        ended.current_refresh_hash, "old-rotated",
        "refused rotation must not change the old family"
    );

    // A fresh grant of the same user under the recreated client works.
    let fresh = family("client-delete-refresh-fresh", &replacement, "fresh");
    repo.create_token_family(&fresh)
        .await
        .expect("create fresh family failed");
    repo.update_token_family_refresh_hash(&fresh.id, realm.as_str(), "fresh", "fresh-rotated", 200)
        .await
        .expect("fresh family of the recreated client must rotate");
    assert!(
        !repo
            .get_token_family(&fresh.id)
            .await
            .expect("get fresh family failed")
            .expect("fresh family must exist")
            .revoked,
        "the fresh grant must stay live"
    );

    // An unrelated client in the same realm and the same public id in another
    // realm keep their grants.
    for (family, realm_id, expected_hash) in [
        (&neighbour_family, &realm, "neighbour-rotated"),
        (&across_family, &other_realm, "across-rotated"),
    ] {
        let old_hash = family.current_refresh_hash.as_str();
        repo.update_token_family_refresh_hash(
            &family.id,
            realm_id.as_str(),
            old_hash,
            expected_hash,
            200,
        )
        .await
        .expect("unrelated family must keep rotating after client deletion");
        assert_eq!(
            repo.get_token_family(&family.id)
                .await
                .expect("get unrelated family failed")
                .expect("unrelated family must exist")
                .current_refresh_hash,
            expected_hash
        );
    }
}
/// Deleting a registration ends only its own access tokens. Records stay for audit history, and a recreated
/// public id cannot inherit the old registration's revocation.
pub async fn assert_client_delete_ends_access_tokens<R>(repo: &R)
where
    R: RealmRepository + UserRepository + ClientRepository + TokenRepository,
{
    let realm = RealmId::from("realm-client-delete-access");
    let other_realm = RealmId::from("realm-client-delete-access-other");
    for (owner, id, issuer) in [
        (
            "tenant-client-delete-access",
            &realm,
            "https://client-delete-access.example.com",
        ),
        (
            "tenant-client-delete-access-other",
            &other_realm,
            "https://client-delete-access-other.example.com",
        ),
    ] {
        repo.create_realm(&TenantId::from(owner), id, issuer, None)
            .await
            .expect("create client access delete realm failed");
    }
    for (id, realm_id) in [
        ("client-delete-access-user", realm.as_str()),
        ("client-delete-access-user-other", other_realm.as_str()),
    ] {
        repo.create_user(&User {
            id: id.into(),
            realm_id: realm_id.into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("create access delete user failed");
    }

    let old = sample_cross_realm_client("client-delete-access-old", realm.as_str(), "reused-app");
    let neighbour = sample_cross_realm_client(
        "client-delete-access-neighbour",
        realm.as_str(),
        "other-app",
    );
    let across = sample_cross_realm_client(
        "client-delete-access-across",
        other_realm.as_str(),
        "reused-app",
    );
    for client in [&old, &neighbour, &across] {
        repo.create_client(client)
            .await
            .expect("create client for access delete contract failed");
    }

    fn access_token(jti: &str, client: &Client, user_id: &str) -> AccessToken {
        AccessToken {
            jti: jti.into(),
            family_id: None,
            user_id: user_id.into(),
            client_id: client.client_id.clone(),
            client_registration_id: Some(client.id.clone()),
            realm_id: client.realm_id.clone(),
            scopes: vec!["read".into()],
            audience: Vec::new(),
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            nonce: None,
            sender_constraint: None,
            pairwise_subject: None,
            token_format: TokenFormat::Jwt,
            expires_at: 9_999_999_999,
            revoked: false,
            issued_at: 100,
        }
    }
    async fn revoked<R: TokenRepository>(repo: &R, jti: &str) -> bool {
        repo.get_access_token(jti)
            .await
            .expect("get access token failed")
            .expect("access token must remain stored for audit history")
            .revoked
    }

    let old_token = access_token(
        "client-delete-access-old-token",
        &old,
        "client-delete-access-user",
    );
    let neighbour_token = access_token(
        "client-delete-access-neighbour-token",
        &neighbour,
        "client-delete-access-user",
    );
    let across_token = access_token(
        "client-delete-access-across-token",
        &across,
        "client-delete-access-user-other",
    );
    for token in [&old_token, &neighbour_token, &across_token] {
        repo.create_access_token(token)
            .await
            .expect("create access token failed");
    }
    assert!(
        !revoked(repo, &old_token.jti).await,
        "the old client's access token is live before deletion"
    );

    // Neither a foreign realm nor a missing record ID ends any token.
    repo.delete_client(&other_realm, &old.id)
        .await
        .expect("foreign-realm client delete must be a no-op");
    repo.delete_client(&realm, "missing-client-delete-access")
        .await
        .expect("missing client delete must be a no-op");
    for token in [&old_token, &neighbour_token, &across_token] {
        assert!(
            !revoked(repo, &token.jti).await,
            "a no-op delete must not revoke access tokens"
        );
    }

    repo.delete_client(&realm, &old.id)
        .await
        .expect("delete client registration failed");
    let ended = repo
        .get_access_token(&old_token.jti)
        .await
        .expect("get deleted client's access token failed")
        .expect("deletion must keep the access token record for audit history");
    assert!(
        ended.revoked,
        "deleted client's access token must be revoked"
    );
    assert_eq!(ended.client_id, "reused-app");
    assert_eq!(ended.scopes, vec!["read"]);

    let replacement =
        sample_cross_realm_client("client-delete-access-new", realm.as_str(), "reused-app");
    repo.create_client(&replacement)
        .await
        .expect("recreate client with the same public id failed");
    let fresh = access_token(
        "client-delete-access-fresh-token",
        &replacement,
        "client-delete-access-user",
    );
    repo.create_access_token(&fresh)
        .await
        .expect("create fresh access token failed");
    assert!(
        !revoked(repo, &fresh.jti).await,
        "a fresh access token of the recreated client must stay live"
    );
    for token in [&neighbour_token, &across_token] {
        assert!(
            !revoked(repo, &token.jti).await,
            "an unrelated access token must stay live after client deletion"
        );
    }
}

/// Deleting a registration refuses later fenced access-token creation against
/// it and ends only the tokens bound to its registration id, so recreating
/// the public id cannot inherit the old registration's tokens while new
/// registrations stay live.
pub async fn assert_client_delete_fences_access_tokens<R>(repo: &R)
where
    R: RealmRepository + UserRepository + ClientRepository + TokenRepository,
{
    let realm = RealmId::from("realm-client-delete-access-fence");
    let other_realm = RealmId::from("realm-client-delete-access-fence-other");
    for (owner, id, issuer) in [
        (
            "tenant-client-delete-access-fence",
            &realm,
            "https://client-delete-access-fence.example.com",
        ),
        (
            "tenant-client-delete-access-fence-other",
            &other_realm,
            "https://client-delete-access-fence-other.example.com",
        ),
    ] {
        repo.create_realm(&TenantId::from(owner), id, issuer, None)
            .await
            .expect("create fenced access delete realm failed");
    }
    for (id, realm_id) in [
        ("client-delete-access-fence-user", realm.as_str()),
        (
            "client-delete-access-fence-user-other",
            other_realm.as_str(),
        ),
    ] {
        repo.create_user(&User {
            id: id.into(),
            realm_id: realm_id.into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("create fenced access delete user failed");
    }

    let old = sample_cross_realm_client(
        "client-delete-access-fence-old",
        realm.as_str(),
        "reused-fence-app",
    );
    let neighbour = sample_cross_realm_client(
        "client-delete-access-fence-neighbour",
        realm.as_str(),
        "other-fence-app",
    );
    let across = sample_cross_realm_client(
        "client-delete-access-fence-across",
        other_realm.as_str(),
        "reused-fence-app",
    );
    for client in [&old, &neighbour, &across] {
        repo.create_client(client)
            .await
            .expect("create client for fenced access delete contract failed");
    }

    fn access_token(jti: &str, client: &Client, user_id: &str) -> AccessToken {
        AccessToken {
            jti: jti.into(),
            family_id: None,
            user_id: user_id.into(),
            client_id: client.client_id.clone(),
            client_registration_id: Some(client.id.clone()),
            realm_id: client.realm_id.clone(),
            scopes: vec!["read".into()],
            audience: Vec::new(),
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            nonce: None,
            sender_constraint: None,
            pairwise_subject: None,
            token_format: TokenFormat::Jwt,
            expires_at: 9_999_999_999,
            revoked: false,
            issued_at: 100,
        }
    }
    async fn revoked<R: TokenRepository>(repo: &R, jti: &str) -> bool {
        repo.get_access_token(jti)
            .await
            .expect("get access token failed")
            .expect("access token must remain stored for audit history")
            .revoked
    }

    let old_token = access_token(
        "client-delete-access-fence-old-token",
        &old,
        "client-delete-access-fence-user",
    );
    let neighbour_token = access_token(
        "client-delete-access-fence-neighbour-token",
        &neighbour,
        "client-delete-access-fence-user",
    );
    let across_token = access_token(
        "client-delete-access-fence-across-token",
        &across,
        "client-delete-access-fence-user-other",
    );
    for token in [&old_token, &neighbour_token, &across_token] {
        repo.create_access_token(token)
            .await
            .expect("create fenced access token failed");
    }
    assert!(
        !revoked(repo, &old_token.jti).await,
        "the old client's access token is live before deletion"
    );

    // Neither a foreign realm nor a missing record ID ends any token.
    repo.delete_client(&other_realm, &old.id)
        .await
        .expect("foreign-realm client delete must be a no-op");
    repo.delete_client(&realm, "missing-client-delete-access-fence")
        .await
        .expect("missing client delete must be a no-op");
    for token in [&old_token, &neighbour_token, &across_token] {
        assert!(
            !revoked(repo, &token.jti).await,
            "a no-op delete must not revoke access tokens"
        );
    }

    repo.delete_client(&realm, &old.id)
        .await
        .expect("delete client registration failed");
    // A creation racing the deletion against the removed registration is
    // refused instead of landing under a recycled public client id.
    let stale = access_token(
        "client-delete-access-fence-stale-token",
        &old,
        "client-delete-access-fence-user",
    );
    assert!(matches!(
        repo.create_access_token(&stale).await,
        Err(QidError::Conflict { .. })
    ));
    let ended = repo
        .get_access_token(&old_token.jti)
        .await
        .expect("get deleted client's access token failed")
        .expect("deletion must keep the access token record for audit history");
    assert!(
        ended.revoked,
        "deleted client's access token must be revoked"
    );
    assert_eq!(ended.client_registration_id, Some(old.id));
    assert_eq!(ended.client_id, "reused-fence-app");

    let replacement = sample_cross_realm_client(
        "client-delete-access-fence-new",
        realm.as_str(),
        "reused-fence-app",
    );
    repo.create_client(&replacement)
        .await
        .expect("recreate client with the same public id failed");
    // The removed registration stays refused after the public id is recycled.
    assert!(matches!(
        repo.create_access_token(&stale).await,
        Err(QidError::Conflict { .. })
    ));
    assert_eq!(
        repo.get_client_by_client_id(&realm, "reused-fence-app")
            .await
            .expect("look up replacement client failed")
            .expect("replacement client must exist")
            .id,
        replacement.id,
        "the public client id must now name the replacement registration"
    );

    // A fresh fenced grant of the same user under the recreated client works
    // and survives: only the deleted registration's tokens were ended.
    let fresh = access_token(
        "client-delete-access-fence-fresh-token",
        &replacement,
        "client-delete-access-fence-user",
    );
    repo.create_access_token(&fresh)
        .await
        .expect("create fresh access token failed");
    assert!(
        !revoked(repo, &fresh.jti).await,
        "a fresh access token of the recreated client must stay live"
    );
    // A document identity survives deletion of a same-public-id registration.
    let mut unfenced = access_token(
        "client-delete-access-fence-unfenced-token",
        &replacement,
        "client-delete-access-fence-user",
    );
    unfenced.client_registration_id = None;
    repo.create_access_token(&unfenced)
        .await
        .expect("create unfenced access token failed");
    repo.delete_client(&realm, &replacement.id).await.unwrap();
    assert!(
        !revoked(repo, &unfenced.jti).await,
        "an unfenced access token of the recreated client must stay live"
    );
    for token in [&neighbour_token, &across_token] {
        assert!(
            !revoked(repo, &token.jti).await,
            "an unrelated access token must stay live after client deletion"
        );
    }
}

/// Deleting a registration ends only the pending grants and PAR requests
/// bound to its public client id in its realm. Records stay for audit, and a
/// recreated public id cannot inherit the old registration's used state.
pub async fn assert_client_delete_ends_pending_grants<R>(repo: &R)
where
    R: RealmRepository + UserRepository + ClientRepository + TokenRepository,
{
    let realm = RealmId::from("realm-client-delete-pending");
    let other_realm = RealmId::from("realm-client-delete-pending-other");
    for (owner, id, issuer) in [
        (
            "tenant-client-delete-pending",
            &realm,
            "https://client-delete-pending.example.com",
        ),
        (
            "tenant-client-delete-pending-other",
            &other_realm,
            "https://client-delete-pending-other.example.com",
        ),
    ] {
        repo.create_realm(&TenantId::from(owner), id, issuer, None)
            .await
            .expect("create pending grant delete realm failed");
    }
    for (id, realm_id) in [
        ("client-delete-pending-user", realm.as_str()),
        ("client-delete-pending-user-other", other_realm.as_str()),
    ] {
        repo.create_user(&User {
            id: id.into(),
            realm_id: realm_id.into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("create pending grant delete user failed");
    }

    let old = sample_cross_realm_client(
        "client-delete-pending-old",
        realm.as_str(),
        "reused-pending-app",
    );
    let neighbour = sample_cross_realm_client(
        "client-delete-pending-neighbour",
        realm.as_str(),
        "other-pending-app",
    );
    let across = sample_cross_realm_client(
        "client-delete-pending-across",
        other_realm.as_str(),
        "reused-pending-app",
    );
    for client in [&old, &neighbour, &across] {
        repo.create_client(client)
            .await
            .expect("create client for pending grant delete contract failed");
    }

    fn code(hash: &str, client: &Client, user_id: &str) -> AuthorizationCode {
        AuthorizationCode {
            client_registration_id: Some(client.id.clone()),
            id_token_verified_claims: Some(serde_json::from_str("{}").unwrap()),
            userinfo_verified_claims: Some(serde_json::from_str("{}").unwrap()),
            code_hash: hash.into(),
            client_id: client.client_id.clone(),
            user_id: user_id.into(),
            realm_id: client.realm_id.clone(),
            redirect_uri: "https://app.example.com/callback".into(),
            state: None,
            nonce: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            code_challenge: None,
            code_challenge_method: None,
            scopes: vec!["openid".into()],
            resource: Vec::new(),
            authorization_details: None,
            expires_at: 9_999_999_999,
            used: false,
            created_at: 100,
            session_id: None,
            dpop_jkt: None,
        }
    }
    fn device(hash: &str, client: &Client, user_id: &str) -> DeviceAuthorizationGrant {
        DeviceAuthorizationGrant {
            client_registration_id: Some(client.id.clone()),
            device_code_hash: hash.into(),
            user_code: hash.into(),
            client_id: client.client_id.clone(),
            realm_id: client.realm_id.clone(),
            scopes: vec!["openid".into()],
            resource: Vec::new(),
            audience: Vec::new(),
            user_id: Some(user_id.into()),
            expires_at: 9_999_999_999,
            approved_at: Some(100),
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: 100,
        }
    }
    fn ciba(hash: &str, client: &Client, user_id: &str) -> BackchannelAuthenticationGrant {
        BackchannelAuthenticationGrant {
            client_registration_id: Some(client.id.clone()),
            auth_req_id_hash: hash.into(),
            client_id: client.client_id.clone(),
            realm_id: client.realm_id.clone(),
            login_hint: user_id.into(),
            binding_message: None,
            scopes: vec!["openid".into()],
            resource: Vec::new(),
            audience: Vec::new(),
            user_id: Some(user_id.into()),
            expires_at: 9_999_999_999,
            approved_at: Some(100),
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: 100,
        }
    }
    fn par(uri: &str, client: &Client) -> ParRequest {
        ParRequest {
            client_registration_id: Some(client.id.clone()),
            request_uri: uri.into(),
            client_id: client.client_id.clone(),
            realm_id: client.realm_id.clone(),
            params_json: serde_json::json!({"scope": "openid"}),
            expires_at: 9_999_999_999,
            used: false,
            created_at: 100,
        }
    }

    // Each bundle holds (authorization code, device grant, CIBA grant, PAR).
    let old_grants = (
        code(
            "code-client-delete-pending-old",
            &old,
            "client-delete-pending-user",
        ),
        device(
            "device-client-delete-pending-old",
            &old,
            "client-delete-pending-user",
        ),
        ciba(
            "ciba-client-delete-pending-old",
            &old,
            "client-delete-pending-user",
        ),
        par("urn:qid:par:client-delete-pending-old", &old),
    );
    let neighbour_grants = (
        code(
            "code-client-delete-pending-neighbour",
            &neighbour,
            "client-delete-pending-user",
        ),
        device(
            "device-client-delete-pending-neighbour",
            &neighbour,
            "client-delete-pending-user",
        ),
        ciba(
            "ciba-client-delete-pending-neighbour",
            &neighbour,
            "client-delete-pending-user",
        ),
        par("urn:qid:par:client-delete-pending-neighbour", &neighbour),
    );
    let across_grants = (
        code(
            "code-client-delete-pending-across",
            &across,
            "client-delete-pending-user-other",
        ),
        device(
            "device-client-delete-pending-across",
            &across,
            "client-delete-pending-user-other",
        ),
        ciba(
            "ciba-client-delete-pending-across",
            &across,
            "client-delete-pending-user-other",
        ),
        par("urn:qid:par:client-delete-pending-across", &across),
    );
    for bundle in [&old_grants, &neighbour_grants, &across_grants] {
        repo.create_authorization_code(&bundle.0)
            .await
            .expect("store authorization code failed");
        repo.store_device_authorization_grant(&bundle.1)
            .await
            .expect("store device grant failed");
        repo.store_backchannel_authentication_grant(&bundle.2)
            .await
            .expect("store CIBA grant failed");
        repo.store_par_request(&bundle.3)
            .await
            .expect("store PAR request failed");
    }

    async fn used<R: TokenRepository>(
        repo: &R,
        bundle: &(
            AuthorizationCode,
            DeviceAuthorizationGrant,
            BackchannelAuthenticationGrant,
            ParRequest,
        ),
    ) -> [bool; 4] {
        [
            repo.get_authorization_code(&bundle.0.code_hash)
                .await
                .expect("get authorization code failed")
                .expect("authorization code must remain stored")
                .used,
            repo.get_device_authorization_grant(&bundle.1.device_code_hash)
                .await
                .expect("get device grant failed")
                .expect("device grant must remain stored")
                .consumed,
            repo.get_backchannel_authentication_grant(&bundle.2.auth_req_id_hash)
                .await
                .expect("get CIBA grant failed")
                .expect("CIBA grant must remain stored")
                .consumed,
            repo.get_par_request(&bundle.3.request_uri)
                .await
                .expect("get PAR request failed")
                .expect("PAR request must remain stored")
                .used,
        ]
    }

    for (name, bundle) in [
        ("old", &old_grants),
        ("neighbour", &neighbour_grants),
        ("across", &across_grants),
    ] {
        assert_eq!(
            used(repo, bundle).await,
            [false; 4],
            "{name} pending grants must be live before deletion"
        );
    }

    // A registration under a different realm, or no registration at all,
    // cannot end another client's pending grants.
    repo.delete_client(&other_realm, &old.id)
        .await
        .expect("foreign-realm client delete must be a no-op");
    repo.delete_client(&realm, "missing-client-delete-pending")
        .await
        .expect("missing client delete must be a no-op");
    for (name, bundle) in [
        ("old", &old_grants),
        ("neighbour", &neighbour_grants),
        ("across", &across_grants),
    ] {
        assert_eq!(
            used(repo, bundle).await,
            [false; 4],
            "a no-op delete must not end {name} pending grants"
        );
    }

    repo.delete_client(&realm, &old.id)
        .await
        .expect("delete client registration failed");
    let stale_par = par("urn:qid:par:client-delete-pending-fresh", &old);
    let stale_device = device(
        "device-client-delete-pending-fresh",
        &old,
        "client-delete-pending-user",
    );
    assert!(matches!(
        repo.store_par_request(&stale_par).await,
        Err(QidError::Conflict { .. })
    ));
    assert!(matches!(
        repo.store_device_authorization_grant(&stale_device).await,
        Err(QidError::Conflict { .. })
    ));
    assert_eq!(
        used(repo, &old_grants).await,
        [true; 4],
        "deletion must end the old client's pending grants and PAR"
    );
    // The records themselves, including their bindings and scopes, survive.
    let retained = repo
        .get_authorization_code(&old_grants.0.code_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.realm_id, realm.as_str());
    assert_eq!(retained.client_id, "reused-pending-app");
    assert!(
        retained.id_token_verified_claims.is_none() && retained.userinfo_verified_claims.is_none()
    );
    assert_eq!(retained.scopes, vec!["openid"]);
    let retained = repo
        .get_device_authorization_grant(&old_grants.1.device_code_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.realm_id, realm.as_str());
    assert_eq!(retained.client_id, "reused-pending-app");
    let retained = repo
        .get_backchannel_authentication_grant(&old_grants.2.auth_req_id_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.realm_id, realm.as_str());
    assert_eq!(retained.client_id, "reused-pending-app");
    let retained = repo
        .get_par_request(&old_grants.3.request_uri)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.realm_id, realm.as_str());
    assert_eq!(retained.client_id, "reused-pending-app");

    let replacement = sample_cross_realm_client(
        "client-delete-pending-new",
        realm.as_str(),
        "reused-pending-app",
    );
    repo.create_client(&replacement)
        .await
        .expect("recreate client with the same public id failed");
    assert!(matches!(
        repo.store_par_request(&stale_par).await,
        Err(QidError::Conflict { .. })
    ));
    assert!(matches!(
        repo.store_device_authorization_grant(&stale_device).await,
        Err(QidError::Conflict { .. })
    ));
    let fresh = (
        code(
            "code-client-delete-pending-fresh",
            &replacement,
            "client-delete-pending-user",
        ),
        device(
            "device-client-delete-pending-fresh",
            &replacement,
            "client-delete-pending-user",
        ),
        ciba(
            "ciba-client-delete-pending-fresh",
            &replacement,
            "client-delete-pending-user",
        ),
        par("urn:qid:par:client-delete-pending-fresh", &replacement),
    );
    for bundle in [&fresh] {
        repo.create_authorization_code(&bundle.0)
            .await
            .expect("store fresh authorization code failed");
        repo.store_device_authorization_grant(&bundle.1)
            .await
            .expect("store fresh device grant failed");
        repo.store_backchannel_authentication_grant(&bundle.2)
            .await
            .expect("store fresh CIBA grant failed");
        repo.store_par_request(&bundle.3)
            .await
            .expect("store fresh PAR request failed");
    }
    for (name, bundle) in [
        ("fresh", &fresh),
        ("neighbour", &neighbour_grants),
        ("across", &across_grants),
    ] {
        assert_eq!(
            used(repo, bundle).await,
            [false; 4],
            "{name} pending grants must stay live after deletion"
        );
    }
}
