use super::*;
use crate::{ClaimMapping, ExternalIdentityClaims, HomeRealmDiscoveryRequest};
use qid_core::tenant::TenantId;
use qid_storage::AnyRepository;
use std::{collections::BTreeMap, path::PathBuf};

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "qid-federation-returning-login-{}",
            ulid::Ulid::new()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn provider() -> InboundIdentityProvider {
    InboundIdentityProvider {
        id: "corp-oidc".to_string(),
        kind: InboundProviderKind::Oidc,
        issuer: "https://login.corp.example".to_string(),
        enabled: true,
        domains: vec!["corp.example".to_string()],
        social_provider: None,
        jit_provisioning: true,
        account_linking: true,
        client_id: None,
        client_secret: None,
        token_url: None,
        userinfo_url: None,
        jwks_uri: None,
        jwks: None,
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: vec![
            ClaimMapping {
                source: "email".to_string(),
                target: "email".to_string(),
                required: true,
            },
            ClaimMapping {
                source: "email_verified".to_string(),
                target: "email_verified".to_string(),
                required: true,
            },
        ],
    }
}

async fn assert_returning_login_reuses_link(repo: &impl Repository) {
    let realm = RealmId::from("federation-returning-login");
    repo.create_realm(
        &TenantId::from("test-tenant"),
        &realm,
        "https://qid.example",
        Some("test realm"),
    )
    .await
    .unwrap();

    let providers = vec![provider()];
    let request = HomeRealmDiscoveryRequest {
        idp_hint: Some("corp-oidc".to_string()),
        ..Default::default()
    };
    let claims = ExternalIdentityClaims {
        issuer: "https://login.corp.example".to_string(),
        subject: "external-alice".to_string(),
        claims: BTreeMap::from([
            (
                "email".to_string(),
                serde_json::Value::String("alice@corp.example".to_string()),
            ),
            ("email_verified".to_string(), serde_json::Value::Bool(true)),
        ]),
    };

    let first_plan = plan_broker_login(
        repo,
        realm.as_str(),
        "corp-oidc",
        &providers,
        &request,
        &claims,
    )
    .await
    .unwrap();
    assert!(first_plan.create_subject);
    assert!(first_plan.linked_subject.is_none());
    let first_user =
        exec_broker_login_plan(repo, realm.as_str(), "corp-oidc", &claims, &first_plan)
            .await
            .unwrap();

    let link_before = repo
        .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", &claims.subject)
        .await
        .unwrap()
        .expect("first login stores the verified identity link");
    assert_eq!(link_before.user_id, first_user);

    let returning_plan = plan_broker_login(
        repo,
        realm.as_str(),
        "corp-oidc",
        &providers,
        &request,
        &claims,
    )
    .await
    .unwrap();
    assert!(!returning_plan.create_subject);
    assert_eq!(
        returning_plan.linked_subject.as_deref(),
        Some(first_user.as_str())
    );
    let returning_user =
        exec_broker_login_plan(repo, realm.as_str(), "corp-oidc", &claims, &returning_plan)
            .await
            .expect("returning login must reuse the existing verified link");

    assert_eq!(returning_user, first_user);
    let link_after = repo
        .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", &claims.subject)
        .await
        .unwrap()
        .expect("verified identity link remains available");
    assert_eq!(link_after, link_before);
    assert_eq!(
        repo.list_ciam_identity_links(&realm, &first_user)
            .await
            .unwrap(),
        vec![link_before],
        "returning login must not add a duplicate link"
    );

    let audit = repo.list_audit_events(Some(&realm), 10).await.unwrap();
    for (action, count) in [
        ("federation.jit_account_created", 1),
        ("federation.jit_account_linked", 1),
        ("federation.ciam_identity_link_stored", 1),
    ] {
        assert_eq!(
            audit.iter().filter(|event| event.action == action).count(),
            count,
            "unexpected {action} audit count"
        );
    }
}

fn test_user(id: &str, realm_id: &str, email: &str) -> User {
    User {
        id: id.to_string(),
        realm_id: realm_id.to_string(),
        email: Some(email.to_string()),
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    }
}

fn external_claims() -> ExternalIdentityClaims {
    ExternalIdentityClaims {
        issuer: "https://login.corp.example".to_string(),
        subject: "external-alice".to_string(),
        claims: BTreeMap::from([
            (
                "email".to_string(),
                serde_json::Value::String("alice@corp.example".to_string()),
            ),
            ("email_verified".to_string(), serde_json::Value::Bool(true)),
        ]),
    }
}

fn login_request() -> HomeRealmDiscoveryRequest {
    HomeRealmDiscoveryRequest {
        idp_hint: Some("corp-oidc".to_string()),
        ..Default::default()
    }
}

async fn assert_unverified_email_blocks_jit(repo: &impl Repository) {
    let realm = RealmId::from("federation-unverified-email");
    repo.create_realm(
        &TenantId::from("test-tenant"),
        &realm,
        "https://qid.example",
        Some("test realm"),
    )
    .await
    .unwrap();
    let providers = vec![provider()];
    let request = login_request();
    let claims = ExternalIdentityClaims {
        issuer: "https://login.corp.example".to_string(),
        subject: "external-alice".to_string(),
        claims: BTreeMap::from([
            (
                "email".to_string(),
                serde_json::Value::String("alice@corp.example".to_string()),
            ),
            ("email_verified".to_string(), serde_json::Value::Bool(false)),
        ]),
    };

    let plan = plan_broker_login(
        repo,
        realm.as_str(),
        "corp-oidc",
        &providers,
        &request,
        &claims,
    )
    .await
    .unwrap();
    assert!(plan.create_subject && plan.route.jit_provisioning);
    let error = exec_broker_login_plan(repo, realm.as_str(), "corp-oidc", &claims, &plan)
        .await
        .expect_err("an unverified email must not create a JIT account");
    assert!(error.message().contains("email_verified"), "{error}");

    assert_no_jit_side_effects(repo, &realm, 0).await;
}

async fn assert_no_jit_side_effects(repo: &impl Repository, realm: &RealmId, users: usize) {
    assert_eq!(repo.list_users(realm).await.unwrap().len(), users);
    assert!(
        repo.get_user_by_email(realm, "alice@corp.example")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.list_audit_events(Some(realm), 10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn unverified_email_blocks_jit_in_file_and_sqlite() {
    let directory = TestDirectory::new();
    let file_path = directory.0.join("file.json");
    let sqlite_path = directory.0.join("sqlite.db");

    let file_repo = AnyRepository::connect(file_path.to_str().unwrap())
        .await
        .unwrap();
    assert_unverified_email_blocks_jit(&file_repo).await;
    match file_repo {
        AnyRepository::File(repo) => repo.flush().await.unwrap(),
        AnyRepository::Sql(_) => unreachable!(),
    }

    let sqlite_url = format!("sqlite:{}", sqlite_path.display());
    let sqlite_repo = AnyRepository::connect(&sqlite_url).await.unwrap();
    assert_unverified_email_blocks_jit(&sqlite_repo).await;
    match sqlite_repo {
        AnyRepository::Sql(repo) => repo.close().await,
        AnyRepository::File(_) => unreachable!(),
    }

    std::fs::remove_dir_all(&directory.0).unwrap();
}

#[tokio::test]
async fn ambiguous_identity_link_aborts_planning_without_jit_side_effects() {
    let directory = TestDirectory::new();
    let path = directory.0.join("ambiguous-links.json");
    let realm = RealmId::from("ambiguous-link-realm");
    let file_repo = match AnyRepository::connect(path.to_str().unwrap())
        .await
        .unwrap()
    {
        AnyRepository::File(repo) => repo,
        AnyRepository::Sql(_) => unreachable!(),
    };
    file_repo
        .create_realm(
            &TenantId::from("test-tenant"),
            &realm,
            "https://qid.example",
            None,
        )
        .await
        .unwrap();
    for (id, email) in [
        ("user-one", "one@corp.example"),
        ("user-two", "two@corp.example"),
    ] {
        file_repo
            .create_user(&test_user(id, realm.as_str(), email))
            .await
            .unwrap();
    }
    let first_link = CiamIdentityLink {
        id: "link-one".to_string(),
        realm_id: realm.0.clone(),
        user_id: "user-one".to_string(),
        provider: "corp-oidc".to_string(),
        external_subject: "external-alice".to_string(),
        external_email: Some("alice@corp.example".to_string()),
        profile_json: serde_json::json!({}),
        linked_at_epoch_seconds: 1_800_000_000,
        verified: true,
    };
    file_repo
        .store_ciam_identity_link(&first_link)
        .await
        .unwrap();
    file_repo.flush().await.unwrap();
    drop(file_repo);

    let mut stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let links = stored["store"]["ciam_identity_links"]
        .as_object_mut()
        .unwrap();
    let mut second_link = links.get("link-one").unwrap().clone();
    second_link["id"] = serde_json::Value::String("link-two".to_string());
    second_link["user_id"] = serde_json::Value::String("user-two".to_string());
    links.insert("link-two".to_string(), second_link);
    std::fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();

    let repo = AnyRepository::connect(path.to_str().unwrap())
        .await
        .unwrap();
    let result = plan_broker_login(
        &repo,
        realm.as_str(),
        "corp-oidc",
        &[provider()],
        &login_request(),
        &external_claims(),
    )
    .await;
    assert!(matches!(
        load_broker_links(&repo, realm.as_str(), "corp-oidc", &external_claims()).await,
        Err(QidError::Conflict { .. })
    ));
    assert!(matches!(result, Err(BrokerLoginPlanError::LinkLookup)));
    assert_no_jit_side_effects(&repo, &realm, 2).await;
    for user_id in ["user-one", "user-two"] {
        assert_eq!(
            repo.list_ciam_identity_links(&realm, user_id)
                .await
                .unwrap()
                .len(),
            1
        );
    }
}

#[tokio::test]
async fn identity_link_repository_failure_aborts_planning_without_jit_side_effects() {
    let directory = TestDirectory::new();
    let path = directory.0.join("lookup-failure.db");
    let url = format!("sqlite:{}", path.display());
    let realm = RealmId::from("lookup-failure-realm");
    let sql_repo = match AnyRepository::connect(&url).await.unwrap() {
        AnyRepository::Sql(repo) => repo,
        AnyRepository::File(_) => unreachable!(),
    };
    sql_repo
        .create_realm(
            &TenantId::from("test-tenant"),
            &realm,
            "https://qid.example",
            None,
        )
        .await
        .unwrap();
    sql_repo
        .create_user(&test_user(
            "existing-user",
            realm.as_str(),
            "existing@corp.example",
        ))
        .await
        .unwrap();
    let lookup_repo = AnyRepository::Sql(sql_repo.clone());
    sql_repo.close().await;

    let result = plan_broker_login(
        &lookup_repo,
        realm.as_str(),
        "corp-oidc",
        &[provider()],
        &login_request(),
        &external_claims(),
    )
    .await;
    assert!(matches!(result, Err(BrokerLoginPlanError::LinkLookup)));
    drop(lookup_repo);

    let repo = AnyRepository::connect(&url).await.unwrap();
    assert_no_jit_side_effects(&repo, &realm, 1).await;
    assert!(
        repo.list_ciam_identity_links(&realm, "existing-user")
            .await
            .unwrap()
            .is_empty()
    );
    match repo {
        AnyRepository::Sql(repo) => repo.close().await,
        AnyRepository::File(_) => unreachable!(),
    }
}

#[tokio::test]
async fn returning_login_reuses_verified_link_in_file_and_sqlite() {
    let directory = TestDirectory::new();
    let file_path = directory.0.join("file.json");
    let sqlite_path = directory.0.join("sqlite.db");

    let file_repo = AnyRepository::connect(file_path.to_str().unwrap())
        .await
        .unwrap();
    assert_returning_login_reuses_link(&file_repo).await;
    match file_repo {
        AnyRepository::File(repo) => repo.flush().await.unwrap(),
        AnyRepository::Sql(_) => unreachable!(),
    }

    let sqlite_url = format!("sqlite:{}", sqlite_path.display());
    let sqlite_repo = AnyRepository::connect(&sqlite_url).await.unwrap();
    assert_returning_login_reuses_link(&sqlite_repo).await;
    match sqlite_repo {
        AnyRepository::Sql(repo) => repo.close().await,
        AnyRepository::File(_) => unreachable!(),
    }

    std::fs::remove_dir_all(&directory.0).unwrap();
}
