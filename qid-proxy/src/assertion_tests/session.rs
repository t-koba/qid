use super::super::*;
use super::*;
/// Scoped store path for a file-repository fixture: dropping the returned

#[test]
fn assertion_session_validation_fails_closed() {
    let now = 1_800_000_000;
    let session = session(now);

    validate_assertion_session(&session, "corp", now).unwrap();

    let mut revoked = session.clone();
    revoked.revoked = true;
    assert!(validate_assertion_session(&revoked, "corp", now).is_err());

    let mut idle_expired = session.clone();
    idle_expired.idle_expires_at = now;
    assert!(validate_assertion_session(&idle_expired, "corp", now).is_err());

    let mut absolute_expired = session.clone();
    absolute_expired.absolute_expires_at = now;
    assert!(validate_assertion_session(&absolute_expired, "corp", now).is_err());

    let mut other_realm = session;
    other_realm.realm_id = "other".to_string();
    assert!(validate_assertion_session(&other_realm, "corp", now).is_err());
}

#[tokio::test]
async fn assertion_rejects_cached_session_after_regeneration_and_accepts_replacement()
-> anyhow::Result<()> {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode, header},
    };
    use qid_core::models::PasswordCredential;
    use qid_crypto::{ARGON2ID_ALGORITHM, Argon2idParams, hash_password_with_params};
    use tower::ServiceExt;

    let mut config = qid_core::test_helpers::test_config();
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations =
        vec![qid_core::config::PepRegistrationConfig {
            name: "egress-main".to_string(),
            audience: Some("urn:qid:pep:qpx:test/egress-main".to_string()),
            capabilities: Vec::new(),
            assertion: qid_core::config::ProxyAssertionConfig { ttl_seconds: 300 },
            decision: qid_core::config::PepDecisionConfig::default(),
            auth: qid_core::config::PepRegistrationAuthConfig::default(),
        }];
    // Exercise session regeneration, not the production Argon2 work factor.
    let cost = &mut config.realms[0].authentication.password.argon2id;
    cost.memory_kib = 8;
    cost.time_cost = 1;
    cost.parallelism = 1;
    let cookie_name = config.realms[0].sessions.browser.cookie_name.clone();
    let login_path = config.server.paths.auth_password.replace(":realm", "test");
    let (_temp_dir, path) = test_store()?;
    let repo = Arc::new(qid_storage::FileRepository::new(path.to_str().unwrap()).await?);
    repo.migrate().await?;
    let user = User {
        id: "usr_regeneration".to_string(),
        realm_id: "test".to_string(),
        email: Some("alice@example.com".to_string()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await?;
    repo.store_password_credential(&PasswordCredential {
        user_id: user.id.clone(),
        hash: hash_password_with_params("correct-password", &Argon2idParams::new(8, 1, 1))?,
        algorithm: ARGON2ID_ALGORITHM.to_string(),
    })
    .await?;
    let manager = qid_session::browser::SessionManager::new(repo.clone(), 1, 8);
    let old = manager
        .create("test", &user.id, "pwd", &["pwd".to_string()])
        .await?;
    let state = Arc::new(SharedState::new_with_pep_assertion_signers(
        config,
        repo.clone(),
        Arc::new(qid_crypto::LocalSigner::from_secret(
            "oidc",
            b"test-oidc-key",
        )),
        std::collections::BTreeMap::from([(
            "test".to_string(),
            Arc::new(qid_crypto::LocalSigner::from_secret("pep", b"test-pep-key"))
                as Arc<dyn qid_core::jwt::Signer>,
        )]),
        serde_json::json!({}),
    )?);
    let path = "/custom/test/assertion";
    let router = axum::Router::new()
        .route(
            "/custom/:realm/assertion",
            axum::routing::post(issue_assertion),
        )
        .with_state(state.clone());
    let issue = |body: Value| {
        router.clone().oneshot(
            Request::post(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
    };
    let mixed = issue(
        serde_json::json!({"edge": "egress-main", "session": old.id, "access_token": "other"}),
    )
    .await?;
    assert_eq!(mixed.status(), StatusCode::BAD_REQUEST);
    let for_session = |id: &str| issue(serde_json::json!({"edge": "egress-main", "session": id}));
    let first = for_session(&old.id).await?;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(first.headers()[header::CACHE_CONTROL], "no-store");
    let first: Value = serde_json::from_slice(&to_bytes(first.into_body(), usize::MAX).await?)?;
    assert_eq!(first["expires_at"], old.idle_expires_at);
    let cached = state
        .session_cache_get(&old.id)
        .expect("old session cached");
    let cached_session = decode_cached_session(&cached, qid_core::util::now_seconds())?
        .expect("cached session is active");
    validate_assertion_session(&cached_session, "test", qid_core::util::now_seconds())?;

    // The public login route constructs the cache-aware SessionManager and calls
    // create_with_regeneration; the bare constructor above has no invalidator.
    let response = qid_session::auth_routes(&state.config.server.paths)
        .with_state(state.clone())
        .oneshot(
            Request::post(login_path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{cookie_name}={}", old.id))
                .body(Body::from(
                    serde_json::json!({"email": "alice@example.com", "password": "correct-password"})
                        .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await?)?;
    let replacement_id = body["session"].as_str().expect("replacement session id");
    assert_ne!(replacement_id, old.id);
    assert!(
        repo.get_session(&old.id)
            .await?
            .expect("old session")
            .revoked
    );

    assert_eq!(
        for_session(&old.id).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(state.session_cache_get(&old.id), None);

    let replacement = for_session(replacement_id).await?;
    assert_eq!(replacement.status(), StatusCode::OK);
    let assertion: Value =
        serde_json::from_slice(&to_bytes(replacement.into_body(), usize::MAX).await?)?;
    let claims = state
        .pep_assertion_signer("test")
        .unwrap()
        .decode_with_aud(
            assertion["assertion"].as_str().unwrap(),
            "urn:qid:pep:qpx:test/egress-main",
        )?
        .claims;
    assert_eq!(assertion["expires_at"], claims.exp.unwrap());
    assert_eq!(claims.extra["sid"], replacement_id);
    assert_eq!(claims.sub.as_deref(), Some(user.id.as_str()));
    Ok(())
}

#[test]
fn assertion_extra_claims_use_authoritative_session_auth() {
    let now = 1_800_000_000;
    let user = User {
        id: "usr_01J".to_string(),
        realm_id: "corp".to_string(),
        email: Some("alice@example.com".to_string()),
        email_verified: true,
        display_name: Some("Alice".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    let session = session(now);

    let claims = assertion_extra_claims(
        "corp",
        &user,
        &session,
        AssertionSubjectContext {
            grant_expiry: None,
            groups: vec!["finance".to_string()],
            roles: vec!["admin".to_string()],
            entitlements: vec!["role:admin".to_string(), "app:erp:read".to_string()],
        },
        AssertionDeviceContext {
            id: Some("dev_01J".to_string()),
            posture: vec!["managed".to_string(), "encrypted".to_string()],
            trust_level: "managed".to_string(),
        },
    );

    assert_eq!(claims["sid"], session.id);
    assert_eq!(claims["tid"], "corp");
    assert_eq!(claims["email"], "alice@example.com");
    assert_eq!(claims["email_verified"], true);
    assert_eq!(claims["auth"]["acr"], "phr");
    assert_eq!(claims["auth"]["amr"][0], "pwd");
    assert_eq!(claims["auth"]["amr"][1], "hwk");
    assert_eq!(claims["auth"]["auth_time"], now - 120);
    assert_eq!(claims["cnf"], serde_json::json!({}));
    assert_eq!(claims["device"]["id"], "dev_01J");
    assert_eq!(claims["device"]["posture"][0], "managed");
    assert_eq!(claims["device"]["trust_level"], "managed");
    assert_eq!(claims["policy_tags"][0], "qid-session");
    assert_eq!(claims["groups"][0], "finance");
    assert_eq!(claims["roles"][0], "admin");
    assert_eq!(claims["entitlements"][0], "role:admin");
    assert_eq!(claims["entitlements"][1], "app:erp:read");
}
