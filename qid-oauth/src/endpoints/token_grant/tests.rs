include!("../token_grant_rotation_tests.rs");
include!("../token_grant_auth_code_tests.rs");
include!("../token_grant_service_account_tests.rs");
include!("../token_grant_registration_tests.rs");
use std::collections::HashMap;
use std::sync::Arc;

use qid_core::{
    error::{QidError, QidResult},
    models::{
        AuthorizationCode, BackchannelAuthenticationGrant, Client, ClientType,
        DeviceAuthorizationGrant, ParRequest, ServiceAccount, Session, TokenFamily, User,
    },
    state::SharedState,
    tenant::{RealmId, TenantId},
    test_helpers, util,
};
use qid_crypto::{Audience, JwtClaims, LocalSigner};
use qid_storage::FileRepository;
use qid_storage::prelude::*;

use super::{
    TokenIssueClaims, TokenRequest, TokenResponse, authorization_code_grant,
    client_credentials_grant, issue_token_pair, refresh_token_grant,
};

async fn state_with_config(
    config: qid_core::config::QidConfig,
) -> (Arc<SharedState<FileRepository>>, Arc<FileRepository>) {
    let tmp = std::env::temp_dir().join(format!("qid_oauth_unit_{}.json", ulid::Ulid::new()));
    let path = tmp.to_str().unwrap().to_string();
    let repo = Arc::new(FileRepository::new(&path).await.unwrap());
    repo.migrate().await.unwrap();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state =
        Arc::new(SharedState::new(config, repo.clone(), signer, serde_json::json!({})).unwrap());
    (state, repo)
}

async fn create_test_realm(repo: &FileRepository, realm: &str, issuer: &str) {
    qid_storage::RealmRepository::create_realm(
        repo,
        &TenantId::from("tenant-1"),
        &RealmId::from(realm),
        issuer,
        None,
    )
    .await
    .unwrap();
}

async fn setup_state() -> (Arc<SharedState<FileRepository>>, Arc<FileRepository>) {
    let (state, repo) = state_with_config(test_helpers::test_config()).await;
    create_test_realm(&repo, "test", "https://id.example.com").await;
    (state, repo)
}

fn refresh_test_client(
    id: &str,
    client_id: &str,
    client_type: ClientType,
    auth_method: &str,
) -> Client {
    Client {
        id: id.to_string(),
        realm_id: "test".to_string(),
        client_id: client_id.to_string(),
        client_type,
        token_endpoint_auth_method: auth_method.to_string(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: serde_json::json!({ "keys": [] }),
        redirect_uris: Vec::new(),
        grant_types: vec!["refresh_token".to_string()],
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    }
}

async fn signed_refresh(
    state: &std::sync::Arc<SharedState<FileRepository>>,
    family: &TokenFamily,
    jti: &str,
) -> String {
    let now = util::now_seconds();
    let mut extra = HashMap::new();
    extra.insert(
        "family_id".to_string(),
        serde_json::Value::String(family.id.clone()),
    );
    let claims = JwtClaims {
        iss: Some("https://id.example.com".to_string()),
        sub: Some(family.user_id.clone()),
        aud: Some(Audience::single(family.client_id.clone())),
        exp: Some((now + 3600) as usize),
        nbf: Some(now as usize),
        iat: Some(now as usize),
        jti: Some(jti.to_string()),
        extra,
    };
    state.signer.sign(&claims).unwrap()
}

fn refresh_test_user(id: &str) -> User {
    User {
        id: id.to_string(),
        realm_id: "test".to_string(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    }
}

fn refresh_test_family(
    id: &str,
    user_id: &str,
    client: &Client,
    refresh_jti: &str,
    scopes: &[&str],
    issued_at: u64,
    deadline: Option<u64>,
) -> TokenFamily {
    let client_id = &client.client_id;
    TokenFamily {
        client_registration_id: Some(client.id.clone()),
        userinfo_verified_claims: None,
        id: id.to_string(),
        user_id: user_id.to_string(),
        client_id: client_id.to_string(),
        realm_id: "test".to_string(),
        current_refresh_hash: util::sha256_base64url(refresh_jti),
        scopes: scopes.iter().map(ToString::to_string).collect(),
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        audience: vec![client_id.to_string()],
        resource: Vec::new(),
        authorization_details: None,
        sender_constraint: None,
        issued_at,
        refresh_expires_at: deadline,
        session_id: None,
        pairwise_subject: None,
        revoked: false,
    }
}

async fn seed_linked_session(
    repo: &std::sync::Arc<FileRepository>,
    tag: &str,
    user_id: &str,
    absolute: u64,
) {
    let now = util::now_seconds();
    repo.create_session(&Session {
        id: format!("{tag}-session"),
        realm_id: "test".to_string(),
        user_id: user_id.to_string(),
        auth_time: now,
        acr: None,
        amr: Vec::new(),
        idle_expires_at: absolute,
        absolute_expires_at: absolute,
        revoked: false,
        created_at: now,
        cnf: None,
    })
    .await
    .unwrap();
}

async fn get_family(repo: &std::sync::Arc<FileRepository>, id: &str) -> TokenFamily {
    repo.get_token_family(id).await.unwrap().unwrap()
}

async fn family_hash(repo: &std::sync::Arc<FileRepository>, id: &str) -> String {
    get_family(repo, id).await.current_refresh_hash
}

async fn setup_refresh_case(
    tag: &str,
    issued_at: u64,
    deadline: Option<u64>,
    session_absolute: Option<u64>,
) -> (
    std::sync::Arc<SharedState<FileRepository>>,
    std::sync::Arc<FileRepository>,
    Client,
    TokenFamily,
    String,
) {
    let (state, repo) = setup_state().await;
    let client_id = format!("{tag}-client");
    let client = refresh_test_client(&format!("{tag}-id"), &client_id, ClientType::Public, "none");
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user(&format!("{tag}-user"));
    repo.create_user(&user).await.unwrap();
    let session_id = if let Some(absolute) = session_absolute {
        seed_linked_session(&repo, tag, &user.id, absolute).await;
        Some(format!("{tag}-session"))
    } else {
        None
    };
    let mut family = refresh_test_family(
        &format!("{tag}-family"),
        &user.id,
        &client,
        &format!("{tag}-jti-1"),
        &["api"],
        issued_at,
        deadline,
    );
    family.session_id = session_id;
    repo.create_token_family(&family).await.unwrap();
    let token = signed_refresh(&state, &family, &format!("{tag}-jti-1")).await;
    (state, repo, client, family, token)
}

async fn grant_refresh(
    state: &std::sync::Arc<SharedState<FileRepository>>,
    token: String,
    client: &Client,
    scope: Option<String>,
    cnf: Option<&serde_json::Value>,
) -> QidResult<TokenResponse> {
    refresh_token_grant(state, &refresh_req(token, scope), client, cnf).await
}

#[tokio::test]
async fn pair_response_reports_only_remaining_access_lifetime() {
    let (state, repo) = setup_state().await;
    let client = refresh_test_client("registration", "client", ClientType::Public, "none");
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("timing-user");
    repo.create_user(&user).await.unwrap();
    let pair = issue_token_pair(
        &state,
        "https://id.example.com",
        &user,
        "client",
        "test",
        "registration",
        &[],
        TokenIssueClaims::default(),
        None,
        None,
    )
    .await
    .unwrap();
    let stored = state
        .repo
        .get_access_token(&pair.access_jti)
        .await
        .unwrap()
        .unwrap();
    let expiry = stored.expires_at;
    let later = stored.issued_at + 7;
    assert!(later < expiry);
    for now in [later, expiry, expiry + 1] {
        let response = TokenResponse::from_pair(pair.clone(), None, None, &[], now);
        assert_eq!(response.expires_in, expiry.saturating_sub(now));
        let claims = state
            .signer
            .decode_signature_only(&response.access_token)
            .unwrap()
            .claims;
        assert_eq!(claims.exp, Some(expiry as usize));
    }
}

async fn assert_access_lifetime(
    state: &SharedState<FileRepository>,
    response: &TokenResponse,
) -> u64 {
    let claims = state
        .signer
        .decode_signature_only(&response.access_token)
        .unwrap()
        .claims;
    let stored = state
        .repo
        .get_access_token(claims.jti.as_deref().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claims.iat, Some(stored.issued_at as usize));
    assert_eq!(claims.exp, Some(stored.expires_at as usize));
    assert!(response.expires_in <= stored.expires_at.saturating_sub(stored.issued_at));
    assert!(response.expires_in >= stored.expires_at.saturating_sub(util::now_seconds()));
    if let Some(refresh) = &response.refresh_token {
        let refresh = state.signer.decode_signature_only(refresh).unwrap().claims;
        assert_eq!(refresh.iat, claims.iat);
    }
    stored.expires_at
}

fn decode_exp(state: &std::sync::Arc<SharedState<FileRepository>>, token: &str) -> usize {
    state
        .signer
        .decode_signature_only(token)
        .unwrap()
        .claims
        .exp
        .unwrap()
}

fn refresh_req(token: String, scope: Option<String>) -> TokenRequest {
    TokenRequest {
        grant_type: "refresh_token".to_string(),
        refresh_token: Some(token),
        scope,
        ..Default::default()
    }
}

#[tokio::test]
async fn concurrent_authorization_code_use_detected() {
    let (_state, repo) = setup_state().await;
    let code_hash = "concurrent-double-spend-hash";
    let now = util::now_seconds();
    let client = refresh_test_client("client-id-record", "client-id", ClientType::Public, "none");
    repo.create_client(&client).await.unwrap();
    let auth_code = AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: code_hash.to_string(),
        client_id: "client-id".to_string(),
        user_id: "user-id".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: None,
        code_challenge_method: None,
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 3600,
        used: false,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    };
    repo.create_authorization_code(&auth_code).await.unwrap();

    let r1 = repo.mark_authorization_code_used(&auth_code);
    let r2 = repo.mark_authorization_code_used(&auth_code);
    let (r1, r2) = tokio::join!(r1, r2);

    assert!(r1.is_ok() || r2.is_ok(), "at least one call must succeed");
    assert!(
        r1.is_err() || r2.is_err(),
        "at least one call must be rejected"
    );
    if let Err(e) = &r1 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
    if let Err(e) = &r2 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
}

#[tokio::test]
async fn concurrent_par_request_use_detected() {
    let (_state, repo) = setup_state().await;
    let request_uri = "urn:ietf:params:oauth:request_uri:concurrent-par";
    let now = util::now_seconds();
    let client = refresh_test_client(
        "par-client-record",
        "par-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let par = ParRequest {
        client_registration_id: Some(client.id.clone()),
        request_uri: request_uri.to_string(),
        client_id: "par-client".to_string(),
        realm_id: "test".to_string(),
        params_json: serde_json::json!({ "client_id": "par-client" }),
        expires_at: now + 3600,
        used: false,
        created_at: now,
    };
    repo.store_par_request(&par).await.unwrap();

    let r1 = repo.mark_par_request_used(request_uri);
    let r2 = repo.mark_par_request_used(request_uri);
    let (r1, r2) = tokio::join!(r1, r2);

    assert!(r1.is_ok() || r2.is_ok(), "at least one call must succeed");
    assert!(
        r1.is_err() || r2.is_err(),
        "at least one call must be rejected"
    );
    if let Err(e) = &r1 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
    if let Err(e) = &r2 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
}

#[tokio::test]
async fn concurrent_device_code_consumption_detected() {
    let (_state, repo) = setup_state().await;
    let device_code_hash = "concurrent-device-code-hash";
    let now = util::now_seconds();
    let client = refresh_test_client(
        "device-client-record",
        "device-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let grant = DeviceAuthorizationGrant {
        client_registration_id: Some(client.id.clone()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: device_code_hash.to_string(),
        user_code: "CONCURRENT".to_string(),
        client_id: "device-client".to_string(),
        realm_id: "test".to_string(),
        scopes: vec!["openid".to_string()],
        user_id: None,
        expires_at: now + 3600,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: now,
    };
    repo.store_device_authorization_grant(&grant).await.unwrap();

    let r1 = repo.consume_device_authorization_grant(device_code_hash);
    let r2 = repo.consume_device_authorization_grant(device_code_hash);
    let (r1, r2) = tokio::join!(r1, r2);

    assert!(r1.is_ok() || r2.is_ok(), "at least one call must succeed");
    assert!(
        r1.is_err() || r2.is_err(),
        "at least one call must be rejected"
    );
    if let Err(e) = &r1 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
    if let Err(e) = &r2 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
}

#[tokio::test]
async fn refresh_reuse_triggers_family_revocation() {
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();

    let client = refresh_test_client(
        "reuse-client-id",
        "reuse-client",
        ClientType::Confidential,
        "client_secret_basic",
    );
    repo.create_client(&client).await.unwrap();

    let mut user = refresh_test_user("refresh-reuse-user");
    user.display_name = Some("test-user".to_string());
    repo.create_user(&user).await.unwrap();

    let family = refresh_test_family(
        "reuse-test-family",
        &user.id.clone(),
        &client,
        "original-jti",
        &["api"],
        now,
        Some(now + 86_400),
    );
    repo.create_token_family(&family).await.unwrap();

    let bad_refresh = signed_refresh(&state, &family, "reused-jti").await;

    let result = grant_refresh(&state, bad_refresh, &client, None, None).await;
    assert!(result.is_err(), "reuse should be rejected");

    let updated = get_family(&repo, &family.id).await;
    assert!(
        updated.revoked,
        "token family must be revoked after reuse detection"
    );
}

#[tokio::test]
async fn dpop_bound_public_refresh_requires_same_key_proof() {
    // RFC 9449 section 5 + RFC 9700 BCP 240: public DPoP-bound refresh
    // must prove the same key; confidential refresh stays bound via
    // client authentication.
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();

    let public_client =
        refresh_test_client("dpop-public-id", "dpop-public", ClientType::Public, "none");
    repo.create_client(&public_client).await.unwrap();

    let confidential_client = refresh_test_client(
        "dpop-conf-id",
        "dpop-conf",
        ClientType::Confidential,
        "client_secret_basic",
    );
    repo.create_client(&confidential_client).await.unwrap();

    let mut user = refresh_test_user("dpop-refresh-user");
    user.display_name = Some("dpop-user".to_string());
    repo.create_user(&user).await.unwrap();

    // Public DPoP-bound family.
    let bound_jkt = "test-jkt-public-key-a";
    let mut family = refresh_test_family(
        "dpop-public-family",
        &user.id.clone(),
        &public_client,
        "dpop-good-jti",
        &["api"],
        now,
        Some(now + 86_400),
    );
    family.sender_constraint = Some(serde_json::json!({ "jkt": bound_jkt }));
    repo.create_token_family(&family).await.unwrap();

    // No DPoP proof must fail closed.
    let token = signed_refresh(&state, &family, "dpop-good-jti").await;
    let err = grant_refresh(&state, token, &public_client, None, None)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("DPoP binding required"),
        "no-proof refresh must fail closed, got {err:?}"
    );

    // Wrong-key proof must fail closed.
    let wrong = serde_json::json!({ "jkt": "different-key" });
    let token = signed_refresh(&state, &family, "dpop-good-jti").await;
    let err = grant_refresh(&state, token, &public_client, None, Some(&wrong))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("DPoP binding required"),
        "wrong-key refresh must fail closed, got {err:?}"
    );

    // Same-key proof must succeed and rotate.
    let same = serde_json::json!({ "jkt": bound_jkt });
    let token = signed_refresh(&state, &family, "dpop-good-jti").await;
    let ok = grant_refresh(&state, token, &public_client, None, Some(&same)).await;
    assert!(ok.is_ok(), "same-key refresh must succeed: {ok:?}");

    // Confidential DPoP-bound family without fresh proof still succeeds
    // (bound via client authentication, per RFC 9449 section 5).
    let conf_binding = serde_json::json!({ "jkt": "test-jkt-confidential-key" });
    let mut conf_family = refresh_test_family(
        "dpop-conf-family",
        &user.id.clone(),
        &confidential_client,
        "dpop-conf-jti",
        &["api"],
        now,
        Some(now + 86_400),
    );
    conf_family.sender_constraint = Some(conf_binding.clone());
    repo.create_token_family(&conf_family).await.unwrap();
    let token = signed_refresh(&state, &conf_family, "dpop-conf-jti").await;
    let ok = grant_refresh(&state, token, &confidential_client, None, None).await;
    assert!(ok.is_ok(), "confidential refresh must succeed: {ok:?}");
    assert_eq!(
        get_family(&repo, &conf_family.id).await.sender_constraint,
        Some(conf_binding),
        "successful confidential refresh must retain the family's DPoP binding"
    );
}

#[tokio::test]
async fn refresh_preserves_original_scope_ceiling_file() {
    // File-repository counterpart to the SQL HTTP fixture: omitted scope
    // means the original grant, explicit scope must be a subset, failures
    // do not consume the refresh token, and the family ceiling survives
    // narrowing. Legacy families without scope state fail closed.
    let (state, repo) = setup_state().await;
    let client = refresh_test_client(
        "scope-file-id",
        "scope-file-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("scope-file-user");
    repo.create_user(&user).await.unwrap();

    let now = util::now_seconds();
    let family = refresh_test_family(
        "scope-file-family",
        &user.id.clone(),
        &client,
        "scope-file-jti-1",
        &["read", "profile"],
        now,
        Some(now + 86_400),
    );
    repo.create_token_family(&family).await.unwrap();

    let token_1 = signed_refresh(&state, &family, "scope-file-jti-1").await;
    let first = grant_refresh(&state, token_1, &client, None, None)
        .await
        .unwrap();
    assert_eq!(first.scope.as_deref(), Some("read profile"));
    let token_2 = first.refresh_token.clone().unwrap();

    let narrowed = grant_refresh(&state, token_2, &client, Some("read".to_string()), None)
        .await
        .unwrap();
    assert_eq!(narrowed.scope.as_deref(), Some("read"));
    let token_3 = narrowed.refresh_token.clone().unwrap();

    let restored = grant_refresh(&state, token_3, &client, None, None)
        .await
        .unwrap();
    assert_eq!(restored.scope.as_deref(), Some("read profile"));
    let token_4 = restored.refresh_token.clone().unwrap();

    let before = family_hash(&repo, &family.id).await;
    let err = grant_refresh(
        &state,
        token_4.clone(),
        &client,
        Some("write".to_string()),
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, QidError::BadRequest { .. }),
        "exceeding scope must be invalid_scope, got {err:?}"
    );
    let after = family_hash(&repo, &family.id).await;
    assert_eq!(before, after, "failed scope check must not consume refresh");
    let retry = grant_refresh(&state, token_4, &client, None, None)
        .await
        .unwrap();
    assert_eq!(retry.scope.as_deref(), Some("read profile"));

    let legacy = refresh_test_family(
        "scope-legacy-family",
        &user.id.clone(),
        &client,
        "scope-legacy-jti",
        &[],
        now,
        None,
    );
    repo.create_token_family(&legacy).await.unwrap();
    let legacy_token = signed_refresh(&state, &legacy, "scope-legacy-jti").await;
    let err = grant_refresh(&state, legacy_token, &client, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "legacy family without scope ceiling must fail closed, got {err:?}"
    );
}

#[tokio::test]
async fn refresh_preserves_original_authentication_context_file() {
    // File-repository counterpart: original auth_time/acr/amr survive
    // refresh with advancing issuance; unknown context stays omitted.
    let (state, repo) = setup_state().await;
    let client = refresh_test_client(
        "auth-file-id",
        "auth-file-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("auth-file-user");
    repo.create_user(&user).await.unwrap();

    let now = util::now_seconds();
    let original_auth_time = now - 3600;
    let mut family = refresh_test_family(
        "auth-file-family",
        &user.id.clone(),
        &client,
        "auth-file-jti-1",
        &["openid"],
        now - 3600,
        Some(now + 86_400),
    );
    family.auth_time = Some(original_auth_time);
    family.acr = Some("urn:qid:acr:password".to_string());
    family.amr = vec!["pwd".to_string()];
    repo.create_token_family(&family).await.unwrap();

    let token_1 = signed_refresh(&state, &family, "auth-file-jti-1").await;
    let refreshed = grant_refresh(&state, token_1, &client, None, None)
        .await
        .unwrap();
    let access = refreshed.access_token.clone();
    let claims = state.signer.decode_signature_only(&access).unwrap().claims;
    assert_eq!(
        claims.extra["auth_time"],
        serde_json::json!(original_auth_time)
    );
    assert_eq!(
        claims.extra["acr"],
        serde_json::json!("urn:qid:acr:password")
    );
    assert_eq!(claims.extra["amr"], serde_json::json!(["pwd"]));
    assert!(u64::try_from(claims.iat.unwrap()).unwrap() >= now);
    let stored = repo
        .get_access_token(&claims.jti.clone().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.auth_time, Some(original_auth_time));
    assert_eq!(stored.acr.as_deref(), Some("urn:qid:acr:password"));
    assert_eq!(stored.amr, vec!["pwd".to_string()]);

    let legacy = refresh_test_family(
        "auth-legacy-family",
        &user.id.clone(),
        &client,
        "auth-legacy-jti",
        &["openid"],
        now,
        None,
    );
    repo.create_token_family(&legacy).await.unwrap();
    let legacy_token = signed_refresh(&state, &legacy, "auth-legacy-jti").await;
    let legacy_refreshed = grant_refresh(&state, legacy_token, &client, None, None)
        .await
        .unwrap();
    let legacy_claims = state
        .signer
        .decode_signature_only(&legacy_refreshed.access_token)
        .unwrap()
        .claims;
    assert!(!legacy_claims.extra.contains_key("auth_time"));
    assert!(!legacy_claims.extra.contains_key("acr"));
    assert!(!legacy_claims.extra.contains_key("amr"));
}

#[tokio::test]
async fn refresh_rejects_foreign_authenticated_caller_without_consuming() {
    // RFC 6749 section 6: only the owning client may redeem its family.
    // A foreign caller must fail before mutation so the owner's token
    // stays usable.
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();
    let owner = refresh_test_client("owner-id", "owner-client", ClientType::Public, "none");
    let foreign = refresh_test_client("foreign-id", "foreign-client", ClientType::Public, "none");
    repo.create_client(&owner).await.unwrap();
    repo.create_client(&foreign).await.unwrap();
    let user = refresh_test_user("owner-user");
    repo.create_user(&user).await.unwrap();
    let family = refresh_test_family(
        "owner-family",
        &user.id.clone(),
        &owner,
        "owner-jti-1",
        &["openid"],
        now,
        Some(now + 86_400),
    );
    repo.create_token_family(&family).await.unwrap();

    let stolen = signed_refresh(&state, &family, "owner-jti-1").await;
    let before = family_hash(&repo, &family.id).await;
    let err = grant_refresh(&state, stolen.clone(), &foreign, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "foreign caller must be rejected, got {err:?}"
    );
    let after = family_hash(&repo, &family.id).await;
    assert_eq!(before, after, "foreign attempt must not consume refresh");
    let ok = grant_refresh(&state, stolen, &owner, None, None).await;
    assert!(ok.is_ok(), "owner must still succeed: {ok:?}");
}

#[tokio::test]
async fn non_first_realm_client_credentials() {
    let mut config = test_helpers::test_config();
    config.realms[0].issuer = "https://id.example.com/realms/test".to_string();
    let mut realm_b = config.realms[0].clone();
    realm_b.id = "realm-b".to_string();
    realm_b.issuer = "https://id.example.com/realms/realm-b".to_string();
    realm_b.protocols.oauth.tokens.access_token_ttl_seconds = 123;
    config.realms.push(realm_b);

    let (state, repo) = state_with_config(config).await;
    create_test_realm(&repo, "test", "https://id.example.com").await;
    create_test_realm(&repo, "realm-b", "https://id.example.com/realms/realm-b").await;

    let mut client = refresh_test_client(
        "realm-b-client-id",
        "client-in-realm-b",
        ClientType::Confidential,
        "client_secret_basic",
    );
    client.realm_id = "realm-b".to_string();
    client.grant_types = vec!["client_credentials".to_string()];
    repo.create_client(&client).await.unwrap();

    let req = TokenRequest {
        grant_type: "client_credentials".to_string(),
        client_id: Some("client-in-realm-b".to_string()),
        scope: Some("api".to_string()),
        ..Default::default()
    };

    let resolved = crate::endpoints::find_client_across_realms(&state, "client-in-realm-b")
        .await
        .expect("the client of the other realm must resolve");
    let result = client_credentials_grant(&state, &req, &resolved, None).await;
    assert!(
        result.is_ok(),
        "client_credentials_grant should succeed: {:?}",
        result
    );

    let resp = result.unwrap();
    let token_data = state
        .signer
        .decode_signature_only(&resp.access_token)
        .unwrap();
    assert_eq!(
        token_data.claims.iss.as_deref(),
        Some("https://id.example.com/realms/realm-b"),
        "token issuer should be realm-b, not the first realm"
    );
    assert_eq!(
        assert_access_lifetime(&state, &resp).await,
        token_data.claims.iat.unwrap() as u64 + 123
    );
}

#[tokio::test]
async fn concurrent_ciba_grant_consumption_detected() {
    let (_state, repo) = setup_state().await;
    let auth_req_id_hash = "concurrent-ciba-hash";
    let now = util::now_seconds();
    let client = refresh_test_client(
        "ciba-client-record",
        "ciba-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let grant = BackchannelAuthenticationGrant {
        client_registration_id: Some(client.id.clone()),
        resource: Vec::new(),
        audience: Vec::new(),
        auth_req_id_hash: auth_req_id_hash.to_string(),
        client_id: "ciba-client".to_string(),
        realm_id: "test".to_string(),
        login_hint: "user@example.com".to_string(),
        binding_message: None,
        scopes: vec!["openid".to_string()],
        user_id: None,
        expires_at: now + 3600,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: now,
    };
    repo.store_backchannel_authentication_grant(&grant)
        .await
        .unwrap();

    let r1 = repo.consume_backchannel_authentication_grant(auth_req_id_hash);
    let r2 = repo.consume_backchannel_authentication_grant(auth_req_id_hash);
    let (r1, r2) = tokio::join!(r1, r2);

    assert!(r1.is_ok() || r2.is_ok(), "at least one call must succeed");
    assert!(
        r1.is_err() || r2.is_err(),
        "at least one call must be rejected"
    );
    if let Err(e) = &r1 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
    if let Err(e) = &r2 {
        assert!(
            matches!(e, QidError::Conflict { .. }),
            "failure must be Conflict, got {e:?}"
        );
    }
}

#[tokio::test]
async fn concurrent_session_creation_detected() {
    let (_state, repo) = setup_state().await;
    let now = util::now_seconds();
    let session = qid_core::models::Session {
        id: "concurrent-session-id".to_string(),
        realm_id: "test".to_string(),
        user_id: "user-id".to_string(),
        auth_time: now,
        acr: None,
        amr: Vec::new(),
        absolute_expires_at: now + 3600,
        idle_expires_at: now + 900,
        revoked: false,
        created_at: now,
        cnf: None,
    };
    repo.create_session(&session).await.unwrap();

    let r1 = repo.create_session(&session);
    let r2 = repo.create_session(&session);
    let (r1, r2) = tokio::join!(r1, r2);

    assert!(
        r1.is_err() || r2.is_err(),
        "duplicate session creation must be rejected"
    );
}

#[tokio::test]
async fn refresh_rotation_never_extends_past_initial_deadline() {
    // RFC 10017 section 6.3.2.3: rotation must not extend past the
    // initial expiration. Issued 1000s ago under a 3600s lifetime while
    // the realm TTL is 86400s: both replacements still end at the
    // original deadline.
    let now = util::now_seconds();
    let deadline = now + 2600;
    let (state, _, client, _, token_1) =
        setup_refresh_case("deadline", now - 1000, Some(deadline), None).await;
    let before_refresh = util::now_seconds();
    let rotated = grant_refresh(&state, token_1, &client, None, None)
        .await
        .unwrap();
    let after_refresh = util::now_seconds();
    let refresh_token = rotated.refresh_token.as_ref().unwrap();
    assert_eq!(decode_exp(&state, refresh_token), deadline as usize);
    assert_eq!(assert_access_lifetime(&state, &rotated).await, deadline);
    assert!(
        before_refresh <= after_refresh && after_refresh < deadline,
        "refresh must complete within the measured validity interval"
    );
    assert!(rotated.expires_in >= deadline - after_refresh);
    assert!(rotated.expires_in <= deadline - before_refresh);
}

#[tokio::test]
async fn refresh_rejects_expired_family_without_rotating() {
    // At the deadline redemption fails without creating tokens or
    // rotating the hash, and expiry alone revokes nothing.
    let now = util::now_seconds();
    let (state, repo, client, family, token) =
        setup_refresh_case("expired", now - 90000, Some(now - 10), None).await;
    let before = family.current_refresh_hash.clone();
    let err = grant_refresh(&state, token, &client, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "expired family must be rejected, got {err:?}"
    );
    let after = get_family(&repo, &family.id).await;
    assert_eq!(
        after.current_refresh_hash, before,
        "expired redemption must not rotate"
    );
    assert!(!after.revoked, "expiry alone revokes nothing");
}

#[tokio::test]
async fn refresh_follows_linked_session_lifetime() {
    // A live linked session rotates normally; expired or idle ones fail
    // closed without rotating.
    let now = util::now_seconds();
    let (state, repo, client, family, token) =
        setup_refresh_case("live", now, Some(now + 86_400), Some(now + 3600)).await;
    grant_refresh(&state, token, &client, None, None)
        .await
        .unwrap();
    let rotated = family_hash(&repo, &family.id).await;
    assert_ne!(rotated, family.current_refresh_hash);

    let (state, repo, client, family, token) =
        setup_refresh_case("spent", now, Some(now + 86_400), Some(now - 10)).await;
    let before = family.current_refresh_hash.clone();
    let err = grant_refresh(&state, token, &client, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "expired session must end refresh, got {err:?}"
    );
    assert_eq!(
        family_hash(&repo, &family.id).await,
        before,
        "dead session must not rotate"
    );

    let (state, repo, client, family, token) =
        setup_refresh_case("idle", now, Some(now + 86_400), Some(now + 3600)).await;
    repo.update_session_idle_expiry("idle-session", now - 10, None)
        .await
        .unwrap();
    let before = family.current_refresh_hash.clone();
    let err = grant_refresh(&state, token, &client, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "idle session must end refresh"
    );
    assert_eq!(
        family_hash(&repo, &family.id).await,
        before,
        "idle session must not rotate"
    );
}

#[tokio::test]
async fn refresh_dies_with_revoked_session_but_spares_other_family() {
    // Logout ends the refresh lineage: revoking S1 (the same
    // revoke_session call the logout path makes) rejects its refresh
    // without rotating, while a distinct S2 family still rotates.
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();
    let client = refresh_test_client("s2-id", "s2-client", ClientType::Public, "none");
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("s2-user");
    repo.create_user(&user).await.unwrap();
    seed_linked_session(&repo, "s1", &user.id, now + 3600).await;
    seed_linked_session(&repo, "s2", &user.id, now + 3600).await;
    let mut first = refresh_test_family(
        "s1-family",
        &user.id,
        &client,
        "s1-jti",
        &["api"],
        now,
        Some(now + 86_400),
    );
    first.session_id = Some("s1-session".to_string());
    repo.create_token_family(&first).await.unwrap();
    let mut second = refresh_test_family(
        "s2-family",
        &user.id,
        &client,
        "s2-jti",
        &["api"],
        now,
        Some(now + 86_400),
    );
    second.session_id = Some("s2-session".to_string());
    repo.create_token_family(&second).await.unwrap();
    let token_1 = signed_refresh(&state, &first, "s1-jti").await;
    let token_2 = signed_refresh(&state, &second, "s2-jti").await;

    repo.revoke_session("s1-session", None).await.unwrap();
    let err = grant_refresh(&state, token_1, &client, None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "revoked session must end refresh, got {err:?}"
    );
    assert_eq!(
        family_hash(&repo, &first.id).await,
        first.current_refresh_hash,
        "dead session must not rotate"
    );
    grant_refresh(&state, token_2, &client, None, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn authorization_code_carries_session_into_family() {
    // Provenance: a code issued to a browser session links the minted
    // family, so logout reaches it.
    let (state, repo) = setup_state().await;
    let now = util::now_seconds();
    let client = refresh_test_client(
        "code-sess-id",
        "code-sess-client",
        ClientType::Public,
        "none",
    );
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("code-sess-user");
    repo.create_user(&user).await.unwrap();
    seed_linked_session(&repo, "code-sess", &user.id, now + 3600).await;
    let code = "code-sess-code-1";
    repo.create_authorization_code(&AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: "code-sess-client".to_string(),
        user_id: user.id.clone(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: None,
        code_challenge_method: None,
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 300,
        used: false,
        created_at: now,
        session_id: Some("code-sess-session".to_string()),
        dpop_jkt: None,
    })
    .await
    .unwrap();
    let req = TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code.to_string()),
        redirect_uri: Some("https://app.example.com/callback".to_string()),
        ..Default::default()
    };
    let issued = authorization_code_grant(&state, &req, &client, None)
        .await
        .unwrap();
    let family_id = state
        .signer
        .decode_signature_only(issued.refresh_token.as_ref().unwrap())
        .unwrap()
        .claims
        .extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        get_family(&repo, &family_id).await.session_id,
        Some("code-sess-session".to_string())
    );
}

#[tokio::test]
async fn initial_issuance_caps_access_at_family_deadline() {
    // Access TTL longer than refresh TTL must not let the first access
    // token outlive the family deadline: the family record and JWT share
    // the issued-plus-refresh-TTL deadline, and expires_in reports the remainder.
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .tokens
        .access_token_ttl_seconds = 100_000;
    config.realms[0]
        .protocols
        .oauth
        .tokens
        .refresh_token_ttl_seconds = 3600;
    let (state, repo) = state_with_config(config).await;
    create_test_realm(&repo, "test", "https://id.example.com").await;
    let now = util::now_seconds();
    let client = refresh_test_client("cap-id", "cap-client", ClientType::Public, "none");
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("cap-user");
    repo.create_user(&user).await.unwrap();
    let code = "cap-code-1";
    repo.create_authorization_code(&AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: "cap-client".to_string(),
        user_id: user.id.clone(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: None,
        code_challenge_method: None,
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 300,
        used: false,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    })
    .await
    .unwrap();
    let req = TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code.to_string()),
        redirect_uri: Some("https://app.example.com/callback".to_string()),
        ..Default::default()
    };
    let issued = authorization_code_grant(&state, &req, &client, None)
        .await
        .unwrap();
    let stored = get_family(
        &repo,
        state
            .signer
            .decode_signature_only(issued.refresh_token.as_ref().unwrap())
            .unwrap()
            .claims
            .extra["family_id"]
            .as_str()
            .unwrap(),
    )
    .await;
    let deadline = stored.refresh_expires_at.unwrap();
    assert_eq!(deadline, stored.issued_at + 3600);
    assert_eq!(assert_access_lifetime(&state, &issued).await, deadline);
}

#[tokio::test]
async fn initial_issuance_reports_refresh_expiration_values() {
    // draft-ietf-oauth-refresh-token-expiration-03: initial issuance
    // carries both values equal to the configured refresh TTL, since
    // the family deadline is now + TTL at issuance.
    let (state, repo) = setup_state().await;
    let ttl = state.config.realms[0]
        .protocols
        .oauth
        .tokens
        .refresh_token_ttl_seconds;
    let now = util::now_seconds();
    let client = refresh_test_client("exp-id", "exp-client", ClientType::Public, "none");
    repo.create_client(&client).await.unwrap();
    let user = refresh_test_user("exp-user");
    repo.create_user(&user).await.unwrap();
    let code = "exp-code-1";
    repo.create_authorization_code(&AuthorizationCode {
        client_registration_id: Some(client.id.clone()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: "exp-client".to_string(),
        user_id: user.id.clone(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: None,
        code_challenge_method: None,
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 300,
        used: false,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    })
    .await
    .unwrap();
    let req = TokenRequest {
        grant_type: "authorization_code".to_string(),
        code: Some(code.to_string()),
        redirect_uri: Some("https://app.example.com/callback".to_string()),
        ..Default::default()
    };
    // Durations are sampled at response generation, so a seconds
    // boundary crossed during issuance legitimately reports TTL minus
    // the elapsed measured time. Bound against the measured window
    // instead of exact equality to keep the test clock-boundary safe.
    let before = util::now_seconds();
    let issued = authorization_code_grant(&state, &req, &client, None)
        .await
        .unwrap();
    let after = util::now_seconds();
    let elapsed = after.saturating_sub(before);
    assert!(issued.refresh_token.is_some());
    for value in [
        issued.refresh_token_timeout,
        issued.authorization_expires_in,
    ] {
        let value = value.unwrap();
        assert!(value <= ttl, "duration {value} exceeds TTL {ttl}");
        assert!(
            value >= ttl.saturating_sub(elapsed),
            "duration {value} below TTL {ttl} minus measured elapsed {elapsed}"
        );
    }
    // The signed refresh token exp matches the reported idle window
    // and the stored family deadline.
    let family_id = state
        .signer
        .decode_signature_only(issued.refresh_token.as_ref().unwrap())
        .unwrap()
        .claims
        .extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    let stored = get_family(&repo, &family_id).await;
    let deadline = stored.refresh_expires_at.unwrap();
    assert_eq!(deadline, stored.issued_at + ttl);
    assert_eq!(
        decode_exp(&state, issued.refresh_token.as_ref().unwrap()),
        deadline as usize
    );
    assert_access_lifetime(&state, &issued).await;
}

#[tokio::test]
async fn rotation_near_deadline_shrinks_both_values() {
    // Remaining family lifetime below the TTL: both reported values
    // shrink to the remaining lifetime, with timeout <= authorization.
    let now = util::now_seconds();
    let deadline = now + 600;
    let (state, _, client, _, token) =
        setup_refresh_case("near-deadline", now - 100, Some(deadline), None).await;
    let before = util::now_seconds();
    let rotated = grant_refresh(&state, token, &client, None, None)
        .await
        .unwrap();
    let after = util::now_seconds();
    let timeout = rotated.refresh_token_timeout.unwrap();
    let authorization = rotated.authorization_expires_in.unwrap();
    assert!(rotated.refresh_token.is_some());
    assert!(timeout >= deadline.saturating_sub(after));
    assert!(timeout <= deadline.saturating_sub(before));
    assert!(authorization >= deadline.saturating_sub(after));
    assert!(authorization <= deadline.saturating_sub(before));
    assert_eq!(timeout, authorization);
    assert!(timeout <= authorization);
    // The signed replacement refresh token exp matches the timeout.
    let refresh_exp = decode_exp(&state, rotated.refresh_token.as_ref().unwrap()) as u64;
    let measured = util::now_seconds();
    assert!(refresh_exp.saturating_sub(measured) <= timeout);
    assert!(refresh_exp >= measured);
}

#[tokio::test]
async fn rotation_mid_life_reports_full_idle_window() {
    // Remaining family lifetime above the TTL: the idle window stays at
    // the full TTL while authorization reflects the remaining lifetime.
    let now = util::now_seconds();
    let ttl = test_helpers::test_config().realms[0]
        .protocols
        .oauth
        .tokens
        .refresh_token_ttl_seconds;
    let deadline = now + ttl + 10_000;
    let (state, _, client, _, token) =
        setup_refresh_case("mid-life", now, Some(deadline), None).await;
    let before = util::now_seconds();
    let rotated = grant_refresh(&state, token, &client, None, None)
        .await
        .unwrap();
    let after = util::now_seconds();
    assert_access_lifetime(&state, &rotated).await;
    // Response-time sampling can legitimately report TTL minus the
    // measured elapsed seconds; bound rather than exact-match.
    let timeout = rotated.refresh_token_timeout.unwrap();
    let elapsed = after.saturating_sub(before);
    assert!(timeout <= ttl, "timeout {timeout} exceeds TTL {ttl}");
    assert!(
        timeout >= ttl.saturating_sub(elapsed),
        "timeout {timeout} below TTL {ttl} minus measured elapsed {elapsed}"
    );
    let authorization = rotated.authorization_expires_in.unwrap();
    assert!(authorization >= deadline.saturating_sub(after));
    assert!(authorization <= deadline.saturating_sub(before));
    assert!(rotated.refresh_token_timeout.unwrap() <= authorization);
}

#[tokio::test]
async fn refresh_pins_legacy_family_deadline_on_first_rotation() {
    // Families predating the deadline persist none; the first rotation
    // pins issued_at plus the realm TTL so later TTL changes cannot
    // extend them.
    let now = util::now_seconds();
    let issued_at = now - 100;
    let (state, repo, client, family, token_1) =
        setup_refresh_case("legacy-pin", issued_at, None, None).await;
    grant_refresh(&state, token_1, &client, None, None)
        .await
        .unwrap();
    let pinned = get_family(&repo, &family.id).await;
    assert_eq!(pinned.refresh_expires_at, Some(issued_at + 86_400));
}
