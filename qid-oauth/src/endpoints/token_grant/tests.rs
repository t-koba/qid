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

mod auth_code;
mod concurrency;
mod dpop;
mod issuance;
mod lifetime;
mod refresh;
mod registration;
mod rotation;
mod service_account;
mod session;
pub(super) use auth_code::ObservedAuthCode;
pub(super) use rotation::ObservedRotation;
pub(super) use service_account::ObservedServiceAccount;
