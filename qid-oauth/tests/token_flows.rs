#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use base64::Engine;
use http_body_util::BodyExt;
use qid_core::{
    config::{
        IntrospectionSigningAlgorithm, OAuthProtocolConfig, OAuthResourceServerConfig,
        PepRegistrationConfig, QidConfig,
    },
    models::{
        AccessToken, AuthorizationCode, BackchannelAuthenticationGrant, Client, ClientType,
        TokenFormat, User,
    },
    state::SharedState,
    tenant::RealmId,
    test_helpers, util,
};
use qid_crypto::{
    Audience, Jwk, JwtClaims, LocalSigner, jwk::generate_es256, jwt::sign_es256_jwt_with_jwk_header,
};
use qid_session::browser::SessionManager;
use qid_storage::{SqlRepository, prelude::*};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU16, Ordering};
use tower::ServiceExt;

static DB_SEQ: AtomicU16 = AtomicU16::new(0);
static SCHEMA_TEMPLATE: tokio::sync::OnceCell<PathBuf> = tokio::sync::OnceCell::const_new();

fn sqlite_main_path(path: &Path) -> PathBuf {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return path.to_path_buf();
    };
    ["-wal", "-shm", "-journal"]
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .map_or_else(|| path.to_path_buf(), |name| path.with_file_name(name))
}

fn remove_sqlite_database_files(path: &Path) -> std::io::Result<()> {
    for suffix in ["-wal", "-shm", "-journal", ""] {
        let mut candidate = path.as_os_str().to_os_string();
        candidate.push(suffix);
        match std::fs::remove_file(PathBuf::from(candidate)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn clean_oauth_test_databases(dir: &Path) -> std::io::Result<()> {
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

/// Build and close one migrated, seeded schema for independent per-test database copies.
async fn schema_template_path() -> &'static PathBuf {
    SCHEMA_TEMPLATE
        .get_or_init(|| async {
            let path = std::env::temp_dir()
                .join("qid_test_oauth")
                .join("schema_template.db");
            remove_sqlite_database_files(&path).expect("remove stale OAuth schema template");
            let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
                .await
                .unwrap();
            repo.migrate().await.unwrap();
            repo.create_realm(
                &"tenant-1".into(),
                &"test".into(),
                "https://id.example.com",
                Some("Test Realm"),
            )
            .await
            .unwrap();
            let state = Arc::new(
                SharedState::new(
                    test_helpers::test_config(),
                    Arc::new(repo.clone()),
                    Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests")),
                    serde_json::json!({ "keys": [] }),
                )
                .unwrap(),
            );
            seed_token_flow_clients(&state).await;
            repo.close().await;
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut sidecar = path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let sidecar = PathBuf::from(sidecar);
                assert!(
                    !sidecar.exists(),
                    "schema template has a sidecar after closing the pool: {}",
                    sidecar.display()
                );
            }
            path
        })
        .await
}

fn db_url() -> String {
    let dir = std::env::temp_dir().join("qid_test_oauth");
    std::fs::create_dir_all(&dir).ok();
    static CLEANED: OnceLock<()> = OnceLock::new();
    CLEANED.get_or_init(|| {
        clean_oauth_test_databases(&dir).expect("remove stale OAuth test database files");
    });
    let n = DB_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!("test_{n}.db"));
    format!("sqlite:{}", path.display())
}

#[test]
fn sqlite_database_cleanup_removes_stale_sidecars_without_matching_template() {
    let dir = std::env::temp_dir().join(format!("qid_oauth_cleanup_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let test_database = dir.join("test_123.db");
    let template = dir.join("schema_template.db");
    for (path, suffixes) in [
        (&test_database, &["", "-wal", "-shm", "-journal"][..]),
        (&template, &["", "-wal", "-shm", "-journal"][..]),
    ] {
        for suffix in suffixes {
            let mut candidate = path.as_os_str().to_os_string();
            candidate.push(suffix);
            std::fs::write(PathBuf::from(candidate), b"stale database artifact").unwrap();
        }
    }

    clean_oauth_test_databases(&dir).unwrap();

    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut test_file = test_database.as_os_str().to_os_string();
        test_file.push(suffix);
        assert!(!PathBuf::from(test_file).exists());
        let mut template_file = template.as_os_str().to_os_string();
        template_file.push(suffix);
        assert!(PathBuf::from(template_file).exists());
    }
    remove_sqlite_database_files(&template).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

fn build_dpop_proof(jti: &str) -> String {
    build_dpop_proof_with_nonce(jti, None)
}

async fn json_body(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn post_form(
    app: Router,
    uri: &str,
    form_body: impl Into<String>,
) -> axum::response::Response {
    post_form_with_accept(app, uri, form_body, None).await
}

async fn post_form_with_accept(
    app: Router,
    uri: &str,
    form_body: impl Into<String>,
    accept: Option<&str>,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("Content-Type", "application/x-www-form-urlencoded");
    if let Some(accept) = accept {
        request = request.header("Accept", accept);
    }
    app.oneshot(request.body(Body::from(form_body.into())).unwrap())
        .await
        .unwrap()
}

async fn get_response(app: Router, uri: &str) -> axum::response::Response {
    app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn post_json(
    app: Router,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

async fn mint_access_token(app: Router, token_path: &str, form_body: &str) -> String {
    let response = post_form(app, token_path, form_body.to_string()).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await["access_token"]
        .as_str()
        .unwrap()
        .to_string()
}

fn decode_claims(state: &Arc<SharedState<SqlRepository>>, token: &str) -> JwtClaims {
    state.signer.decode_signature_only(token).unwrap().claims
}

async fn post_token_json(app: Router, token_path: &str, form_body: String) -> serde_json::Value {
    let response = post_form(app, token_path, form_body).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

fn test_server(
    audience: &str,
    scopes: &[&str],
    introspection_client: &str,
) -> OAuthResourceServerConfig {
    let name = audience.strip_prefix("api://").unwrap_or(audience);
    OAuthResourceServerConfig {
        audience: audience.to_string(),
        resources: vec![format!("https://api.example.com/{name}")],
        scopes: scopes.iter().map(|scope| (*scope).to_string()).collect(),
        introspection_client_ids: vec![introspection_client.to_string()],
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: false,
        high_risk: false,
    }
}

fn unrestricted_server(audience: &str, resources: &[&str]) -> OAuthResourceServerConfig {
    OAuthResourceServerConfig {
        audience: audience.to_string(),
        resources: resources.iter().map(|value| (*value).to_string()).collect(),
        scopes: Vec::new(),
        introspection_client_ids: Vec::new(),
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: false,
        high_risk: false,
    }
}

async fn post_introspect(
    app: Router,
    introspect_path: &str,
    form_body: String,
) -> serde_json::Value {
    let request = Request::builder()
        .method(Method::POST)
        .uri(introspect_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(form_body))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

async fn post_token_status(app: Router, token_path: &str, form_body: String) -> StatusCode {
    post_form(app, token_path, form_body).await.status()
}

fn dpop_private_pem_and_jwk() -> (String, Jwk) {
    static KEY: OnceLock<(String, Jwk)> = OnceLock::new();
    KEY.get_or_init(|| {
        let generated = generate_es256("dpop-flow-key").expect("DPoP key generation failed");
        (generated.private_pem, generated.public_jwk)
    })
    .clone()
}

fn sign_dpop_proof(jti: &str, nonce: Option<&str>, key: &(String, Jwk)) -> String {
    let now = util::now_seconds();
    let mut payload = serde_json::json!({
        "jti": jti,
        "htm": "POST",
        "htu": "https://id.example.com/oauth2/token",
        "iat": now
    });
    if let Some(nonce) = nonce {
        payload["nonce"] = serde_json::json!(nonce);
    }
    sign_es256_jwt_with_jwk_header(key.0.as_bytes(), &key.1, "dpop+jwt", &payload)
        .expect("DPoP proof signing failed")
}

fn build_dpop_proof_with_nonce(jti: &str, nonce: Option<&str>) -> String {
    sign_dpop_proof(jti, nonce, &dpop_private_pem_and_jwk())
}

fn build_dpop_proof_with_ath(jti: &str, access_token: &str) -> String {
    let now = util::now_seconds();
    let ath = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(access_token.as_bytes()));
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let payload = serde_json::json!({
        "jti": jti,
        "htm": "POST",
        "htu": "https://id.example.com/oauth2/token",
        "iat": now,
        "ath": ath,
    });
    sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "dpop+jwt", &payload)
        .expect("DPoP proof signing failed")
}

fn private_key_jwt_jwks() -> serde_json::Value {
    let (_, jwk) = dpop_private_pem_and_jwk();
    serde_json::json!({ "keys": [serde_json::to_value(jwk).expect("JWK serialization failed")] })
}

fn build_client_assertion(client_id: &str, jti: &str) -> String {
    let now = util::now_seconds();
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let payload = serde_json::json!({
        "iss": client_id,
        "sub": client_id,
        "aud": "https://id.example.com",
        "exp": now + 300,
        "iat": now,
        "jti": jti,
    });
    sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload)
        .expect("client assertion signing failed")
}

fn build_audience_assertion(
    client_id: &str,
    jti: &str,
    audience: Option<serde_json::Value>,
) -> String {
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer},
        pkcs8::DecodePrivateKey,
    };
    let (pem, _) = dpop_private_pem_and_jwk();
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#);
    let mut payload = serde_json::json!({"iss":client_id,"sub":client_id,"exp":util::now_seconds()+300,"jti":jti});
    if let Some(aud) = audience {
        payload["aud"] = aud;
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&payload).unwrap());
    let input = format!("{header}.{payload}");
    let signature: Signature = SigningKey::from_pkcs8_pem(&pem)
        .unwrap()
        .sign(input.as_bytes());
    format!(
        "{input}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

fn build_adapter_auth_token(
    state: &SharedState<SqlRepository>,
    adapter_name: &str,
    audience: &str,
    x5t_s256: &str,
) -> String {
    let now = util::now_seconds();
    let mut extra = HashMap::new();
    extra.insert(
        "x5t#S256".to_string(),
        serde_json::Value::String(x5t_s256.to_string()),
    );
    state
        .signer
        .sign(&JwtClaims {
            iss: Some("https://id.example.com".to_string()),
            sub: Some(adapter_name.to_string()),
            aud: Some(Audience::single(audience.to_string())),
            exp: Some((now + 60) as usize),
            nbf: Some((now - 5) as usize),
            iat: Some(now as usize),
            jti: Some(format!("adapter-auth-{adapter_name}-{now}")),
            extra,
        })
        .unwrap()
}

/// Set up a test environment with a temporary SQLite database and a minimal config.
async fn setup() -> (Router, String, Arc<SharedState<SqlRepository>>) {
    setup_with_config(test_helpers::test_config()).await
}

async fn setup_with_config(config: QidConfig) -> (Router, String, Arc<SharedState<SqlRepository>>) {
    let signer = LocalSigner::from_secret("test", b"test-secret-for-tests");
    setup_with_signer(config, signer).await
}

async fn setup_with_signer(
    config: QidConfig,
    signer: LocalSigner,
) -> (Router, String, Arc<SharedState<SqlRepository>>) {
    setup_with_signer_and_jwks(config, signer, serde_json::json!({"keys": []})).await
}

async fn setup_with_signer_and_jwks(
    config: QidConfig,
    signer: LocalSigner,
    jwks: serde_json::Value,
) -> (Router, String, Arc<SharedState<SqlRepository>>) {
    let url = db_url();
    let path = std::path::Path::new(url.strip_prefix("sqlite:").unwrap());
    // The shared fixture includes the realm and clients; each case gets its own file.
    // Fresh-database migration behavior remains covered by qid-storage.
    std::fs::copy(schema_template_path().await, path).unwrap();
    let repo = Arc::new(SqlRepository::connect(&url).await.unwrap());
    let state = Arc::new(SharedState::new(config, repo, Arc::new(signer), jwks).unwrap());
    let token_path = state.paths.token.clone();

    let app = qid_oauth::routes(&state.paths, state.config.server.max_dcr_request_bytes)
        .with_state(state.clone());

    (app, token_path, state)
}

async fn setup_with_oauth(
    tweak: impl FnOnce(&mut OAuthProtocolConfig),
) -> (Router, String, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    tweak(&mut config.realms[0].protocols.oauth);
    setup_with_config(config).await
}

#[allow(clippy::too_many_arguments)]
async fn create_user_with_code(
    state: &Arc<SharedState<SqlRepository>>,
    user_id: &str,
    code: &str,
    verifier: &str,
    scopes: Vec<String>,
    auth_time: Option<u64>,
    acr: Option<String>,
    amr: Vec<String>,
    resource: Vec<String>,
) {
    state
        .repo
        .create_user(&User {
            id: user_id.to_string(),
            realm_id: "test".to_string(),
            email: Some(format!("{user_id}@example.com")),
            email_verified: true,
            display_name: Some(user_id.to_string()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    state
        .repo
        .create_authorization_code(&AuthorizationCode {
            client_registration_id: Some("client-test-client".into()),
            id_token_verified_claims: None,
            userinfo_verified_claims: None,
            code_hash: util::sha256_base64url(code),
            client_id: "test-client".to_string(),
            user_id: user_id.to_string(),
            realm_id: "test".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            state: None,
            nonce: None,
            auth_time,
            acr,
            amr,
            code_challenge: Some(util::sha256_base64url(verifier)),
            code_challenge_method: Some("S256".to_string()),
            scopes,
            resource,
            authorization_details: None,
            expires_at: util::now_seconds() + 300,
            used: false,
            created_at: util::now_seconds(),
            session_id: None,
            dpop_jkt: None,
        })
        .await
        .unwrap();
}

async fn seed_token_flow_clients(state: &Arc<SharedState<SqlRepository>>) {
    let mut test_client = base_test_client(
        "test-client",
        ClientType::Public,
        "none",
        vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ],
    );
    test_client.redirect_uris = vec!["https://app.example.com/callback".to_string()];
    let clients = [
        test_client,
        client_credentials_client("service-client", "client_secret_post"),
        client_credentials_client("auto-create-test", "client_secret_post"),
        client_credentials_client("dpop-client", "client_secret_post"),
        client_credentials_client("opaque-client", "client_secret_post"),
        client_credentials_client("introspection-client", "client_secret_post"),
        client_credentials_client("introspection-jwt-client", "client_secret_post"),
        client_credentials_client("basic-client", "client_secret_basic"),
        private_key_jwt_client("pkjwt-client"),
        token_exchange_client("exchange-client"),
        jwt_bearer_client("jwt-bearer-client"),
        client_credentials_client("mtls-client", "tls_client_auth"),
        client_credentials_client("self-signed-mtls-client", "self_signed_tls_client_auth"),
        ciba_client("ciba-client"),
    ];
    for client in clients {
        state.repo.create_client(&client).await.unwrap();
    }
}

fn base_test_client(
    client_id: &str,
    client_type: ClientType,
    auth_method: &str,
    grant_types: Vec<String>,
) -> Client {
    Client {
        id: format!("client-{client_id}"),
        realm_id: "test".to_string(),
        client_id: client_id.to_string(),
        client_type,
        token_endpoint_auth_method: auth_method.to_string(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: Vec::new(),
        grant_types,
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

fn private_key_jwt_client(client_id: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        "private_key_jwt",
        vec!["client_credentials".to_string()],
    );
    client.jwks = private_key_jwt_jwks();
    client
}

fn ciba_client(client_id: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        "client_secret_post",
        vec!["urn:openid:params:grant-type:ciba".to_string()],
    );
    client.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    client
}

fn client_credentials_client(client_id: &str, auth_method: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        auth_method,
        vec!["client_credentials".to_string()],
    );
    client.client_secret_hash = matches!(auth_method, "client_secret_basic" | "client_secret_post")
        .then(|| qid_core::util::client_secret_hash("secret"));
    if matches!(
        auth_method,
        "tls_client_auth" | "self_signed_tls_client_auth"
    ) {
        client.mtls_certificate_thumbprints =
            vec!["AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_string()];
    }
    client
}

fn token_exchange_client(client_id: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        "client_secret_post",
        vec![
            "client_credentials".to_string(),
            "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
        ],
    );
    client.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    client.jwks = private_key_jwt_jwks();
    client
}

fn jwt_bearer_client(client_id: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        "client_secret_post",
        vec!["urn:ietf:params:oauth:grant-type:jwt-bearer".to_string()],
    );
    client.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    client.jwks = private_key_jwt_jwks();
    client
}

#[tokio::test]
async fn client_credentials_grant_succeeds() {
    let (app, token_path, state) = setup().await;

    let body =
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api";
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::OK);

    let json = json_body(response).await;
    assert_eq!(json["token_type"], "Bearer");
    assert!(json["access_token"].as_str().unwrap().len() > 10);
    assert_eq!(json["scope"], "api");
    // No audience requested and none configured: the JWT still names the
    // client itself, matching the stored audience fallback.
    let token = json["access_token"].as_str().unwrap().to_string();
    let claims = decode_claims(&state, &token);
    assert_eq!(claims.aud_primary(), Some("service-client"));
    assert!(
        state
            .signer
            .decode_with_aud(&token, "service-client")
            .is_ok()
    );
}

#[tokio::test]
async fn client_credentials_rejects_unregistered_audience_without_resource_servers() {
    let (app, token_path, _) = setup().await;
    let status = post_token_status(
        app,
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&audience=api%3A%2F%2Funregistered".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_credentials_grant_rejects_wrong_client_secret_post() {
    let (app, token_path, _) = setup().await;

    let body =
        "grant_type=client_credentials&client_id=service-client&client_secret=wrong&scope=api";
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_credentials_grant_accepts_client_secret_basic() {
    let (app, token_path, _) = setup().await;
    let credentials =
        base64::engine::general_purpose::STANDARD.encode("basic-client:secret".as_bytes());

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("basic {credentials}"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=basic-client&scope=api",
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn duplicate_authorization_headers_are_rejected_at_token_endpoint() {
    let (app, token_path, _) = setup().await;
    let credentials = base64::engine::general_purpose::STANDARD.encode("basic-client:secret");

    let single = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {credentials}"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=basic-client&scope=api",
        ))
        .unwrap();
    let single_response = app.clone().oneshot(single).await.unwrap();
    assert_eq!(single_response.status(), StatusCode::OK);
    assert!(json_body(single_response).await["access_token"].is_string());

    // The body carries valid credentials, but an ambiguous Authorization
    // field must be rejected before any client-auth method is chosen.
    let duplicate = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {credentials}"))
        .header("Authorization", "Bearer second-credential")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let duplicate_response = app.oneshot(duplicate).await.unwrap();
    assert_eq!(duplicate_response.status(), StatusCode::BAD_REQUEST);
    let json = json_body(duplicate_response).await;
    assert_eq!(json["error"], "invalid_request");
    assert!(json.get("access_token").is_none());
}

#[tokio::test]
async fn client_credentials_grant_accepts_private_key_jwt() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.private_key_jwt.enabled = true).await;
    let assertion = build_client_assertion("pkjwt-client", "pkjwt-success-1");
    let body = format!(
        "grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}&scope=api"
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn private_key_jwt_requires_only_the_client_realm_issuer() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.private_key_jwt.enabled = true;
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://other.example.com/realm/".into();
    config.realms.push(other);
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"other".into(),
            "https://other.example.com/realm/",
            None,
        )
        .await
        .unwrap();
    let mut client = private_key_jwt_client("other-pkjwt");
    client.realm_id = "other".into();
    state.repo.create_client(&client).await.unwrap();
    for (i, (client, aud, status)) in [
        (
            "pkjwt-client",
            Some(serde_json::json!("https://id.example.com")),
            StatusCode::OK,
        ),
        (
            "pkjwt-client",
            Some(serde_json::json!(["https://id.example.com"])),
            StatusCode::OK,
        ),
        (
            "pkjwt-client",
            Some(serde_json::json!("https://id.example.com/oauth2/token")),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "pkjwt-client",
            Some(serde_json::json!([
                "https://id.example.com",
                "https://attacker.example"
            ])),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "pkjwt-client",
            Some(serde_json::json!([
                "https://id.example.com",
                "https://id.example.com"
            ])),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "other-pkjwt",
            Some(serde_json::json!("https://id.example.com")),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "other-pkjwt",
            Some(serde_json::json!("https://other.example.com/realm/")),
            StatusCode::OK,
        ),
        (
            "other-pkjwt",
            Some(serde_json::json!("https://other.example.com/realm")),
            StatusCode::UNAUTHORIZED,
        ),
        ("pkjwt-client", None, StatusCode::UNAUTHORIZED),
    ]
    .into_iter()
    .enumerate()
    {
        let assertion = build_audience_assertion(client, &format!("aud-{i}"), aud);
        let body = format!(
            "grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}&scope=api"
        );
        assert_eq!(
            post_form(app.clone(), &token_path, body).await.status(),
            status,
            "case {i}"
        );
    }
}

#[tokio::test]
async fn client_credentials_grant_rejects_tampered_private_key_jwt() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.private_key_jwt.enabled = true).await;
    let assertion = build_client_assertion("pkjwt-client", "pkjwt-tampered-1");
    let (header_and_payload, signature) = assertion
        .rsplit_once('.')
        .expect("client assertion should contain signature");
    let (header, _payload) = header_and_payload
        .split_once('.')
        .expect("client assertion should contain payload");
    let payload = serde_json::json!({
        "iss": "pkjwt-client",
        "sub": "pkjwt-client",
        "aud": "https://id.example.com/oauth2/token",
        "exp": util::now_seconds() + 300,
        "scope": "admin",
    });
    let encoded_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_string(&payload).unwrap().as_bytes());
    let tampered = format!("{header}.{encoded_payload}.{signature}");
    let body = format!(
        "grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={tampered}&scope=api"
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_credentials_grant_rejects_private_key_jwt_when_disabled() {
    let (app, token_path, _) = setup().await;
    let assertion = build_client_assertion("pkjwt-client", "pkjwt-disabled-1");
    let body = format!(
        "grant_type=client_credentials&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}&scope=api"
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json_body(response).await["error"], "invalid_client");
}

#[tokio::test]
async fn client_credentials_grant_rejects_wrong_client_secret_basic() {
    let (app, token_path, _) = setup().await;
    let credentials =
        base64::engine::general_purpose::STANDARD.encode("basic-client:wrong".as_bytes());

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {credentials}"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=basic-client&scope=api",
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_credentials_reuses_client_id_after_service_account_outlives_client() {
    let mut config = test_helpers::test_config();
    let mut realm_b = config.realms[0].clone();
    realm_b.id = "realm-b".to_string();
    realm_b.issuer = "https://id.example.com/realms/realm-b".to_string();
    config.realms.push(realm_b);
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &RealmId::from("realm-b"),
            "https://id.example.com/realms/realm-b",
            Some("Realm B"),
        )
        .await
        .unwrap();

    let body =
        "grant_type=client_credentials&client_id=auto-create-test&client_secret=secret&scope=api";
    let first = post_token_json(app.clone(), &token_path, body.to_string()).await;
    assert!(first["access_token"].is_string());
    let service_a = state
        .repo
        .get_service_account_by_client_id("test", "auto-create-test")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(service_a.id, "service:auto-create-test");
    let client_a = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "auto-create-test")
        .await
        .unwrap()
        .unwrap();
    state
        .repo
        .delete_client(&RealmId::from("test"), &client_a.id)
        .await
        .unwrap();
    assert!(
        state
            .repo
            .get_service_account_by_client_id("test", "auto-create-test")
            .await
            .unwrap()
            .is_some()
    );

    let mut client_b = client_credentials_client("auto-create-test", "client_secret_post");
    client_b.id = "client-auto-create-test-realm-b".to_string();
    client_b.realm_id = "realm-b".to_string();
    state.repo.create_client(&client_b).await.unwrap();
    let second = post_token_json(app, &token_path, body.to_string()).await;
    assert!(second["access_token"].is_string());
    let service_b = state
        .repo
        .get_service_account_by_client_id("realm-b", "auto-create-test")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(service_a.id, service_b.id);
}

#[tokio::test]
async fn deleting_client_makes_its_access_token_inactive_at_introspection() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://default",
        &["api"],
        "introspection-client",
    )];
    let (app, token_path, state) = setup_with_config(config).await;
    let issued = post_token_json(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault"
            .to_string(),
    )
    .await;
    let access_token = issued["access_token"].as_str().unwrap();
    let jti = decode_claims(&state, access_token)
        .jti
        .expect("issued access token must carry a jti");
    let introspect_form = format!(
        "token={}&client_id=introspection-client&client_secret=secret",
        urlencoding::encode(access_token)
    );
    assert_eq!(
        post_introspect(
            app.clone(),
            &state.paths.introspect,
            introspect_form.clone()
        )
        .await["active"],
        true,
        "the live client's access token introspects active"
    );

    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "service-client")
        .await
        .unwrap()
        .unwrap();
    state
        .repo
        .delete_client(&RealmId::from("test"), &client.id)
        .await
        .unwrap();
    let stored = state
        .repo
        .get_access_token(&jti)
        .await
        .unwrap()
        .expect("deletion must keep the access token record");
    assert!(
        stored.revoked,
        "deleted client's access token must be revoked"
    );
    assert_eq!(
        post_introspect(app.clone(), &state.paths.introspect, introspect_form).await["active"],
        false,
        "the deleted client's access token introspects inactive"
    );

    // A recreated public id under a new registration issues live tokens while
    // the deleted registration's token stays revoked.
    let mut replacement = client_credentials_client("service-client", "client_secret_post");
    replacement.id = "client-service-client-reregistered".to_string();
    state.repo.create_client(&replacement).await.unwrap();
    let reissued = post_token_json(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault"
            .to_string(),
    )
    .await;
    let reissued_token = reissued["access_token"].as_str().unwrap();
    let reissued_jti = decode_claims(&state, reissued_token)
        .jti
        .expect("reissued access token must carry a jti");
    assert_ne!(reissued_jti, jti);
    let reissued_form = format!(
        "token={}&client_id=introspection-client&client_secret=secret",
        urlencoding::encode(reissued_token)
    );
    assert_eq!(
        post_introspect(app.clone(), &state.paths.introspect, reissued_form).await["active"],
        true,
        "the recreated client's access token introspects active"
    );
    let stored = state
        .repo
        .get_access_token(&reissued_jti)
        .await
        .unwrap()
        .expect("reissued access token record must exist");
    assert_eq!(stored.client_registration_id, Some(replacement.id));
    assert!(!stored.revoked);
    let ended = state
        .repo
        .get_access_token(&jti)
        .await
        .unwrap()
        .expect("deletion must keep the old access token record");
    assert!(
        ended.revoked,
        "the deleted registration's access token must stay revoked"
    );
}

fn exchange_subject_form(subject_token: &str, scope: Option<&str>) -> String {
    let mut form = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}",
        urlencoding::encode(subject_token)
    );
    if let Some(scope) = scope {
        form.push_str(&format!("&scope={scope}"));
    }
    form
}

fn exchange_jwt_subject_form(assertion: &str) -> String {
    format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:jwt&subject_token={}",
        urlencoding::encode(assertion)
    )
}

async fn mint_dpop_bound_subject(app: Router, token_path: &str, proof: &str) -> String {
    let request = Request::builder()
        .method(Method::POST)
        .uri(token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(
            "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=api%20payments",
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await["access_token"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn token_exchange_rejects_dpop_bound_subject_without_proof() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let subject = mint_dpop_bound_subject(
        app.clone(),
        &token_path,
        &build_dpop_proof("exchange-subject-noproof"),
    )
    .await;
    let response = post_form(
        app,
        &token_path,
        exchange_subject_form(&subject, Some("api")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_exchange_rejects_dpop_bound_subject_with_different_key() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let subject_proof = build_dpop_proof("exchange-subject-key");
    let subject = mint_dpop_bound_subject(app.clone(), &token_path, &subject_proof).await;
    let generated = generate_es256("exchange-other-key").unwrap();
    let other_key = (generated.private_pem, generated.public_jwk);
    let other_proof = sign_dpop_proof("exchange-other-key-proof", None, &other_key);
    assert_ne!(
        qid_oauth::dpop::dpop_jkt_from_proof(&other_proof).unwrap(),
        qid_oauth::dpop::dpop_jkt_from_proof(&subject_proof).unwrap()
    );

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", other_proof)
        .body(Body::from(exchange_subject_form(&subject, Some("api"))))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_exchange_with_matching_dpop_proof_preserves_binding() {
    let (app, token_path, state) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let subject_proof = build_dpop_proof("exchange-matching-subject");
    let subject = mint_dpop_bound_subject(app.clone(), &token_path, &subject_proof).await;
    let expected_jkt = qid_oauth::dpop::dpop_jkt_from_proof(&subject_proof).unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("exchange-matching-request"))
        .body(Body::from(exchange_subject_form(&subject, Some("api"))))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "DPoP");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(
        claims.extra["cnf"],
        serde_json::json!({"jkt": expected_jkt})
    );
    assert_eq!(claims.extra["scope"], "api");
}

#[tokio::test]
async fn token_exchange_allows_unconstrained_subject_to_bind_new_dpop_proof() {
    let (app, token_path, state) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let subject = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=api",
    )
    .await;
    assert!(!decode_claims(&state, &subject).extra.contains_key("cnf"));
    let proof = build_dpop_proof("exchange-unconstrained-proof");
    let expected_jkt = qid_oauth::dpop::dpop_jkt_from_proof(&proof).unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(exchange_subject_form(&subject, Some("api"))))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "DPoP");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(
        claims.extra["cnf"],
        serde_json::json!({"jkt": expected_jkt})
    );
}

#[tokio::test]
async fn token_exchange_rejects_mtls_bound_subject_without_matching_certificate() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("qid-pep-adapter".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    let (app, token_path, state) = setup_with_config(config).await;
    let thumbprint = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let now = util::now_seconds();
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let assertion_for = |jti: &str| {
        let payload = serde_json::json!({
            "iss": "exchange-client",
            "sub": "workload-123",
            "aud": format!("https://id.example.com{token_path}"),
            "exp": now + 300,
            "nbf": now - 1,
            "iat": now,
            "jti": jti,
            "cnf": { "x5t#S256": thumbprint },
        });
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap()
    };
    let subject = assertion_for("exchange-mtls-subject-without-cert");
    let matching_subject = assertion_for("exchange-mtls-subject-with-cert");

    let response = post_form(
        app.clone(),
        &token_path,
        exchange_jwt_subject_form(&subject),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let adapter_auth =
        build_adapter_auth_token(&state, "egress-main", "qid-pep-adapter", thumbprint);
    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "x-qid-pep-adapter-authorization",
            format!("Bearer {adapter_auth}"),
        )
        .header("x-qid-mtls-x5t-s256", thumbprint)
        .body(Body::from(exchange_jwt_subject_form(&matching_subject)))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let json = json_body(response).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["token_type"], "Bearer");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(
        claims.extra["cnf"],
        serde_json::json!({"x5t#S256": thumbprint})
    );
}

#[tokio::test]
async fn token_exchange_rejects_unknown_subject_cnf_member() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let proof = build_dpop_proof("exchange-unknown-cnf-proof");
    let jkt = qid_oauth::dpop::dpop_jkt_from_proof(&proof).unwrap();
    let now = util::now_seconds();
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let payload = serde_json::json!({
        "iss": "exchange-client",
        "sub": "workload-123",
        "aud": format!("https://id.example.com{token_path}"),
        "exp": now + 300,
        "nbf": now - 1,
        "iat": now,
        "jti": "exchange-unknown-cnf-assertion",
        "cnf": { "jkt": jkt, "unexpected": "value" },
    });
    let assertion =
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap();
    let subject = assertion;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(exchange_jwt_subject_form(&subject)))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_exchange_requires_active_access_token_subject() {
    let (app, token_path, state) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;

    let subject_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=api%20payments",
        ))
        .unwrap();
    let subject_response = app.clone().oneshot(subject_request).await.unwrap();
    assert_eq!(subject_response.status(), StatusCode::OK);
    let subject_json = json_body(subject_response).await;
    let subject_token = subject_json["access_token"].as_str().unwrap();

    let exchange_body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=payments",
        urlencoding::encode(subject_token)
    );
    let exchange_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("token-exchange-dpop-response"))
        .body(Body::from(exchange_body))
        .unwrap();
    let exchange_response = app.oneshot(exchange_request).await.unwrap();
    assert_eq!(exchange_response.status(), StatusCode::OK);
    let exchange_json = json_body(exchange_response).await;
    assert_eq!(exchange_json["token_type"], "DPoP");
    let exchanged_token = exchange_json["access_token"].as_str().unwrap();
    let claims = decode_claims(&state, exchanged_token);
    assert_eq!(claims.sub.as_deref(), Some("service:exchange-client"));
    assert_eq!(claims.aud_primary(), Some("exchange-client"));
    assert_eq!(claims.extra["client_id"], "exchange-client");
    assert_eq!(claims.extra["scope"], "payments");
    assert!(!claims.extra.contains_key("resource"));
    assert!(claims.extra["cnf"]["jkt"].is_string());
    assert_eq!(claims.extra["token_type"], "DPoP");
}

#[tokio::test]
async fn token_exchange_rejects_unowned_untargeted_access_token_subject() {
    let (app, token_path, _) = setup().await;
    // service-client's token names only that client as audience, so no
    // registered resource server allows exchange-client to present it.
    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api",
    )
    .await;

    let response = post_form(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=api",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("not owned by the exchange client"),
        "{body}"
    );
}

#[tokio::test]
async fn token_exchange_uses_subject_scopes_as_ceiling_and_default() {
    let (app, token_path, state) = setup().await;
    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=read%20write",
    )
    .await;

    let json = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(json["scope"], "read");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some("service:exchange-client"));
    assert_eq!(claims.extra["client_id"], "exchange-client");

    // An omitted scope inherits the subject token's scopes instead of the
    // realm default.
    let json = post_token_json(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(json["scope"], "read write");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.extra["scope"], "read write");
}

#[tokio::test]
async fn token_exchange_rejects_scope_outside_subject_token_scopes() {
    let (app, token_path, _) = setup().await;
    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=read",
    )
    .await;

    let response = post_form(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=read%20admin",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_scope", "{body}");
    assert!(body.get("access_token").is_none());
}

#[tokio::test]
async fn token_exchange_accepts_subject_targeted_to_registered_resource_server() {
    let mut config = test_helpers::test_config();
    // Cross-client exchange requires an explicit requester grant on the
    // subject token's resource server, not just audience registration.
    let mut target = test_server(
        "api://exchange-target",
        &["read", "write"],
        "introspection-client",
    );
    target.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    config.realms[0].protocols.oauth.resource_servers = vec![target];
    let (app, token_path, state) = setup_with_config(config).await;

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read%20write&resource=https%3A%2F%2Fapi.example.com%2Fexchange-target",
    )
    .await;
    let subject_claims = decode_claims(&state, &subject_token);
    assert_eq!(subject_claims.aud_primary(), Some("api://exchange-target"));
    assert_eq!(subject_claims.extra["client_id"], "service-client");

    let json = post_token_json(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://exchange-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(json["scope"], "read");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some("service:service-client"));
    assert_eq!(claims.aud_primary(), Some("api://exchange-target"));
    assert_eq!(claims.extra["client_id"], "exchange-client");
}

#[tokio::test]
async fn token_exchange_cannot_widen_audience_on_a_second_hop() {
    let mut config = test_helpers::test_config();
    let mut first_server = test_server("api://exchange-target", &["read"], "introspection-client");
    first_server.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    // The second audience is registered and usable by exchange-client, but it
    // does not allow cross-client exchange of another client's token.
    let second_server = test_server("api://second-target", &["read"], "introspection-client");
    config.realms[0].protocols.oauth.resource_servers = vec![first_server, second_server];
    let (app, token_path, state) = setup_with_config(config).await;

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read&resource=https%3A%2F%2Fapi.example.com%2Fexchange-target",
    )
    .await;
    let subject_claims = decode_claims(&state, &subject_token);
    assert_eq!(subject_claims.aud_primary(), Some("api://exchange-target"));
    assert_eq!(subject_claims.extra["client_id"], "service-client");

    let first_hop = post_form(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://exchange-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(first_hop.status(), StatusCode::OK);
    let delegated = json_body(first_hop).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let delegated_claims = decode_claims(&state, &delegated);
    assert_eq!(
        delegated_claims.sub.as_deref(),
        Some("service:service-client")
    );
    assert_eq!(
        delegated_claims.aud_primary(),
        Some("api://exchange-target")
    );
    // The delegated token is now owned by the requester, so the second hop
    // takes the self-exchange branch. It must still inherit the first token's
    // audience as its ceiling.
    assert_eq!(delegated_claims.extra["client_id"], "exchange-client");

    // Prove the second hop really targets a usable audience: exchange-client
    // can obtain a fresh token for it directly.
    assert_eq!(
        post_token_status(
            app.clone(),
            &token_path,
            "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=read&resource=https%3A%2F%2Fapi.example.com%2Fsecond-target".to_string(),
        )
        .await,
        StatusCode::OK
    );

    let second_hop = post_form(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://second-target&scope=read",
            urlencoding::encode(&delegated)
        ),
    )
    .await;
    assert_eq!(second_hop.status(), StatusCode::BAD_REQUEST);
    let body = json_body(second_hop).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("requested audience is not authorized"),
        "{body}"
    );
    assert!(body.get("access_token").is_none());
}

#[tokio::test]
async fn token_exchange_bounds_multi_audience_subject_to_requester_authorized_audience() {
    let mut config = test_helpers::test_config();
    let mut authorized = test_server("api://exchange-target", &["read"], "introspection-client");
    authorized.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    // The second audience is registered but does not authorize this requester.
    let unauthorized = test_server("api://second-target", &["read"], "introspection-client");
    config.realms[0].protocols.oauth.resource_servers = vec![authorized, unauthorized];
    let (app, token_path, state) = setup_with_config(config).await;

    // Mint one subject token that explicitly names both audiences.
    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        &format!(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read&audience={}",
            urlencoding::encode("api://exchange-target api://second-target")
        ),
    )
    .await;
    let subject_claims = decode_claims(&state, &subject_token);
    assert_eq!(subject_claims.extra["client_id"], "service-client");
    assert_eq!(
        subject_claims.audiences(),
        ["api://exchange-target", "api://second-target"]
    );

    let exchange_body = |audience: &str| {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience={}&scope=read",
            urlencoding::encode(&subject_token),
            urlencoding::encode(audience)
        )
    };

    let json = post_token_json(
        app.clone(),
        &token_path,
        exchange_body("api://exchange-target"),
    )
    .await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some("service:service-client"));
    assert_eq!(claims.aud_primary(), Some("api://exchange-target"));
    assert_eq!(claims.extra["client_id"], "exchange-client");

    // The same subject token cannot reach the audience whose resource server
    // does not authorize exchange-client, despite the broad subject `aud`.
    let response = post_form(app, &token_path, exchange_body("api://second-target")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("requested audience is not authorized"),
        "{body}"
    );
    assert!(body.get("access_token").is_none());
}

#[tokio::test]
async fn token_exchange_requires_explicit_requester_grant_for_cross_client_subject() {
    let mut config = test_helpers::test_config();
    let mut target = test_server(
        "api://exchange-target",
        &["read", "write"],
        "introspection-client",
    );
    target.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    config.realms[0].protocols.oauth.resource_servers = vec![target];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&token_exchange_client("unauthorized-exchange-client"))
        .await
        .unwrap();

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read%20write&resource=https%3A%2F%2Fapi.example.com%2Fexchange-target",
    )
    .await;
    let subject_claims = decode_claims(&state, &subject_token);
    assert_eq!(subject_claims.aud_primary(), Some("api://exchange-target"));

    // The same subject token and audience: a client with the token-exchange
    // grant but no requester allowlist entry cannot use it.
    let response = post_form(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=unauthorized-exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://exchange-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("authorizing this requester"),
        "{body}"
    );

    // The explicitly granted requester succeeds with the same input.
    let json = post_token_json(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api://exchange-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some("service:service-client"));
    assert_eq!(claims.aud_primary(), Some("api://exchange-target"));
}

#[tokio::test]
async fn token_exchange_rejects_audience_broadening_by_authorized_requester() {
    let mut config = test_helpers::test_config();
    let mut target = test_server("api://exchange-target", &["read"], "introspection-client");
    let mut other = test_server(
        "api://unauthorized-target",
        &["read"],
        "introspection-client",
    );
    for server in [&mut target, &mut other] {
        server.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    }
    config.realms[0].protocols.oauth.resource_servers = vec![target, other];
    let (app, token_path, _) = setup_with_config(config).await;

    let subject_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=read&resource=https%3A%2F%2Fapi.example.com%2Fexchange-target",
    )
    .await;

    // Requesting an audience not carried by the subject token fails even
    // though this requester is allowlisted for both resource servers.
    let response = post_form(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&audience=api%3A%2F%2Funauthorized-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("requested audience is not authorized"),
        "{body}"
    );

    // A resource indicator resolves to the extra audience after audience
    // resolution, so it must not widen the grant either.
    let response = post_form(
        app,
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&resource=https%3A%2F%2Fapi.example.com%2Funauthorized-target&scope=read",
            urlencoding::encode(&subject_token)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("requested audience is not authorized"),
        "{body}"
    );
}

#[tokio::test]
async fn token_exchange_with_actor_token_emits_actor_claim() {
    let mut config = test_helpers::test_config();
    let mut delegated = test_server("api://delegated", &[], "introspection-client");
    // The subject token belongs to service-client; exchange-client needs an
    // explicit grant for this audience.
    delegated.token_exchange_requester_client_ids = vec!["exchange-client".to_string()];
    config.realms[0].protocols.oauth.resource_servers = vec![delegated];
    let (app, token_path, state) = setup_with_config(config).await;

    let subject_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api%20delegated&resource=https%3A%2F%2Fapi.example.com%2Fdelegated",
        ))
        .unwrap();
    let subject_response = app.clone().oneshot(subject_request).await.unwrap();
    assert_eq!(subject_response.status(), StatusCode::OK);
    let subject_json = json_body(subject_response).await;
    let subject_token = subject_json["access_token"].as_str().unwrap();

    let actor_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=introspection-client&client_secret=secret&scope=actor&resource=https%3A%2F%2Fapi.example.com%2Fdelegated",
        ))
        .unwrap();
    let actor_response = app.clone().oneshot(actor_request).await.unwrap();
    assert_eq!(actor_response.status(), StatusCode::OK);
    let actor_json = json_body(actor_response).await;
    let actor_token = actor_json["access_token"].as_str().unwrap();

    let exchange_body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&actor_token_type=urn:ietf:params:oauth:token-type:access_token&actor_token={}&audience=api://delegated&scope=delegated",
        urlencoding::encode(subject_token),
        urlencoding::encode(actor_token)
    );
    let exchange_response = post_form(app.clone(), &token_path, exchange_body).await;
    assert_eq!(exchange_response.status(), StatusCode::OK);
    let exchange_json = json_body(exchange_response).await;
    assert_eq!(
        exchange_json["issued_token_type"],
        "urn:ietf:params:oauth:token-type:access_token"
    );
    let exchanged_token = exchange_json["access_token"].as_str().unwrap();
    let claims = decode_claims(&state, exchanged_token);
    assert_eq!(claims.sub.as_deref(), Some("service:service-client"));
    assert_eq!(claims.extra["act"]["sub"], "service:introspection-client");
    assert_eq!(claims.extra["act"]["client_id"], "introspection-client");
    assert_eq!(claims.extra["act"]["scope"], "actor");

    let introspection = post_introspect(
        app,
        &state.paths.introspect,
        format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(exchanged_token)
        ),
    )
    .await;
    assert_eq!(introspection["act"]["sub"], "service:introspection-client");
    assert_eq!(introspection["act"]["client_id"], "introspection-client");
    assert_eq!(introspection["act"]["scope"], "actor");
}

#[tokio::test]
async fn token_exchange_rejects_foreign_realm_tokens() {
    // RFC 8693 section 2.1: grant enablement is not cross-realm trust. Local
    // subject and actor tokens must belong to the exchange client realm.
    let mut config = test_helpers::test_config();
    for (id, issuer, format) in [
        (
            "foreign-jwt",
            "https://foreign.example.com",
            TokenFormat::Jwt,
        ),
        (
            "foreign-opaque",
            "https://opaque.example.com",
            TokenFormat::Opaque,
        ),
    ] {
        let mut realm = config.realms[0].clone();
        realm.id = id.to_string();
        realm.issuer = issuer.to_string();
        realm.protocols.oauth.tokens.access_token_format = format;
        config.realms.push(realm);
    }
    let (app, token_path, state) = setup_with_config(config).await;
    for (realm_id, issuer) in [
        ("foreign-jwt", "https://foreign.example.com"),
        ("foreign-opaque", "https://opaque.example.com"),
    ] {
        state
            .repo
            .create_realm(&"tenant-1".into(), &realm_id.into(), issuer, None)
            .await
            .unwrap();
        let mut client =
            client_credentials_client(&format!("{realm_id}-service"), "client_secret_post");
        client.realm_id = realm_id.to_string();
        state.repo.create_client(&client).await.unwrap();
    }

    let foreign_jwt = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=foreign-jwt-service&client_secret=secret&scope=api",
    )
    .await;
    let foreign_opaque = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=foreign-opaque-service&client_secret=secret&scope=api",
    )
    .await;
    assert!(foreign_opaque.starts_with("oat_"));
    let own_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=exchange-client&client_secret=secret&scope=api%20payments",
    )
    .await;

    // Foreign JWT and opaque subjects are rejected without issuing.
    for subject in [&foreign_jwt, &foreign_opaque] {
        let status = post_token_status(
            app.clone(),
            &token_path,
            format!(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=payments",
                urlencoding::encode(subject)
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    // A same-realm subject with a foreign actor is rejected as well.
    let status = post_token_status(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&actor_token_type=urn:ietf:params:oauth:token-type:access_token&actor_token={}&scope=delegated",
            urlencoding::encode(&own_token),
            urlencoding::encode(&foreign_jwt)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Same-realm exchange of an owned subject still succeeds: the gate is a boundary, not a block.
    let status = post_token_status(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token={}&scope=payments",
            urlencoding::encode(&own_token)
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Rejected inputs stay live: neither foreign record was revoked.
    let foreign_jwt_jti = decode_claims(&state, &foreign_jwt).jti.unwrap();
    for jti in [
        foreign_jwt_jti,
        foreign_opaque.strip_prefix("oat_").unwrap().to_string(),
    ] {
        let record = state.repo.get_access_token(&jti).await.unwrap().unwrap();
        assert!(!record.revoked);
    }
}

#[tokio::test]
async fn client_credentials_rejects_scope_outside_any_target_ceiling() {
    // RFC 8707 section 2.2: each target's scope list is its own ceiling, so
    // adding a permissive target must not widen a restrictive one.
    let (app, token_path, _) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![
            OAuthResourceServerConfig {
                audience: "api://reader".to_string(),
                resources: Vec::new(),
                scopes: vec!["read".to_string()],
                introspection_client_ids: Vec::new(),
                token_exchange_requester_client_ids: Vec::new(),
                require_sender_constraint: false,
                high_risk: false,
            },
            OAuthResourceServerConfig {
                audience: "api://admin".to_string(),
                resources: Vec::new(),
                scopes: vec!["admin".to_string()],
                introspection_client_ids: Vec::new(),
                token_exchange_requester_client_ids: Vec::new(),
                require_sender_constraint: false,
                high_risk: false,
            },
        ]
    })
    .await;
    let status = post_token_status(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=admin&audience=api%3A%2F%2Freader".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let status = post_token_status(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=admin&audience=api%3A%2F%2Freader%20api%3A%2F%2Fadmin".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let status = post_token_status(
        app,
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=admin&audience=api%3A%2F%2Fadmin".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn jwt_bearer_does_not_inherit_client_asserted_auth_context() {
    // A client-signed assertion proves the client's identity; it is not a user
    // authentication event, so none of its auth_time/acr/amr context is inherited.
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![
            unrestricted_server("api://workload", &[]),
            unrestricted_server("api://payments", &["https://api.example.com/payments"]),
        ]
    })
    .await;
    let now = util::now_seconds();
    let token_url = format!("https://id.example.com{token_path}");
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let assertion = |iss: &str, jti: &str, iat: Option<u64>, auth_time: Option<u64>| {
        let mut payload = serde_json::json!({
            "iss": iss,
            "sub": "workload-123",
            "aud": token_url,
            "exp": now + 300,
            "jti": jti,
        });
        if let Some(iat) = iat {
            payload["iat"] = serde_json::json!(iat);
        }
        if let Some(auth_time) = auth_time {
            payload["auth_time"] = serde_json::json!(auth_time);
        }
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap()
    };
    let token_for = |assertion: String| {
        post_token_json(
            app.clone(),
            &token_path,
            format!(
                "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-client&client_secret=secret&assertion={}&audience=api://workload&scope=workload",
                urlencoding::encode(&assertion)
            ),
        )
    };
    // Even an explicit auth_time from the client assertion is not inherited.
    let json = token_for(assertion(
        "jwt-bearer-client",
        "auth-time-old",
        Some(now),
        Some(now - 3600),
    ))
    .await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert!(
        !claims.extra.contains_key("auth_time"),
        "client-asserted auth_time must not be inherited"
    );
    // Present iat without auth_time, and neither claim, both omit auth_time.
    for (jti, iat) in [
        ("auth-time-no-time", Some(now)),
        ("auth-time-no-claims", None),
    ] {
        let json = token_for(assertion("jwt-bearer-client", jti, iat, None)).await;
        let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
        assert!(
            !claims.extra.contains_key("auth_time"),
            "{jti} must omit auth_time"
        );
    }
    // The shared JWT-as-subject exchange path is also client-controlled.
    let exchange_assertion = assertion(
        "exchange-client",
        "auth-time-exchange",
        Some(now),
        Some(now - 3600),
    );
    let json = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:jwt&subject_token={}&audience=api://payments&resource=https%3A%2F%2Fapi.example.com%2Fpayments&scope=payments",
            urlencoding::encode(&exchange_assertion)
        ),
    )
    .await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert!(
        !claims.extra.contains_key("auth_time"),
        "client-asserted auth_time must not be inherited by token exchange"
    );
}

#[tokio::test]
async fn jwt_bearer_client_assertion_cannot_supply_phishing_resistant_context() {
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![unrestricted_server("api://workload", &[])]
    })
    .await;
    let now = util::now_seconds();
    let token_url = format!("https://id.example.com{token_path}");
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let payload = serde_json::json!({
        "iss": "jwt-bearer-client",
        "sub": "workload-123",
        "aud": token_url,
        "exp": now + 300,
        "iat": now,
        "jti": "jwt-bearer-phr-context",
        "auth_time": now - 3600,
        "acr": "phr",
        "amr": ["webauthn"],
    });
    let assertion =
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap();
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-client&client_secret=secret&assertion={}&audience=api://workload&scope=workload",
        urlencoding::encode(&assertion)
    );
    let json = post_token_json(app.clone(), &token_path, body).await;
    let access_token = json["access_token"].as_str().unwrap();
    let claims = decode_claims(&state, access_token);
    assert!(!claims.extra.contains_key("auth_time"));
    assert!(!claims.extra.contains_key("acr"));
    assert!(!claims.extra.contains_key("amr"));
    let jti = claims.jti.as_deref().expect("access token jti");
    let record = state.repo.get_access_token(jti).await.unwrap().unwrap();
    assert!(record.acr.is_none());
    assert!(record.amr.is_empty());
    // The challenge inspects the stored record; a client-asserted `phr` cannot
    // satisfy the default phishing-resistant requirement.
    let (status, body) = post_json(
        app,
        "/oauth2/challenge",
        serde_json::json!({ "access_token": access_token }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
}

#[tokio::test]
async fn token_exchange_rejects_unknown_subject_token() {
    let (app, token_path, _) = setup().await;

    let exchange_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=exchange-client&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:access_token&subject_token=oat_missing-jti",
        ))
        .unwrap();
    let response = app.oneshot(exchange_request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn jwt_bearer_grant_validates_assertion_and_uses_subject() {
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![unrestricted_server("api://workload", &[])]
    })
    .await;
    let now = util::now_seconds();
    let token_url = format!("https://id.example.com{token_path}");
    let mut extra = HashMap::new();
    extra.insert("acr".to_string(), serde_json::json!("urn:qid:acr:workload"));
    extra.insert("amr".to_string(), serde_json::json!(["jwt"]));
    extra.insert(
        "cnf".to_string(),
        serde_json::json!({ "jkt": "workload-key-thumbprint" }),
    );
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let payload = serde_json::json!({
        "iss": "jwt-bearer-client",
        "sub": "workload-123",
        "aud": token_url,
        "exp": now + 300,
        "nbf": now - 1,
        "iat": now,
        "jti": "jwt-bearer-valid",
        "acr": extra["acr"],
        "amr": extra["amr"],
        "cnf": extra["cnf"],
    });
    let assertion =
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap();

    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-client&client_secret=secret&assertion={}&audience=api://workload&scope=workload",
        urlencoding::encode(&assertion)
    );
    let response = post_form(app, &token_path, body).await;
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let access_token = json["access_token"].as_str().unwrap();
    let claims = decode_claims(&state, access_token);
    assert!(claims.sub.as_deref().unwrap().starts_with("jwt:v1:"));
    assert_eq!(claims.aud_primary(), Some("api://workload"));
    assert_eq!(claims.extra["client_id"], "jwt-bearer-client");
    assert_eq!(claims.extra["scope"], "workload");
    assert!(!claims.extra.contains_key("acr"));
    assert!(!claims.extra.contains_key("amr"));
    assert_eq!(
        claims.extra["cnf"],
        serde_json::json!({ "jkt": "workload-key-thumbprint" })
    );
}

#[tokio::test]
async fn jwt_bearer_grant_rejects_assertion_with_duplicate_header_member() {
    let (app, token_path, _) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![unrestricted_server("api://workload", &[])]
    })
    .await;
    let now = util::now_seconds();
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let payload = serde_json::json!({
        "iss": "jwt-bearer-client",
        "sub": "workload-123",
        "aud": format!("https://id.example.com{token_path}"),
        "exp": now + 300,
        "jti": "jwt-bearer-duplicate-header",
    });
    let signed =
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap();
    let (header, rest) = signed.split_once('.').unwrap();
    let header_json = String::from_utf8(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header)
            .unwrap(),
    )
    .unwrap();
    // The last `alg` would still verify: without the strict pre-check, the
    // competing first value would be silently discarded.
    let duplicate =
        header_json.replacen("\"alg\":\"ES256\"", "\"alg\":\"none\",\"alg\":\"ES256\"", 1);
    assert_ne!(duplicate, header_json, "signed header must carry an alg");
    let duplicate_header =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(duplicate.as_bytes());
    let assertion = format!("{duplicate_header}.{rest}");
    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-client&client_secret=secret&assertion={}&audience=api://workload&scope=workload",
        urlencoding::encode(&assertion)
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");
}

#[tokio::test]
async fn jwt_bearer_grant_rejects_empty_cnf_for_sender_constrained_audience() {
    let (app, token_path, _) = setup_with_oauth(|oauth| {
        let mut target = test_server("api://workload", &["workload"], "unused");
        target.require_sender_constraint = true;
        oauth.resource_servers = vec![target];
    })
    .await;

    let assertion_for = |cnf: serde_json::Value, jti: &str| {
        let now = util::now_seconds();
        let token_url = format!("https://id.example.com{token_path}");
        let (private_pem, jwk) = dpop_private_pem_and_jwk();
        let payload = serde_json::json!({
            "iss": "jwt-bearer-client",
            "sub": "workload-123",
            "aud": token_url,
            "exp": now + 300,
            "nbf": now - 1,
            "iat": now,
            "jti": jti,
            "cnf": cnf,
        });
        sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "JWT", &payload).unwrap()
    };
    let form = |assertion: String| {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-client&client_secret=secret&assertion={}&audience=api://workload&scope=workload",
            urlencoding::encode(&assertion)
        )
    };

    let empty_cnf = assertion_for(serde_json::json!({}), "jwt-bearer-empty-cnf");
    let response = post_form(app.clone(), &token_path, form(empty_cnf)).await;
    let status = response.status();
    let body = json_body(response).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body["error"].as_str().is_some());
    assert!(body.get("access_token").is_none());

    let usable_cnf = assertion_for(
        serde_json::json!({ "jkt": "workload-key-thumbprint" }),
        "jwt-bearer-constrained-cnf",
    );
    let response = post_form(app, &token_path, form(usable_cnf)).await;
    let status = response.status();
    assert_eq!(status, StatusCode::OK);
    let body = json_body(response).await;
    assert!(body["access_token"].as_str().is_some());
}

#[tokio::test]
async fn jwt_bearer_grant_rejects_wrong_audience() {
    let (app, token_path, state) = setup().await;
    let now = util::now_seconds();
    let assertion = state
        .signer
        .sign(&JwtClaims {
            iss: Some("https://issuer.example.com".to_string()),
            sub: Some("workload-123".to_string()),
            aud: Some(Audience::single(
                "https://id.example.com/not-token".to_string(),
            )),
            exp: Some((now + 300) as usize),
            nbf: Some(now as usize),
            iat: Some(now as usize),
            jti: Some("jwt-bearer-wrong-aud".to_string()),
            extra: HashMap::new(),
        })
        .unwrap();

    let body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id=jwt-bearer-client&client_secret=secret&assertion={}",
        urlencoding::encode(&assertion)
    );
    let response = post_form(app, &token_path, body).await;
    let status = response.status();
    let body = json_body(response).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant");
}

#[tokio::test]
async fn client_credentials_grant_rejects_wrong_client_auth_method() {
    let (app, token_path, _) = setup().await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&scope=api",
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_credentials_enforces_registered_resource_server_policy() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    let mut payments = test_server("api://payments", &["payments"], "introspection-client");
    payments.high_risk = true;
    config.realms[0].protocols.oauth.resource_servers = vec![
        test_server("api://profile", &["api"], "introspection-client"),
        payments,
    ];
    let (app, token_path, state) = setup_with_config(config).await;

    let profile_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fprofile",
        ))
        .unwrap();
    let profile_response = app.clone().oneshot(profile_request).await.unwrap();
    assert_eq!(profile_response.status(), StatusCode::OK);
    let json = json_body(profile_response).await;
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.aud_primary(), Some("api://profile"));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/profile"])
    );

    let unknown_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Funknown",
        ))
        .unwrap();
    let unknown_response = app.clone().oneshot(unknown_request).await.unwrap();
    assert_eq!(unknown_response.status(), StatusCode::UNAUTHORIZED);

    let invalid_scope_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=payments&resource=https%3A%2F%2Fapi.example.com%2Fprofile",
        ))
        .unwrap();
    let invalid_scope_response = app.clone().oneshot(invalid_scope_request).await.unwrap();
    assert_eq!(invalid_scope_response.status(), StatusCode::BAD_REQUEST);

    let high_risk_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=payments&audience=api%3A%2F%2Fpayments",
        ))
        .unwrap();
    let high_risk_response = app.clone().oneshot(high_risk_request).await.unwrap();
    assert_eq!(high_risk_response.status(), StatusCode::UNAUTHORIZED);

    let dpop_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("resource-policy-dpop"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=payments&audience=api%3A%2F%2Fpayments",
        ))
        .unwrap();
    let dpop_response = app.oneshot(dpop_request).await.unwrap();
    let dpop_status = dpop_response.status();
    let bytes = dpop_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        dpop_status,
        StatusCode::OK,
        "DPoP resource policy response body: {}",
        String::from_utf8_lossy(&bytes)
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.aud_primary(), Some("api://payments"));
    assert!(claims.extra["cnf"]["jkt"].is_string());
}

#[tokio::test]
async fn public_client_credentials_grant_is_rejected() {
    let (app, token_path, _) = setup().await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=test-client&scope=api",
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "unauthorized_client");
}

#[tokio::test]
async fn dpop_client_credentials_binds_access_token_cnf() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, token_path, state) = setup_with_config(config).await;
    let proof = build_dpop_proof("dpop-proof-token-flow");
    let expected_jkt = qid_oauth::dpop::dpop_jkt_from_proof(&proof).unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();

    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "DPoP");
    let access_token = json["access_token"].as_str().unwrap();
    let claims = decode_claims(&state, access_token);
    assert_eq!(
        claims.extra["cnf"],
        serde_json::json!({"jkt": expected_jkt})
    );

    let introspection = post_introspect(
        app,
        &state.paths.introspect,
        format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(access_token)
        ),
    )
    .await;
    assert_eq!(
        introspection["cnf"],
        serde_json::json!({"jkt": expected_jkt})
    );
}

#[tokio::test]
async fn dpop_client_credentials_rejects_proof_when_disabled() {
    let (app, token_path, _) = setup().await;
    let proof = build_dpop_proof("dpop-disabled-token-flow");

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dpop_nonce_challenge_requires_nonce_retry() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.dpop.nonce = true;
    let (app, token_path, _) = setup_with_config(config).await;
    let first_proof = build_dpop_proof("dpop-nonce-first");

    let first_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", first_proof)
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();

    let first_response = app.clone().oneshot(first_request).await.unwrap();
    assert_eq!(first_response.status(), StatusCode::BAD_REQUEST);
    let nonce = first_response
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .expect("DPoP nonce challenge header should be present")
        .to_string();
    assert!(nonce.starts_with("dpop_nonce_"));
    let first_json = json_body(first_response).await;
    assert_eq!(first_json["error"], "use_dpop_nonce");
    assert!(first_json["error_description"].is_string());

    // A non-nonce failure in a nonce realm keeps its own error category.
    let wrong_secret_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "DPoP",
            build_dpop_proof_with_nonce("dpop-nonce-wrong-secret", Some(&nonce)),
        )
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=wrong&scope=api",
        ))
        .unwrap();
    let wrong_secret_response = app.clone().oneshot(wrong_secret_request).await.unwrap();
    assert_eq!(wrong_secret_response.status(), StatusCode::UNAUTHORIZED);
    let wrong_secret_json = json_body(wrong_secret_response).await;
    assert_ne!(wrong_secret_json["error"], "use_dpop_nonce");

    // The wrong-secret attempt consumed the first nonce; take a fresh one.
    let second_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("dpop-nonce-second"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let second_response = app.clone().oneshot(second_request).await.unwrap();
    assert_eq!(second_response.status(), StatusCode::BAD_REQUEST);
    let nonce = second_response
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .expect("second DPoP nonce challenge header should be present")
        .to_string();

    let proof = build_dpop_proof_with_nonce("dpop-nonce-retry", Some(&nonce));
    let retry_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof.clone())
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let retry_response = app.clone().oneshot(retry_request).await.unwrap();
    assert_eq!(retry_response.status(), StatusCode::OK);

    let replay_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof)
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let replay_response = app.clone().oneshot(replay_request).await.unwrap();
    assert_eq!(replay_response.status(), StatusCode::BAD_REQUEST);
    assert!(
        replay_response.headers().get("DPoP-Nonce").is_some(),
        "nonce replay failure should return a fresh challenge"
    );
    let replay_json = json_body(replay_response).await;
    assert_eq!(replay_json["error"], "use_dpop_nonce");
    assert!(replay_json["error_description"].is_string());

    // First challenge body carries the standard code plus the diagnostic text.
    let unknown_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "DPoP",
            build_dpop_proof_with_nonce("dpop-nonce-unknown", Some("dpop_nonce_bogus")),
        )
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let unknown_response = app.oneshot(unknown_request).await.unwrap();
    assert_eq!(unknown_response.status(), StatusCode::BAD_REQUEST);
    assert!(unknown_response.headers().get("DPoP-Nonce").is_some());
    let unknown_json = json_body(unknown_response).await;
    assert_eq!(unknown_json["error"], "use_dpop_nonce");
    assert!(unknown_json["error_description"].is_string());
}

#[tokio::test]
async fn duplicate_dpop_headers_are_rejected() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.dpop.enabled = true).await;
    let single = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("single-dpop-header-ok"))
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let single_response = app.clone().oneshot(single).await.unwrap();
    assert_eq!(single_response.status(), StatusCode::OK);

    let duplicate = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("duplicate-dpop-header-valid"))
        .header("DPoP", "second-proof")
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let duplicate_response = app.clone().oneshot(duplicate).await.unwrap();
    assert_eq!(duplicate_response.status(), StatusCode::BAD_REQUEST);
    let json = json_body(duplicate_response).await;
    assert_eq!(
        json["error"],
        "bad request: multiple DPoP headers are not allowed"
    );
    assert!(json.get("access_token").is_none());

    // A nonce realm must not relabel the header error as a nonce challenge.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.dpop.nonce = true;
    let (nonce_app, nonce_token_path, _) = setup_with_config(config).await;
    let duplicate_in_nonce_realm = Request::builder()
        .method(Method::POST)
        .uri(&nonce_token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "DPoP",
            build_dpop_proof("duplicate-dpop-header-nonce-realm"),
        )
        .header("DPoP", "second-proof")
        .body(Body::from(
            "grant_type=client_credentials&client_id=dpop-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let nonce_response = nonce_app.oneshot(duplicate_in_nonce_realm).await.unwrap();
    assert_eq!(nonce_response.status(), StatusCode::BAD_REQUEST);
    let nonce_json = json_body(nonce_response).await;
    assert_ne!(nonce_json["error"], "use_dpop_nonce");
    assert_eq!(
        nonce_json["error"],
        "bad request: multiple DPoP headers are not allowed"
    );
}

#[tokio::test]
async fn duplicate_authorization_headers_are_rejected_at_introspection() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://default",
        &[],
        "introspection-basic-client",
    )];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&client_credentials_client(
            "introspection-basic-client",
            "client_secret_basic",
        ))
        .await
        .unwrap();
    let token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
    )
    .await;
    let body = format!("token={}", urlencoding::encode(&token));
    let credentials =
        base64::engine::general_purpose::STANDARD.encode("introspection-basic-client:secret");

    let single = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {credentials}"))
        .body(Body::from(body.clone()))
        .unwrap();
    let single_response = app.clone().oneshot(single).await.unwrap();
    assert_eq!(single_response.status(), StatusCode::OK);
    assert_eq!(json_body(single_response).await["active"], true);

    let duplicate = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {credentials}"))
        .header("Authorization", "Bearer second-credential")
        .body(Body::from(body))
        .unwrap();
    let duplicate_response = app.oneshot(duplicate).await.unwrap();
    assert_eq!(duplicate_response.status(), StatusCode::UNAUTHORIZED);
    let json = json_body(duplicate_response).await;
    assert_eq!(
        json["error"],
        "unauthorized: ambiguous Authorization header"
    );
    assert!(json.get("active").is_none());
}

#[tokio::test]
async fn mtls_client_credentials_rejects_certificate_headers() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.mtls.enabled = true).await;
    let thumbprint_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("X-Client-Cert-Sha256", thumbprint_hex)
        .body(Body::from(
            "grant_type=client_credentials&client_id=mtls-client&scope=api",
        ))
        .unwrap();

    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mtls_client_credentials_rejects_unregistered_thumbprint() {
    let (app, token_path, _) = setup_with_oauth(|oauth| oauth.mtls.enabled = true).await;
    let wrong_thumbprint_hex = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("X-Client-Cert-Sha256", wrong_thumbprint_hex)
        .body(Body::from(
            "grant_type=client_credentials&client_id=mtls-client&scope=api",
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

async fn assert_mtls_client_credentials_with_pep_metadata(
    client_id: &str,
    duplicate_thumbprint: bool,
) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("qid-pep-adapter".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    let (app, token_path, state) = setup_with_config(config).await;
    let registered_thumbprint = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let adapter_auth = build_adapter_auth_token(
        &state,
        "egress-main",
        "qid-pep-adapter",
        registered_thumbprint,
    );

    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "x-qid-pep-adapter-authorization",
            format!("Bearer {adapter_auth}"),
        )
        .header("x-qid-mtls-x5t-s256", registered_thumbprint);
    if duplicate_thumbprint {
        builder = builder.header("x-qid-mtls-x5t-s256", "forged-certificate");
    }
    let request = builder
        .body(Body::from(format!(
            "grant_type=client_credentials&client_id={client_id}&scope=api"
        )))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    if duplicate_thumbprint {
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        return;
    }
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["token_type"], "Bearer");
    let claims = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(claims.extra["token_type"], "Bearer");
    assert_eq!(claims.extra["cnf"]["x5t#S256"], registered_thumbprint);
    assert!(claims.extra["cnf"]["jkt"].is_null());
}

#[tokio::test]
async fn mtls_client_credentials_accepts_authenticated_pep_metadata() {
    assert_mtls_client_credentials_with_pep_metadata("mtls-client", false).await;
}

#[tokio::test]
async fn self_signed_mtls_client_credentials_accepts_authenticated_pep_metadata() {
    assert_mtls_client_credentials_with_pep_metadata("self-signed-mtls-client", false).await;
}

#[tokio::test]
async fn mtls_client_credentials_rejects_duplicate_thumbprint_headers() {
    assert_mtls_client_credentials_with_pep_metadata("mtls-client", true).await;
}

#[tokio::test]
async fn mtls_bound_token_introspects_without_presented_certificate() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].protocols.oauth.introspection.jwt_response = true;
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("qid-pep-adapter".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, token_path, state) = setup_with_config(config).await;
    let registered_thumbprint = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let adapter_auth = build_adapter_auth_token(
        &state,
        "egress-main",
        "qid-pep-adapter",
        registered_thumbprint,
    );

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header(
            "x-qid-pep-adapter-authorization",
            format!("Bearer {adapter_auth}"),
        )
        .header("x-qid-mtls-x5t-s256", registered_thumbprint)
        .body(Body::from(
            "grant_type=client_credentials&client_id=mtls-client&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let json = json_body(token_response).await;
    let access_token = json["access_token"].as_str().unwrap().to_string();
    assert_eq!(json["token_type"], "Bearer");
    let issued_claims = decode_claims(&state, &access_token);
    assert_eq!(
        issued_claims.extra["cnf"]["x5t#S256"],
        serde_json::Value::String(registered_thumbprint.to_string())
    );

    // RFC 8705 section 3.2: the introspection caller authenticates as a
    // resource server and receives cnf.x5t#S256 as metadata. The inspected
    // token's certificate is not presented on this call; comparison happens
    // at the protected resource.
    let introspection = post_introspect(
        app.clone(),
        &state.paths.introspect,
        format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(&access_token)
        ),
    )
    .await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["client_id"], "mtls-client");
    assert_eq!(
        introspection["cnf"]["x5t#S256"],
        serde_json::Value::String(registered_thumbprint.to_string())
    );

    let jwt_body = format!(
        "token={}&client_id=introspection-client&client_secret=secret&response_format=jwt",
        urlencoding::encode(&access_token)
    );
    let jwt_response = post_form(app, &state.paths.introspect, jwt_body).await;
    assert_eq!(jwt_response.status(), StatusCode::OK);
    let jwt_introspection = json_body(jwt_response).await;
    assert_eq!(jwt_introspection["active"], true);
    assert_eq!(
        jwt_introspection["cnf"]["x5t#S256"],
        serde_json::Value::String(registered_thumbprint.to_string())
    );
    let token_introspection = jwt_introspection["token_introspection"]
        .as_str()
        .expect("JWT introspection response should be present");
    let claims = decode_claims(&state, token_introspection);
    assert_eq!(claims.aud_primary(), Some("introspection-client"));
    assert_eq!(
        claims.extra["cnf"]["x5t#S256"],
        serde_json::Value::String(registered_thumbprint.to_string())
    );
}

/// Issue a refresh family for a registered resource-server audience so the
/// audience policy can be changed between issuance and refresh.
async fn refresh_audience_fixture() -> (
    Router,
    String,
    Arc<SharedState<SqlRepository>>,
    QidConfig,
    String,
    String,
) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://refresh",
        &["api"],
        "introspection-client",
    )];
    let (app, token_path, state) = setup_with_config(config.clone()).await;
    let code = "refresh-audience-code";
    let verifier = "d1e2f3a4b5c60718293a4b5c6d7e8f9012345678abcdef";
    create_user_with_code(
        &state,
        "refresh-audience-user",
        code,
        verifier,
        vec!["api".to_string()],
        None,
        None,
        vec![],
        vec!["https://api.example.com/refresh".to_string()],
    )
    .await;
    let issued = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(verifier)
        ),
    )
    .await;
    let refresh_token = issued["refresh_token"].as_str().unwrap().to_string();
    let family_id = decode_claims(&state, &refresh_token).extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    let family = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(family.audience, ["api://refresh"]);
    assert_eq!(family.resource, ["https://api.example.com/refresh"]);
    (app, token_path, state, config, refresh_token, family_id)
}

fn refresh_body(refresh_token: &str) -> String {
    format!(
        "grant_type=refresh_token&client_id=test-client&refresh_token={}",
        urlencoding::encode(refresh_token)
    )
}

/// Rebuild the endpoint over the same storage and keys with a changed realm
/// policy, as an operator reload would.
fn app_with_changed_config(config: QidConfig, state: &Arc<SharedState<SqlRepository>>) -> Router {
    let changed = Arc::new(
        SharedState::new(
            config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    qid_oauth::routes(&changed.paths, changed.config.server.max_dcr_request_bytes)
        .with_state(changed)
}

#[tokio::test]
async fn refresh_rejects_removed_audience_without_consuming() {
    let (app, token_path, state, config, refresh_token, family_id) =
        refresh_audience_fixture().await;
    let before = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    let mut changed = config;
    changed.realms[0].protocols.oauth.resource_servers.clear();
    let status = post_token_status(
        app_with_changed_config(changed, &state),
        &token_path,
        refresh_body(&refresh_token),
    )
    .await;
    assert!(status.is_client_error(), "{status:?}");
    let after = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    assert_eq!(after, before, "a rejected refresh must consume nothing");
    // The same refresh token is still live under the issuance configuration.
    let retry = post_form(app.clone(), &token_path, refresh_body(&refresh_token)).await;
    assert_eq!(retry.status(), StatusCode::OK);
}

#[tokio::test]
async fn refresh_requires_sender_constraint_added_after_issuance() {
    let (app, token_path, state, config, refresh_token, family_id) =
        refresh_audience_fixture().await;
    let before = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    let mut changed = config;
    changed.realms[0].protocols.oauth.resource_servers[0].require_sender_constraint = true;
    let status = post_token_status(
        app_with_changed_config(changed, &state),
        &token_path,
        refresh_body(&refresh_token),
    )
    .await;
    assert!(status.is_client_error(), "{status:?}");
    assert_eq!(
        state
            .repo
            .get_token_family(&family_id)
            .await
            .unwrap()
            .unwrap()
            .current_refresh_hash,
        before
    );
    let retry = post_form(app.clone(), &token_path, refresh_body(&refresh_token)).await;
    assert_eq!(retry.status(), StatusCode::OK);
}

#[tokio::test]
async fn refresh_keeps_registered_audience_when_config_is_unchanged() {
    let (app, token_path, state, _, refresh_token, family_id) = refresh_audience_fixture().await;
    let before = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    let response = post_form(app.clone(), &token_path, refresh_body(&refresh_token)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access = decode_claims(&state, json["access_token"].as_str().unwrap());
    assert_eq!(access.audiences(), ["api://refresh"]);
    assert_ne!(
        state
            .repo
            .get_token_family(&family_id)
            .await
            .unwrap()
            .unwrap()
            .current_refresh_hash,
        before
    );
}

#[tokio::test]
async fn refresh_keeps_implicit_client_audience_after_unrelated_server_registration() {
    // A family minted without any resource server has no target to re-resolve.
    // Registering an unrelated server later must not invalidate that lineage.
    let config = test_helpers::test_config();
    assert!(config.realms[0].protocols.oauth.resource_servers.is_empty());
    let (app, token_path, state) = setup_with_config(config.clone()).await;
    let code = "implicit-audience-code";
    let verifier = "f1e2d3c4b5a60718293a4b5c6d7e8f9012345678abcdef";
    create_user_with_code(
        &state,
        "implicit-audience-user",
        code,
        verifier,
        vec!["api".to_string()],
        None,
        None,
        vec![],
        Vec::new(),
    )
    .await;
    let issued = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(verifier)
        ),
    )
    .await;
    let refresh_token = issued["refresh_token"].as_str().unwrap().to_string();
    let family_id = decode_claims(&state, &refresh_token).extra["family_id"]
        .as_str()
        .unwrap()
        .to_string();
    let family = state
        .repo
        .get_token_family(&family_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(family.audience, ["test-client"]);
    assert!(family.resource.is_empty());

    let mut changed = config;
    changed.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://added-later",
        &["api"],
        "introspection-client",
    )];
    let response = post_form(
        app_with_changed_config(changed, &state),
        &token_path,
        refresh_body(&refresh_token),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let access = decode_claims(
        &state,
        json_body(response).await["access_token"].as_str().unwrap(),
    );
    assert_eq!(access.aud_primary(), Some("test-client"));
}

#[tokio::test]
async fn pkce_code_redeems_without_redirect_uri_and_wrong_one_still_fails() {
    // OAuth 2.1 draft redemption omits redirect_uri and relies on the
    // PKCE verifier; a supplied value must still match exactly.
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth
            .oauth2_1_code_redemption_client_ids
            .push("test-client".to_string());
    })
    .await;
    let code = "omit-redirect-code-1";
    let verifier = "e1f2a3b4c5d60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "omit-redirect-user",
        code,
        verifier,
        vec!["read".to_string()],
        Some(1234),
        None,
        vec!["pwd".to_string()],
        Vec::new(),
    )
    .await;
    let redeem = |extra: &str| {
        Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={}&client_id=test-client&code_verifier={}{}",
                urlencoding::encode(code),
                urlencoding::encode(verifier),
                extra,
            )))
            .unwrap()
    };
    // Wrong supplied redirect_uri: rejected, and the code is not spent.
    let response = app
        .clone()
        .oneshot(redeem(
            "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fwrong",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_grant");
    // Omitted redirect_uri with the PKCE verifier: redeemed.
    let response = app.clone().oneshot(redeem("")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn ordinary_pkce_client_still_requires_redirect_uri() {
    let (app, token_path, state) = setup_with_oauth(|_oauth| {}).await;
    let code = "ordinary-pkce-redirect-code";
    let verifier = "e1f2a3b4c5d60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "ordinary-pkce-redirect-user",
        code,
        verifier,
        vec!["read".to_string()],
        Some(1234),
        None,
        vec!["pwd".to_string()],
        Vec::new(),
    )
    .await;
    let redeem = |include_redirect: bool| {
        let redirect = if include_redirect {
            "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback"
        } else {
            ""
        };
        Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={}&client_id=test-client&code_verifier={}{}",
                urlencoding::encode(code),
                urlencoding::encode(verifier),
                redirect,
            )))
            .unwrap()
    };
    let response = app.clone().oneshot(redeem(false)).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"], "invalid_grant");
    let response = app.clone().oneshot(redeem(true)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn non_pkce_code_without_redirect_uri_still_rejected() {
    // RFC 6749 shape kept for codes without a PKCE challenge: omission
    // fails as an invalid code, the exact redirect_uri still redeems.
    let (app, token_path, state) = setup_with_oauth(|_oauth| {}).await;
    state
        .repo
        .create_user(&User {
            id: "omit-nonpkce-user".to_string(),
            realm_id: "test".to_string(),
            email: Some("omit-nonpkce-user@example.com".to_string()),
            email_verified: true,
            display_name: Some("omit-nonpkce-user".to_string()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let code = "omit-nonpkce-code-1";
    state
        .repo
        .create_authorization_code(&AuthorizationCode {
            client_registration_id: Some("client-test-client".into()),
            id_token_verified_claims: None,
            userinfo_verified_claims: None,
            code_hash: util::sha256_base64url(code),
            client_id: "test-client".to_string(),
            user_id: "omit-nonpkce-user".to_string(),
            realm_id: "test".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            state: None,
            nonce: None,
            auth_time: Some(1234),
            acr: None,
            amr: vec!["pwd".to_string()],
            code_challenge: None,
            code_challenge_method: None,
            scopes: vec!["read".to_string()],
            resource: Vec::new(),
            authorization_details: None,
            expires_at: util::now_seconds() + 300,
            used: false,
            created_at: util::now_seconds(),
            session_id: None,
            dpop_jkt: None,
        })
        .await
        .unwrap();
    let redeem = |extra: &str| {
        Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={}&client_id=test-client{}",
                urlencoding::encode(code),
                extra,
            )))
            .unwrap()
    };
    let response = app.clone().oneshot(redeem("")).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["error"], "invalid_grant");
    let response = app
        .clone()
        .oneshot(redeem(
            "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn refresh_preserves_original_scope_ceiling() {
    // RFC 6749 section 6: omitted scope means the original grant, explicit
    // scope must be a subset, and the replacement refresh token keeps the
    // original ceiling. The realm default must never widen a grant.
    let (app, token_path, state) =
        setup_with_oauth(|oauth| oauth.default_scope = "write".to_string()).await;
    let code = "scope-ceiling-code-1";
    let code_verifier = "e1f2a3b4c5d60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "scope-ceiling-user",
        code,
        code_verifier,
        vec!["read".to_string(), "profile".to_string()],
        Some(1234),
        None,
        vec!["pwd".to_string()],
        Vec::new(),
    )
    .await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(code_verifier)
        )))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    assert_eq!(token_json["scope"], "read profile");
    let refresh_1 = token_json["refresh_token"].as_str().unwrap().to_string();

    // Omitted scope must issue the original grant, not the realm default.
    let refresh_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&refresh_1)
        )))
        .unwrap();
    let refresh_response = app.clone().oneshot(refresh_request).await.unwrap();
    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refresh_json = json_body(refresh_response).await;
    assert_eq!(refresh_json["scope"], "read profile");
    let access_1 = refresh_json["access_token"].as_str().unwrap().to_string();
    let claims_1 = decode_claims(&state, &access_1);
    assert_eq!(
        claims_1.extra["scope"],
        serde_json::Value::String("read profile".to_string())
    );
    let stored_jti_1 = claims_1.jti.clone().unwrap();
    let stored_1 = state
        .repo
        .get_access_token(&stored_jti_1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored_1.scopes,
        vec!["read".to_string(), "profile".to_string()]
    );
    let refresh_2 = refresh_json["refresh_token"].as_str().unwrap().to_string();

    // Explicit subset narrows this access token but must not shrink the family.
    let narrow_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}&scope=read",
            urlencoding::encode(&refresh_2)
        )))
        .unwrap();
    let narrow_response = app.clone().oneshot(narrow_request).await.unwrap();
    assert_eq!(narrow_response.status(), StatusCode::OK);
    let narrow_json = json_body(narrow_response).await;
    assert_eq!(narrow_json["scope"], "read");
    let refresh_3 = narrow_json["refresh_token"].as_str().unwrap().to_string();

    // Omitted scope after narrowing must return the full original ceiling.
    let full_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&refresh_3)
        )))
        .unwrap();
    let full_response = app.clone().oneshot(full_request).await.unwrap();
    assert_eq!(full_response.status(), StatusCode::OK);
    let full_json = json_body(full_response).await;
    assert_eq!(full_json["scope"], "read profile");
    let refresh_4 = full_json["refresh_token"].as_str().unwrap().to_string();

    // Requesting a scope outside the original grant must fail without
    // consuming the current refresh token.
    let exceed_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}&scope=write",
            urlencoding::encode(&refresh_4)
        )))
        .unwrap();
    let exceed_response = app.clone().oneshot(exceed_request).await.unwrap();
    assert_eq!(exceed_response.status(), StatusCode::BAD_REQUEST);
    let exceed_json = json_body(exceed_response).await;
    assert_eq!(exceed_json["error"], "invalid_scope", "{exceed_json}");

    let retry_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&refresh_4)
        )))
        .unwrap();
    let retry_response = app.oneshot(retry_request).await.unwrap();
    assert_eq!(retry_response.status(), StatusCode::OK);
    let retry_json = json_body(retry_response).await;
    assert_eq!(retry_json["scope"], "read profile");
}

#[tokio::test]
async fn refresh_preserves_original_authentication_context() {
    // RFC 9068 section 2.2.1: auth_time/acr/amr are fixed across all access
    // tokens deriving from an authorization response, including refresh.
    // Refresh must not manufacture a recent auth_time or drop assurance.
    let (app, token_path, state) = setup().await;
    let original_auth_time = util::now_seconds() - 3600;
    let code = "auth-context-code-1";
    let code_verifier = "f1e2d3c4b5a69788796a5b4c3d2e1f0012345678abc";
    create_user_with_code(
        &state,
        "auth-context-user",
        code,
        code_verifier,
        vec!["openid".to_string()],
        Some(original_auth_time),
        Some("urn:qid:acr:password".to_string()),
        vec!["pwd".to_string()],
        Vec::new(),
    )
    .await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(code_verifier)
        )))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let first_access = token_json["access_token"].as_str().unwrap().to_string();
    let first_claims = decode_claims(&state, &first_access);
    assert_eq!(
        first_claims.extra["auth_time"],
        serde_json::json!(original_auth_time)
    );
    assert_eq!(
        first_claims.extra["acr"],
        serde_json::json!("urn:qid:acr:password")
    );
    assert_eq!(first_claims.extra["amr"], serde_json::json!(["pwd"]));
    let first_iat = first_claims.iat.unwrap();
    let refresh_1 = token_json["refresh_token"].as_str().unwrap().to_string();

    let refresh_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&refresh_1)
        )))
        .unwrap();
    let refresh_response = app.oneshot(refresh_request).await.unwrap();
    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refresh_json = json_body(refresh_response).await;
    let second_access = refresh_json["access_token"].as_str().unwrap().to_string();
    let second_claims = decode_claims(&state, &second_access);
    assert_eq!(
        second_claims.extra["auth_time"],
        serde_json::json!(original_auth_time)
    );
    assert_eq!(
        second_claims.extra["acr"],
        serde_json::json!("urn:qid:acr:password")
    );
    assert_eq!(second_claims.extra["amr"], serde_json::json!(["pwd"]));
    let second_iat = second_claims.iat.unwrap();
    assert!(
        second_iat >= first_iat,
        "refreshed token must advance issuance, got {second_iat} < {first_iat}"
    );
    let stored_jti = second_claims.jti.clone().unwrap();
    let stored = state
        .repo
        .get_access_token(&stored_jti)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.auth_time, Some(original_auth_time));
    assert_eq!(stored.acr.as_deref(), Some("urn:qid:acr:password"));
    assert_eq!(stored.amr, vec!["pwd".to_string()]);
}

#[tokio::test]
async fn refresh_omits_unknown_authentication_context_without_inventing_time() {
    // Legacy/unknown context: omit unavailable claims, never synthesize now.
    let (app, token_path, state) = setup().await;
    let code = "auth-unknown-code-1";
    let code_verifier = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "auth-unknown-user",
        code,
        code_verifier,
        vec!["openid".to_string()],
        None,
        None,
        Vec::new(),
        Vec::new(),
    )
    .await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(code_verifier)
        )))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let first_access = token_json["access_token"].as_str().unwrap().to_string();
    let first_claims = decode_claims(&state, &first_access);
    assert!(
        !first_claims.extra.contains_key("auth_time"),
        "unknown auth_time must be omitted, got {:?}",
        first_claims.extra.get("auth_time")
    );
    assert!(!first_claims.extra.contains_key("acr"));
    assert!(!first_claims.extra.contains_key("amr"));
    let refresh_1 = token_json["refresh_token"].as_str().unwrap().to_string();

    let refresh_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&refresh_1)
        )))
        .unwrap();
    let refresh_response = app.oneshot(refresh_request).await.unwrap();
    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refresh_json = json_body(refresh_response).await;
    let second_access = refresh_json["access_token"].as_str().unwrap().to_string();
    let second_claims = decode_claims(&state, &second_access);
    assert!(!second_claims.extra.contains_key("auth_time"));
    assert!(!second_claims.extra.contains_key("acr"));
    assert!(!second_claims.extra.contains_key("amr"));
}

#[tokio::test]
async fn refresh_preserves_authentication_context_for_opaque_tokens() {
    // Opaque counterpart: stored records and introspection carry the original
    // auth_time/acr/amr across refresh with advancing issuance.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.tokens.access_token_format = TokenFormat::Opaque;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, token_path, state) = setup_with_config(config).await;
    let original_auth_time = util::now_seconds() - 3600;
    let code = "auth-opaque-code-1";
    let code_verifier = "b1c2d3e4f5a60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "auth-opaque-user",
        code,
        code_verifier,
        vec!["openid".to_string()],
        Some(original_auth_time),
        Some("urn:qid:acr:password".to_string()),
        vec!["pwd".to_string()],
        vec!["https://api.example.com/default".to_string()],
    )
    .await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(code_verifier)
        )))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let first_opaque = token_json["access_token"].as_str().unwrap().to_string();
    assert!(first_opaque.starts_with("oat_"));
    let first_jti = qid_oauth::endpoints::decode_opaque_access_token(&first_opaque).unwrap();
    let first_stored = state
        .repo
        .get_access_token(first_jti)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_stored.auth_time, Some(original_auth_time));
    let refresh_1 = token_json["refresh_token"].as_str().unwrap().to_string();

    let refresh_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&refresh_1)
        )))
        .unwrap();
    let refresh_response = app.clone().oneshot(refresh_request).await.unwrap();
    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refresh_json = json_body(refresh_response).await;
    let second_opaque = refresh_json["access_token"].as_str().unwrap().to_string();
    assert!(second_opaque.starts_with("oat_"));
    let second_jti = qid_oauth::endpoints::decode_opaque_access_token(&second_opaque).unwrap();
    let second_stored = state
        .repo
        .get_access_token(second_jti)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second_stored.auth_time, Some(original_auth_time));
    assert_eq!(second_stored.acr.as_deref(), Some("urn:qid:acr:password"));
    assert_eq!(second_stored.amr, vec!["pwd".to_string()]);
    assert!(second_stored.issued_at >= first_stored.issued_at);

    let introspection = post_introspect(
        app,
        &state.paths.introspect,
        format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(&second_opaque)
        ),
    )
    .await;
    assert_eq!(introspection["active"], true);
    assert_eq!(
        introspection["auth_time"],
        serde_json::json!(original_auth_time)
    );
    assert_eq!(introspection["acr"], "urn:qid:acr:password");
    assert_eq!(introspection["amr"], serde_json::json!(["pwd"]));
}

#[tokio::test]
async fn refresh_rejects_cross_client_caller_without_consuming() {
    // RFC 6749 section 6: the authenticated caller must own the family.
    // A confidential refresh token must not redeem via another client's
    // authentication, whether by form, Basic, or unauthenticated public use.
    let (app, token_path, state) = setup().await;
    let code = "cross-client-code-1";
    let code_verifier = "c1d2e3f4a5b60718293a4b5c6d7e8f9012345678abc";
    create_user_with_code(
        &state,
        "cross-client-user",
        code,
        code_verifier,
        vec!["openid".to_string()],
        Some(util::now_seconds() - 60),
        None,
        Vec::new(),
        Vec::new(),
    )
    .await;
    let mut foreign = client_credentials_client("foreign-refresh-client", "client_secret_post");
    foreign.grant_types = vec!["refresh_token".to_string()];
    state.repo.create_client(&foreign).await.unwrap();

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(code_verifier)
        )))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let owner_refresh = token_json["refresh_token"].as_str().unwrap().to_string();

    // Grant-authorized foreign caller by form credentials must fail without
    // consuming: the owner retry below would otherwise hit reuse detection.
    let foreign_form = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=foreign-refresh-client&client_secret=secret&refresh_token={}",
            urlencoding::encode(&owner_refresh)
        )))
        .unwrap();
    let foreign_form_response = app.clone().oneshot(foreign_form).await.unwrap();
    assert_eq!(foreign_form_response.status(), StatusCode::BAD_REQUEST);

    // Basic selection must win over a spoofed form client_id.
    let basic = base64::engine::general_purpose::STANDARD.encode("foreign-refresh-client:secret");
    let foreign_basic = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", format!("Basic {basic}"))
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&owner_refresh)
        )))
        .unwrap();
    let foreign_basic_response = app.clone().oneshot(foreign_basic).await.unwrap();
    assert_eq!(foreign_basic_response.status(), StatusCode::UNAUTHORIZED);

    // Owner public caller still succeeds: foreign attempts did not consume.
    let owner_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(&owner_refresh)
        )))
        .unwrap();
    let owner_response = app.oneshot(owner_request).await.unwrap();
    assert_eq!(owner_response.status(), StatusCode::OK);
}

#[tokio::test]
async fn opaque_client_credentials_token_introspects_and_revokes() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.tokens.access_token_format = TokenFormat::Opaque;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, token_path, state) = setup_with_config(config).await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=opaque-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();

    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access_token = json["access_token"].as_str().unwrap();
    assert!(access_token.starts_with("oat_oat_"));
    assert!(
        state.signer.decode_signature_only(access_token).is_err(),
        "opaque access token must not be a JWT"
    );

    let introspect_body = format!(
        "token={}&client_id=introspection-client&client_secret=secret",
        urlencoding::encode(access_token)
    );
    let introspect_response = post_form(
        app.clone(),
        &state.paths.introspect,
        introspect_body.clone(),
    )
    .await;
    assert_eq!(introspect_response.status(), StatusCode::OK);
    let introspection = json_body(introspect_response).await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["client_id"], "opaque-client");
    assert_eq!(introspection["scope"], "api");

    let revoke_body = format!(
        "token={}&client_id=opaque-client&client_secret=secret",
        urlencoding::encode(access_token)
    );
    let revoke_response = post_form(app.clone(), &state.paths.revoke, revoke_body).await;
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let introspect_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let introspect_response = app.oneshot(introspect_request).await.unwrap();
    assert_eq!(introspect_response.status(), StatusCode::OK);
    let introspection = json_body(introspect_response).await;
    assert_eq!(introspection["active"], false);
}

#[tokio::test]
async fn revocation_requires_client_auth_and_preserves_other_client_tokens() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, token_path, state) = setup_with_config(config).await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let access_token = token_json["access_token"].as_str().unwrap();

    let unauthenticated_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let unauthenticated_response = app.clone().oneshot(unauthenticated_request).await.unwrap();
    assert_eq!(unauthenticated_response.status(), StatusCode::UNAUTHORIZED);

    let wrong_client_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let wrong_client_response = app.clone().oneshot(wrong_client_request).await.unwrap();
    assert_eq!(wrong_client_response.status(), StatusCode::OK);

    let introspect_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let introspect_response = app.oneshot(introspect_request).await.unwrap();
    assert_eq!(introspect_response.status(), StatusCode::OK);
    let introspection = json_body(introspect_response).await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["client_id"], "service-client");
}

#[tokio::test]
async fn revocation_rejects_when_disabled() {
    let (app, token_path, state) = setup_with_oauth(|oauth| oauth.revocation.enabled = false).await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let access_token = token_json["access_token"].as_str().unwrap();

    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=service-client&client_secret=secret",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let revoke_response = app.oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn revocation_can_revoke_refresh_token_family() {
    let (app, token_path, state) = setup().await;
    let user = User {
        id: "revocation-user".to_string(),
        realm_id: "test".to_string(),
        email: Some("revocation@example.com".to_string()),
        email_verified: true,
        display_name: Some("Revocation User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    state.repo.create_user(&user).await.unwrap();

    let code = "refresh-revoke-code-123";
    let code_verifier = "d1c2b3a4e5f60718293a4b5c6d7e8f9012345678abc";
    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: util::sha256_base64url(code),
        client_id: "test-client".to_string(),
        user_id: "revocation-user".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: Some("state-refresh-revoke".to_string()),
        nonce: None,
        auth_time: Some(1234),
        acr: None,
        amr: vec!["pwd".to_string()],
        code_challenge: Some(util::sha256_base64url(code_verifier)),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: util::now_seconds() + 300,
        used: false,
        created_at: util::now_seconds(),
        session_id: None,
        dpop_jkt: None,
    };
    state
        .repo
        .create_authorization_code(&auth_code)
        .await
        .unwrap();

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=authorization_code&code={}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&client_id=test-client&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(code_verifier)
        )))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let refresh_token = token_json["refresh_token"].as_str().unwrap();

    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.revoke)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&token_type_hint=refresh_token&client_id=test-client",
            urlencoding::encode(refresh_token)
        )))
        .unwrap();
    let revoke_response = app.clone().oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let refresh_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(refresh_token)
        )))
        .unwrap();
    let refresh_response = app.oneshot(refresh_request).await.unwrap();
    assert_eq!(refresh_response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn jwt_introspection_response_requires_config_flag() {
    let (app, token_path, state) = setup().await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=introspection-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access_token = json["access_token"].as_str().unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-client&client_secret=secret&response_format=jwt",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn jwt_introspection_response_returns_signed_response_when_enabled() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.introspection.jwt_response = true;
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://default",
        &[],
        "introspection-jwt-client",
    )];
    let (app, token_path, state) = setup_with_config(config).await;

    let request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=introspection-jwt-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access_token = json["access_token"].as_str().unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=introspection-jwt-client&client_secret=secret&response_format=jwt",
            urlencoding::encode(access_token)
        )))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(json["active"], true);
    let token_introspection = json["token_introspection"].as_str().unwrap();
    let claims = decode_claims(&state, token_introspection);
    assert_eq!(claims.extra["active"], true);
    assert_eq!(claims.extra["client_id"], "introspection-jwt-client");
    assert_eq!(claims.extra["scope"], "api");
}

#[tokio::test]
async fn introspection_enforces_resource_server_policy() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.introspection.jwt_response = true;
    config.realms[0].protocols.oauth.resource_servers = vec![
        test_server("api://profile", &["api"], "introspection-client"),
        test_server("api://payments", &["payments"], "introspection-client"),
    ];
    let (app, token_path, state) = setup_with_config(config).await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fprofile",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let access_token = token_json["access_token"].as_str().unwrap();

    let unauthenticated_body = format!("token={}", urlencoding::encode(access_token));
    let unauthenticated_response =
        post_form(app.clone(), &state.paths.introspect, unauthenticated_body).await;
    assert_eq!(unauthenticated_response.status(), StatusCode::UNAUTHORIZED);

    let allowed_body = format!(
        "token={}&client_id=introspection-client&client_secret=secret&resource=https%3A%2F%2Fapi.example.com%2Fprofile&response_format=jwt",
        urlencoding::encode(access_token)
    );
    let allowed_response = post_form(app.clone(), &state.paths.introspect, allowed_body).await;
    assert_eq!(allowed_response.status(), StatusCode::OK);
    let introspection = json_body(allowed_response).await;
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["client_id"], "service-client");
    assert_eq!(introspection["scope"], "api");
    assert_eq!(introspection["aud"], serde_json::json!(["api://profile"]));
    assert_eq!(
        introspection["resource"],
        serde_json::json!(["https://api.example.com/profile"])
    );
    let token_introspection = introspection["token_introspection"].as_str().unwrap();
    let claims = decode_claims(&state, token_introspection);
    assert_eq!(claims.aud_primary(), Some("introspection-client"));
    assert_eq!(claims.extra["client_id"], "service-client");
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/profile"])
    );

    let wrong_resource_body = format!(
        "token={}&client_id=introspection-client&client_secret=secret&resource=https%3A%2F%2Fapi.example.com%2Fpayments",
        urlencoding::encode(access_token)
    );
    let wrong_resource_response =
        post_form(app, &state.paths.introspect, wrong_resource_body).await;
    assert_eq!(wrong_resource_response.status(), StatusCode::OK);
    let wrong_resource = json_body(wrong_resource_response).await;
    assert_eq!(wrong_resource["active"], false);
    assert!(wrong_resource.get("client_id").is_none());
}

#[tokio::test]
async fn introspection_unauthenticated_client_ids_do_not_consume_rate_limit() {
    const CALLER: &str = "introspection-rl-authenticated-caller";
    let (app, introspect_path, token) = setup_introspection_rate_limit_test(CALLER).await;

    // Attacker-chosen ids never reach the limiter: each request fails client
    // authentication, and no process-global key is allocated for any of them.
    for attempt in 0..61 {
        let body =
            format!("token={token}&client_id=unauthenticated-rl-{attempt}&client_secret=wrong");
        let response = post_form(app.clone(), &introspect_path, body).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}"
        );
    }

    // Repeating a real client's id without its secret must not spend that
    // client's budget either.
    for attempt in 0..61 {
        let body = format!("token={token}&client_id={CALLER}&client_secret=wrong");
        let response = post_form(app.clone(), &introspect_path, body).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}"
        );
    }

    let body = format!("token={token}&client_id={CALLER}&client_secret=secret");
    let response = post_form(app, &introspect_path, body).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["active"], true);
}

#[tokio::test]
async fn introspection_rate_limit_caps_authenticated_caller() {
    // A caller identity no other test uses: the limiter is process-wide.
    const CALLER: &str = "introspection-rl-capped-caller";
    let (app, introspect_path, token) = setup_introspection_rate_limit_test(CALLER).await;
    let body = format!("token={token}&client_id={CALLER}&client_secret=secret");

    for call in 1..=60 {
        let response = post_form(app.clone(), &introspect_path, body.clone()).await;
        assert_eq!(response.status(), StatusCode::OK, "call {call}");
        assert_eq!(json_body(response).await["active"], true, "call {call}");
    }
    let response = post_form(app, &introspect_path, body).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
}

/// Build an introspection caller with a dedicated limiter identity plus a token.
async fn setup_introspection_rate_limit_test(caller: &str) -> (Router, String, String) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], caller)];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&client_credentials_client(caller, "client_secret_post"))
        .await
        .unwrap();
    let access_token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
    )
    .await;
    (
        app,
        state.paths.introspect.clone(),
        urlencoding::encode(&access_token).to_string(),
    )
}

#[tokio::test]
async fn authorization_code_grant_succeeds() {
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![unrestricted_server(
            "api://code-flow",
            &["https://api.example.com"],
        )]
    })
    .await;

    // Prepare: create a user and an authorization code in the repository.
    let user = User {
        id: "test-user".to_string(),
        realm_id: "test".to_string(),
        email: Some("user@example.com".to_string()),
        email_verified: true,
        display_name: Some("Test User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    state.repo.create_user(&user).await.unwrap();

    let code = "test-auth-code-123";
    let code_hash = util::sha256_base64url(code);
    let code_verifier = "e9b6c8a7d5f4e3c2b1a0d9f8e7c6b5a4d3f2e1c0abc";
    let code_challenge = util::sha256_base64url(code_verifier);

    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash,
        client_id: "test-client".to_string(),
        user_id: "test-user".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: Some("state-auth-code".to_string()),
        nonce: Some("nonce-auth-code".to_string()),
        auth_time: Some(1234),
        acr: Some("urn:qid:acr:password".to_string()),
        amr: vec!["pwd".to_string()],
        code_challenge: Some(code_challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string(), "profile".to_string()],
        resource: vec!["https://api.example.com".to_string()],
        authorization_details: Some(serde_json::json!([
            {
                "type": "payment_initiation",
                "actions": ["read", "confirm"],
                "locations": ["https://api.example.com/payments"]
            }
        ])),
        expires_at: util::now_seconds() + 3600,
        used: false,
        created_at: util::now_seconds(),
        session_id: None,
        dpop_jkt: None,
    };
    state
        .repo
        .create_authorization_code(&auth_code)
        .await
        .unwrap();

    // Exchange code for tokens.
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={}",
        code, code_verifier
    );
    let response = post_form(app.clone(), &token_path, body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let access_token = json["access_token"].as_str().unwrap();
    let access_claims = decode_claims(&state, access_token);
    assert_eq!(
        access_claims.extra["resource"],
        serde_json::json!(["https://api.example.com"])
    );
    assert_eq!(
        access_claims.extra["authorization_details"],
        serde_json::json!([
            {
                "type": "payment_initiation",
                "actions": ["read", "confirm"],
                "locations": ["https://api.example.com/payments"]
            }
        ])
    );
    assert_eq!(access_claims.extra["auth_time"], serde_json::json!(1234));
    assert_eq!(
        access_claims.extra["acr"],
        serde_json::json!("urn:qid:acr:password")
    );
    assert_eq!(access_claims.extra["amr"], serde_json::json!(["pwd"]));
    assert_eq!(
        access_claims.extra["nonce"],
        serde_json::json!("nonce-auth-code")
    );
    let id_token = json["id_token"].as_str().unwrap();
    let id_claims = state.signer.decode_signature_only(id_token).unwrap().claims;
    assert_eq!(
        id_claims.extra["nonce"],
        serde_json::json!("nonce-auth-code")
    );
    assert_eq!(id_claims.extra["auth_time"], serde_json::json!(1234));

    let refresh_token = json["refresh_token"].as_str().unwrap();
    let refresh_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=refresh_token&client_id=test-client&refresh_token={}",
            urlencoding::encode(refresh_token)
        )))
        .unwrap();
    let refresh_response = app.oneshot(refresh_request).await.unwrap();
    assert_eq!(refresh_response.status(), StatusCode::OK);
    let refresh_json = json_body(refresh_response).await;
    let refreshed_access = refresh_json["access_token"].as_str().unwrap();
    let refreshed_claims = decode_claims(&state, refreshed_access);
    assert_eq!(
        refreshed_claims.extra["resource"],
        serde_json::json!(["https://api.example.com"])
    );
    assert_eq!(
        refreshed_claims.extra["authorization_details"],
        serde_json::json!([
            {
                "type": "payment_initiation",
                "actions": ["read", "confirm"],
                "locations": ["https://api.example.com/payments"]
            }
        ])
    );
}

#[tokio::test]
async fn authorization_code_grant_wrong_verifier_fails() {
    let (app, token_path, state) = setup().await;

    let user = User {
        id: "test-user-2".to_string(),
        realm_id: "test".to_string(),
        email: Some("user2@example.com".to_string()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    state.repo.create_user(&user).await.unwrap();

    let code = "test-auth-code-wrong-vf";
    let code_hash = util::sha256_base64url(code);
    let correct_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let code_challenge = util::sha256_base64url(correct_verifier);

    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: code_hash.clone(),
        client_id: "test-client".to_string(),
        user_id: "test-user-2".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(code_challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: util::now_seconds() + 3600,
        used: false,
        created_at: util::now_seconds(),
        session_id: None,
        dpop_jkt: None,
    };
    state
        .repo
        .create_authorization_code(&auth_code)
        .await
        .unwrap();

    // A wrong but RFC-conforming verifier is refused and spends the code.
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={}",
        code,
        "A".repeat(43)
    );
    let response = post_form(app.clone(), &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let stored = state
        .repo
        .get_authorization_code(&code_hash)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.used, "failed verifier must spend the code");
    let replay = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={correct_verifier}",
        code
    );
    let response = post_form(app, &token_path, replay).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn client_credentials_grant_missing_client_id_fails() {
    let (app, token_path, _) = setup().await;

    let body = "grant_type=client_credentials&scope=api";
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn unsupported_grant_type_fails() {
    let (app, token_path, _) = setup().await;

    let body = "grant_type=password&username=test&password=test";
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dynamic_client_registration_creates_client() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let (app, _, state) = setup_with_config(config).await;
    let path = state.paths.dynamic_client_registration.clone();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-client")
        .await
        .unwrap();
    assert!(client.is_some(), "DCR should persist the registered client");
}

#[tokio::test]
async fn dynamic_client_registration_rejects_oversized_body() {
    let mut config = test_helpers::test_config();
    config.server.max_dcr_request_bytes = 1 << 20;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let (app, _, state) = setup_with_config(config).await;
    let path = state.paths.dynamic_client_registration.clone();

    // Pad an ignored-but-declared field (jwks is unchecked for this auth
    // method) so the body exceeds 1 MiB while passing metadata validation.
    // Without the route body limit this would register successfully; the
    // limit must reject it during extraction before validation runs.
    let pad = "a".repeat((1 << 20) + 1024);
    let body = format!(
        r#"{{"redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none","jwks":{{"keys":[],"pad":"{pad}"}}}}"#
    );
    assert!(body.len() > (1 << 20), "body must exceed 1 MiB");
    let request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dynamic_client_registration_rejects_unsupported_grant_type() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let (app, _, state) = setup_with_config(config).await;
    let path = state.paths.dynamic_client_registration.clone();

    let rejected = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-unsupported-grant","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code","authorization_codee"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(rejected).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("unsupported grant_type")
    );
    assert!(
        state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), "dcr-unsupported-grant")
            .await
            .unwrap()
            .is_none(),
        "an unsupported grant_type must not create a client"
    );

    let accepted = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-jwt-bearer-grant","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code","urn:ietf:params:oauth:grant-type:jwt-bearer"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();
    let response = app.oneshot(accepted).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-jwt-bearer-grant")
        .await
        .unwrap()
        .expect("supported extension grant should register a client");
    assert_eq!(
        client.grant_types,
        [
            "authorization_code",
            "urn:ietf:params:oauth:grant-type:jwt-bearer"
        ]
    );
}

#[tokio::test]
async fn dynamic_client_registration_open_cap_returns_conflict_but_protected_still_succeeds() {
    // The shared fixture pre-seeds the realm, so size the cap from the live
    // count: two more tokenless registrations fit, the third does not.
    let (_, _, probe) = setup_with_config(dcr_open_config()).await;
    let seeded = probe
        .repo
        .list_clients(&RealmId::from("test"))
        .await
        .unwrap()
        .len();
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .open_registration_max_clients = std::num::NonZeroUsize::new(seeded + 2);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    for id in ["open-cap-one", "open-cap-two"] {
        assert_eq!(
            dcr_register(&app, path, None, &dcr_metadata(id))
                .await
                .status(),
            StatusCode::OK
        );
    }
    let refused = dcr_register(&app, path, None, &dcr_metadata("open-cap-three")).await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert!(
        json_body(refused).await["error"]
            .as_str()
            .unwrap()
            .contains("open registration limit"),
        "conflict must report admission exhaustion"
    );
    assert!(
        state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), "open-cap-three")
            .await
            .unwrap()
            .is_none(),
        "a capped registration must not persist"
    );
    // Protected (IAT) registration is not admission-controlled by the open cap.
    let token = dcr_iat(&state, "open-cap-iat");
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&token),
            &dcr_metadata("open-cap-protected")
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn dynamic_client_registration_management_rejects_unsupported_grant_type() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let (app, _, state) = setup_with_config(config).await;
    let create_path = state.paths.dynamic_client_registration.clone();
    let create_request = Request::builder()
        .method(Method::POST)
        .uri(&create_path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-managed-grant","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"client_secret_post"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::OK);
    let registration_access_token = json_body(create_response).await["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let update_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-managed-grant");
    let rejected = Request::builder()
        .method(Method::PUT)
        .uri(&update_path)
        .header("Content-Type", "application/json")
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::from(
            r#"{"client_id":"dcr-managed-grant","redirect_uris":["https://app.example.com/typo"],"grant_types":["authorization_code","authorizaton_code"],"token_endpoint_auth_method":"client_secret_post"}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(rejected).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("unsupported grant_type")
    );
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-managed-grant")
        .await
        .unwrap()
        .expect("rejected update must preserve the client");
    assert_eq!(client.grant_types, ["authorization_code"]);
    assert_eq!(
        client.redirect_uris,
        ["https://app.example.com/cb".to_string()]
    );

    let accepted = Request::builder()
        .method(Method::PUT)
        .uri(&update_path)
        .header("Content-Type", "application/json")
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::from(
            r#"{"client_id":"dcr-managed-grant","redirect_uris":["https://app.example.com/cb"],"grant_types":["urn:ietf:params:oauth:grant-type:jwt-bearer"],"token_endpoint_auth_method":"client_secret_post"}"#,
        ))
        .unwrap();
    let response = app.oneshot(accepted).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-managed-grant")
        .await
        .unwrap()
        .expect("supported extension grant should update the client");
    assert_eq!(
        client.grant_types,
        ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
    );
}

#[tokio::test]
async fn dynamic_client_registration_refuses_a_client_id_another_realm_holds() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let mut other = config.realms[0].clone();
    other.id = "other".to_string();
    other.issuer = "https://id.example.com/realms/other".to_string();
    other.protocols.oauth.dynamic_client_registration.enabled = false;
    other
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = false;
    config.realms.push(other);
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-other".into(),
            &"other".into(),
            "https://id.example.com/realms/other",
            Some("Other Realm"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "other-client".to_string(),
            realm_id: "other".to_string(),
            client_id: "dcr-shared".to_string(),
            client_type: ClientType::Public,
            token_endpoint_auth_method: "none".to_string(),
            client_secret_hash: None,
            mtls_certificate_thumbprints: Vec::new(),
            jwks: qid_core::models::default_client_jwks(),
            redirect_uris: vec!["https://other.example.com/callback".to_string()],
            grant_types: vec!["authorization_code".to_string()],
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
        })
        .await
        .unwrap();
    let path = state.paths.dynamic_client_registration.clone();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-shared","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();

    // The client id names a client of two realms the deployment serves,
    // so the registration is refused and names the realm that holds it.
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("dcr-shared")),
        "{body}"
    );
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("other")),
        "{body}"
    );
}

#[tokio::test]
async fn dynamic_client_registration_returns_secret_for_confidential_client() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let (app, _, state) = setup_with_config(config).await;
    let path = state.paths.dynamic_client_registration.clone();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-secret-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"client_secret_basic"}"#,
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let secret = json["client_secret"].as_str().unwrap();
    assert!(secret.starts_with("secret_"));
    assert!(json["registration_access_token"].as_str().unwrap().len() > 20);
    assert_eq!(
        json["registration_client_uri"],
        "https://id.example.com/oauth2/register/dcr-secret-client"
    );

    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-secret-client")
        .await
        .unwrap()
        .expect("DCR should persist confidential client");
    let expected_hash = qid_core::util::client_secret_hash(secret);
    assert_eq!(
        client.client_secret_hash.as_deref(),
        Some(expected_hash.as_str())
    );
}

#[tokio::test]
async fn dynamic_client_registration_management_updates_client() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let (app, _, state) = setup_with_config(config).await;
    let create_path = state.paths.dynamic_client_registration.clone();
    let create_request = Request::builder()
        .method(Method::POST)
        .uri(&create_path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-managed-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["client_credentials"],"token_endpoint_auth_method":"client_secret_post"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::OK);
    let create_json = json_body(create_response).await;
    let secret = create_json["client_secret"].as_str().unwrap();
    let registration_access_token = create_json["registration_access_token"].as_str().unwrap();
    assert_eq!(
        create_json["registration_client_uri"],
        "https://id.example.com/oauth2/register/dcr-managed-client"
    );

    let update_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-managed-client");
    let update_request = Request::builder()
        .method(Method::PUT)
        .uri(&update_path)
        .header("Content-Type", "application/json")
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::from(
            r#"{"client_id":"dcr-managed-client","redirect_uris":["https://app.example.com/updated"],"grant_types":["client_credentials"],"token_endpoint_auth_method":"client_secret_post"}"#,
        ))
        .unwrap();
    let update_response = app.clone().oneshot(update_request).await.unwrap();
    assert_eq!(update_response.status(), StatusCode::OK);
    let json = json_body(update_response).await;
    assert!(json.get("client_secret").is_none());
    assert!(json["registration_access_token"].as_str().unwrap().len() > 20);

    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-managed-client")
        .await
        .unwrap()
        .expect("DCR management update should preserve client");
    assert_eq!(client.client_type, ClientType::Confidential);
    assert_eq!(client.token_endpoint_auth_method, "client_secret_post");
    assert_eq!(
        client.redirect_uris,
        vec!["https://app.example.com/updated"]
    );
    assert_eq!(client.grant_types, vec!["client_credentials"]);
    assert_eq!(
        client.client_secret_hash.as_deref(),
        Some(qid_core::util::client_secret_hash(secret).as_str())
    );

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(&update_path)
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::empty())
        .unwrap();
    let get_response = app.oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let get_json = json_body(get_response).await;
    assert_eq!(
        get_json["registration_client_uri"],
        "https://id.example.com/oauth2/register/dcr-managed-client"
    );
    assert!(
        get_json["registration_access_token"]
            .as_str()
            .unwrap()
            .len()
            > 20
    );
    assert!(get_json.get("client_secret").is_none());
}

fn dcr_open_config() -> QidConfig {
    let mut config = test_helpers::test_config();
    let dcr = &mut config.realms[0].protocols.oauth.dynamic_client_registration;
    dcr.enabled = true;
    dcr.allow_open_registration = true;
    config
}

#[tokio::test]
async fn dynamic_client_registration_reports_secret_expiry_and_issued_at() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let path = state.paths.dynamic_client_registration.clone();
    let json = register_dcr_client(
        &app,
        &path,
        r#"{"client_id":"dcr-expiry-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"client_secret_basic"}"#,
    )
    .await;
    assert!(
        json["client_secret"]
            .as_str()
            .unwrap()
            .starts_with("secret_")
    );
    assert_eq!(json["client_secret_expires_at"].as_u64(), Some(0));
    assert!(json["client_id_issued_at"].as_u64().is_some());
}

#[tokio::test]
async fn dynamic_client_registration_public_client_omits_secret_expiry() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let path = state.paths.dynamic_client_registration.clone();
    let json = register_dcr_client(
        &app,
        &path,
        r#"{"client_id":"dcr-public-expiry-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
    )
    .await;
    assert!(json.get("client_secret").is_none());
    assert!(json.get("client_secret_expires_at").is_none());
    assert!(json["client_id_issued_at"].as_u64().is_some());
}

#[tokio::test]
async fn dynamic_client_registration_management_omits_client_id_issued_at() {
    const CLIENT_ID: &str = "dcr-issued-at-client";
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let register_path = state.paths.dynamic_client_registration.clone();
    let management_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", CLIENT_ID);
    let metadata = format!(
        r#"{{"client_id":"{CLIENT_ID}","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"client_secret_basic"}}"#
    );
    let registration = register_dcr_client(&app, &register_path, &metadata).await;
    assert!(registration["client_id_issued_at"].as_u64().is_some());
    let rat = registration["registration_access_token"].as_str().unwrap();

    let update_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(&management_path)
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {rat}"))
                .body(Body::from(metadata))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update_response.status(), StatusCode::OK);
    let update_json = json_body(update_response).await;
    assert!(update_json.get("client_id_issued_at").is_none());
    assert!(update_json.get("client_secret_expires_at").is_none());

    let get_response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&management_path)
                .header("Authorization", format!("Bearer {rat}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let get_json = json_body(get_response).await;
    assert!(get_json.get("client_id_issued_at").is_none());
    assert!(get_json.get("client_secret_expires_at").is_none());
    assert!(
        get_json["registration_access_token"]
            .as_str()
            .unwrap()
            .len()
            > 20
    );
}

async fn register_dcr_client(app: &Router, path: &str, metadata: &str) -> serde_json::Value {
    let response = dcr_register(app, path, None, metadata).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

async fn dcr_register(
    app: &Router,
    path: &str,
    iat: Option<&str>,
    metadata: &str,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("Content-Type", "application/json");
    if let Some(iat) = iat {
        req = req.header("Authorization", format!("Bearer {iat}"));
    }
    app.clone()
        .oneshot(req.body(Body::from(metadata.to_string())).unwrap())
        .await
        .unwrap()
}

fn dcr_iat(state: &SharedState<SqlRepository>, subject: &str) -> String {
    dcr_iat_with_jti_opt(state, subject, None)
}

fn dcr_iat_with_jti_opt(
    state: &SharedState<SqlRepository>,
    subject: &str,
    jti: Option<&str>,
) -> String {
    let issuer = &state.plan.realms[0].issuer;
    state
        .signer
        .sign(&JwtClaims {
            iss: Some(issuer.clone()),
            sub: Some(subject.to_string()),
            aud: Some(Audience::single(format!(
                "{}{}",
                issuer.trim_end_matches('/'),
                state.paths.dynamic_client_registration
            ))),
            exp: Some((util::now_seconds() + 600) as usize),
            nbf: None,
            iat: None,
            jti: jti.map(str::to_string),
            extra: HashMap::new(),
        })
        .unwrap()
}

fn dcr_iat_with_jti(state: &SharedState<SqlRepository>, subject: &str, jti: &str) -> String {
    dcr_iat_with_jti_opt(state, subject, Some(jti))
}

fn dcr_metadata(client_id: &str) -> String {
    serde_json::json!({
        "client_id": client_id,
        "redirect_uris": ["https://app.example.com/cb"],
        "grant_types": ["authorization_code"],
        "token_endpoint_auth_method": "none",
    })
    .to_string()
}

#[tokio::test]
async fn dynamic_client_registration_initial_access_token_is_reusable_by_default() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let token = dcr_iat(&state, "default");
    for id in ["default-one", "default-two", "default-three"] {
        assert_eq!(
            dcr_register(&app, path, Some(&token), &dcr_metadata(id))
                .await
                .status(),
            StatusCode::OK
        );
    }
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(u64::MAX, 10)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn dynamic_client_registration_initial_access_token_limits_successes_only() {
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(2);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let token = dcr_iat_with_jti(&state, "limited", "limited-grant");
    let first = dcr_metadata("limited-one");
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&token),
            &first.replace("https://", "http://")
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let response = dcr_register(&app, path, Some(&token), &first).await;
    assert_eq!(response.status(), StatusCode::OK);
    let registration = json_body(response).await;
    assert_eq!(
        dcr_register(&app, path, Some(&token), &first)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        dcr_register(&app, path, Some(&token), &dcr_metadata("limited-two"))
            .await
            .status(),
        StatusCode::OK
    );
    let blocked = dcr_metadata("limited-three");
    assert_eq!(
        dcr_register(&app, path, Some(&token), &blocked)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        dcr_register(&app, path, Some(&token), &dcr_metadata("limited-two"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    // Open creation and RAT-based deletion are independent of the exhausted IAT.
    assert_eq!(
        dcr_register(&app, path, None, &blocked).await.status(),
        StatusCode::OK
    );
    let management_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "limited-one");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(management_path)
                .header(
                    "Authorization",
                    format!(
                        "Bearer {}",
                        registration["registration_access_token"].as_str().unwrap()
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        dcr_register(&app, path, Some(&token), &first)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let fresh_token = dcr_iat_with_jti(&state, "fresh", "fresh-grant");
    assert_eq!(
        dcr_register(&app, path, Some(&fresh_token), &first)
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn dynamic_client_registration_metered_token_requires_jti() {
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(2);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    for token in [
        dcr_iat(&state, "missing-jti"),
        dcr_iat_with_jti(&state, "blank-jti", ""),
        dcr_iat_with_jti(&state, "spaces-jti", "   "),
    ] {
        assert_eq!(
            dcr_register(&app, path, Some(&token), &dcr_metadata("jti-required-one"))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    // Rejected `jti` failures consume no quota: a well-formed grant still has its full limit.
    let valid = dcr_iat_with_jti(&state, "valid", "jti-required-grant");
    assert_eq!(
        dcr_register(&app, path, Some(&valid), &dcr_metadata("jti-required-one"))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        dcr_register(&app, path, Some(&valid), &dcr_metadata("jti-required-two"))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&valid),
            &dcr_metadata("jti-required-three")
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn dynamic_client_registration_metered_by_stable_jti_identity() {
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(1);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let issuer = state.plan.realms[0].issuer.clone();
    let audience = format!(
        "{}{}",
        issuer.trim_end_matches('/'),
        state.paths.dynamic_client_registration
    );
    let claims = JwtClaims {
        iss: Some(issuer),
        sub: Some("stable-subject".to_string()),
        aud: Some(Audience::single(audience)),
        exp: Some((util::now_seconds() + 600) as usize),
        nbf: None,
        iat: None,
        jti: Some("stable-grant".to_string()),
        extra: HashMap::new(),
    };
    let first_encoding = state.signer.sign_with_typ(&claims, "JWT").unwrap();
    let second_encoding = state.signer.sign_with_typ(&claims, "at+jwt").unwrap();
    assert_ne!(first_encoding, second_encoding);
    // Both encodings verify and carry the same verified `jti`.
    assert_eq!(
        decode_claims(&state, &first_encoding).jti,
        Some("stable-grant".to_string())
    );
    assert_eq!(
        decode_claims(&state, &second_encoding).jti,
        Some("stable-grant".to_string())
    );
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&first_encoding),
            &dcr_metadata("stable-one")
        )
        .await
        .status(),
        StatusCode::OK
    );
    // An equivalent valid representation shares the single quota entry.
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&second_encoding),
            &dcr_metadata("stable-two")
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    // A fresh `jti` is a distinct grant with its own quota.
    let fresh = dcr_iat_with_jti(&state, "stable-subject", "fresh-stable-grant");
    assert_eq!(
        dcr_register(&app, path, Some(&fresh), &dcr_metadata("stable-two"))
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn dynamic_client_registration_metered_jti_shares_quota_across_exp() {
    use qid_storage::ClientRepository;
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(1);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let issuer = state.plan.realms[0].issuer.clone();
    let audience = format!(
        "{}{}",
        issuer.trim_end_matches('/'),
        state.paths.dynamic_client_registration
    );
    let now = util::now_seconds();
    let exp_early = now + 600;
    let exp_later = now + 1200;
    let exp_latest = now + 1800;
    let token_for = |jti: &str, exp: u64| {
        state
            .signer
            .sign(&JwtClaims {
                iss: Some(issuer.clone()),
                sub: Some("exp-subject".to_string()),
                aud: Some(Audience::single(audience.clone())),
                exp: Some(exp as usize),
                nbf: None,
                iat: None,
                jti: Some(jti.to_string()),
                extra: HashMap::new(),
            })
            .unwrap()
    };
    let early = token_for("shared-exp-grant", exp_early);
    let later = token_for("shared-exp-grant", exp_later);
    let latest = token_for("shared-exp-grant", exp_latest);
    // Same verified `jti` with a different valid `exp` shares one quota entry.
    assert_eq!(
        dcr_register(&app, path, Some(&early), &dcr_metadata("exp-one"))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        dcr_register(&app, path, Some(&later), &dcr_metadata("exp-two"))
            .await
            .status(),
        StatusCode::UNAUTHORIZED,
        "same jti with a different exp must not exceed one quota"
    );
    // The exhausted attempt extended the row: cleanup at the old exp retains it.
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(exp_early, 10)
            .await
            .unwrap(),
        0
    );
    // A conflicting valid token with a later exp still extends without consuming.
    assert_eq!(
        dcr_register(&app, path, Some(&latest), &dcr_metadata("exp-one"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(exp_later, 10)
            .await
            .unwrap(),
        0,
        "cleanup at the superseded exp must retain the extended row"
    );
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(exp_latest, 10)
            .await
            .unwrap(),
        1,
        "cleanup at the latest observed exp removes the row"
    );
    // A fresh jti has its own quota. A first conflict records retention, but
    // leaves that quota available to a shorter-lived token with the same jti.
    let fresh_later = token_for("fresh-exp-grant", exp_latest);
    let fresh_earlier = token_for("fresh-exp-grant", exp_later);
    assert_eq!(
        dcr_register(&app, path, Some(&fresh_later), &dcr_metadata("exp-one"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        dcr_register(&app, path, Some(&fresh_earlier), &dcr_metadata("exp-two"))
            .await
            .status(),
        StatusCode::OK
    );
    for (expiry, expected) in [(exp_later, 0), (exp_latest, 1)] {
        assert_eq!(
            state
                .repo
                .cleanup_expired_dcr_iat_uses(expiry, 10)
                .await
                .unwrap(),
            expected
        );
    }
}

#[tokio::test]
async fn dynamic_client_registration_rat_is_bound_to_client_record() {
    const PUBLIC_ID: &str = "dcr-rebound-client";
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let (app, _, state) = setup_with_config(config).await;
    let register_path = state.paths.dynamic_client_registration.clone();
    let management_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", PUBLIC_ID);
    let metadata = format!(
        r#"{{"client_id":"{PUBLIC_ID}","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}}"#
    );
    let management_request = |method: Method, token: &str, body: Option<&str>| {
        let mut builder = Request::builder()
            .method(method)
            .uri(&management_path)
            .header("Authorization", format!("Bearer {token}"));
        if let Some(body) = body {
            builder = builder.header("Content-Type", "application/json");
            builder.body(Body::from(body.to_string())).unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        }
    };

    let registration_a = register_dcr_client(&app, &register_path, &metadata).await;
    let rat_a = registration_a["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let client_a = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), PUBLIC_ID)
        .await
        .unwrap()
        .unwrap();
    // The claim is the storage-independent contract: every backend must bind
    // the RAT to the internal record it was issued for, not just the public id.
    let claims = decode_claims(&state, &rat_a);
    assert_eq!(claims.sub.as_deref(), Some(PUBLIC_ID));
    assert_eq!(
        claims
            .extra
            .get("client_record_id")
            .and_then(|id| id.as_str()),
        Some(client_a.id.as_str())
    );
    let get_a = app
        .clone()
        .oneshot(management_request(Method::GET, &rat_a, None))
        .await
        .unwrap();
    assert_eq!(get_a.status(), StatusCode::OK);

    let delete_a = app
        .clone()
        .oneshot(management_request(Method::DELETE, &rat_a, None))
        .await
        .unwrap();
    assert_eq!(delete_a.status(), StatusCode::NO_CONTENT);
    assert!(
        state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), PUBLIC_ID)
            .await
            .unwrap()
            .is_none()
    );

    let registration_b = register_dcr_client(&app, &register_path, &metadata).await;
    let rat_b = registration_b["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let client_b = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), PUBLIC_ID)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(client_a.id, client_b.id);
    assert_eq!(
        decode_claims(&state, &rat_b)
            .extra
            .get("client_record_id")
            .and_then(|id| id.as_str()),
        Some(client_b.id.as_str())
    );

    for (method, body) in [
        (Method::GET, None),
        (Method::PUT, Some(metadata.as_str())),
        (Method::DELETE, None),
    ] {
        let response = app
            .clone()
            .oneshot(management_request(method.clone(), &rat_a, body))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} must reject the deleted client's RAT"
        );
    }
    assert_eq!(
        state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), PUBLIC_ID)
            .await
            .unwrap()
            .unwrap()
            .id,
        client_b.id
    );

    let now = util::now_seconds();
    let rat_without_record = state
        .signer
        .sign(&JwtClaims {
            iss: Some("https://id.example.com".to_string()),
            sub: Some(PUBLIC_ID.to_string()),
            aud: Some(Audience::single(management_path.clone())),
            exp: Some((now + 3600) as usize),
            nbf: Some(now as usize),
            iat: Some(now as usize),
            jti: Some("rat-without-record".to_string()),
            extra: HashMap::new(),
        })
        .unwrap();
    let response = app
        .clone()
        .oneshot(management_request(Method::GET, &rat_without_record, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    for (method, body) in [(Method::GET, None), (Method::PUT, Some(metadata.as_str()))] {
        let response = app
            .clone()
            .oneshot(management_request(method.clone(), &rat_b, body))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{method} must accept the current client's RAT"
        );
    }
    // PUT replaced the RAT; deleting with the original one still works because
    // the record id is unchanged.
    let delete_b = app
        .clone()
        .oneshot(management_request(Method::DELETE, &rat_b, None))
        .await
        .unwrap();
    assert_eq!(delete_b.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn dynamic_client_registration_management_rejects_client_id_mismatch() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    let update_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-path-client");
    let request = Request::builder()
        .method(Method::PUT)
        .uri(&update_path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-body-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dynamic_client_registration_rejects_unsupported_auth_method() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let (app, _, state) = setup_with_config(config).await;
    let path = state.paths.dynamic_client_registration.clone();
    let request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"bad-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"client_secret_jwt"}"#,
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dynamic_client_registration_is_disabled_by_default() {
    let (app, _, state) = setup().await;
    let request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.dynamic_client_registration)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"disabled-dcr","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dynamic_client_registration_management_requires_client_auth() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let (app, _, state) = setup_with_config(config).await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.dynamic_client_registration)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-auth-required","redirect_uris":["https://app.example.com/cb"],"grant_types":["client_credentials"],"token_endpoint_auth_method":"client_secret_post"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::OK);

    let update_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-auth-required");
    let unauthenticated_request = Request::builder()
        .method(Method::GET)
        .uri(&update_path)
        .body(Body::empty())
        .unwrap();
    let unauthenticated_response = app.oneshot(unauthenticated_request).await.unwrap();
    assert_eq!(unauthenticated_response.status(), StatusCode::UNAUTHORIZED);
}

fn confidential_device_client(client_id: &str, auth_method: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        auth_method,
        vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()],
    );
    client.client_secret_hash = Some(util::client_secret_hash("secret"));
    client
}

fn device_test_client(id: &str, client_id: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Public,
        "none",
        vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()],
    );
    client.id = id.to_string();
    client
}

#[tokio::test]
async fn device_authorization_returns_codes_for_known_client() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client("device-client-id", "device-client"))
        .await
        .unwrap();

    let response = post_form(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=device-client&scope=api",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let device_code = json["device_code"].as_str().unwrap();
    let user_code = json["user_code"].as_str().unwrap();
    assert!(device_code.starts_with("dc_"));
    // 128-bit device secret (`dc_` + 22 base64url chars), independent of the user code.
    assert_eq!(device_code.len(), 3 + 22);
    let user_fragment = user_code.strip_prefix("QID-").unwrap();
    assert!(
        json["verification_uri"]
            .as_str()
            .unwrap()
            .ends_with("/oauth2/device")
    );

    // A second issuance draws fresh randomness: nothing repeats and neither
    // user code shares a fragment with either device secret.
    let second = json_body(
        post_form(
            app,
            &state.paths.device_authorization,
            "client_id=device-client&scope=api",
        )
        .await,
    )
    .await;
    let device_2 = second["device_code"].as_str().unwrap();
    let user_2 = second["user_code"].as_str().unwrap();
    assert_ne!(device_2, device_code);
    assert_ne!(user_2, user_code);
    let fragment_2 = user_2.strip_prefix("QID-").unwrap();
    assert!(!device_2.contains(user_fragment));
    assert!(!device_code.contains(fragment_2));
}

#[tokio::test]
async fn device_authorization_authenticates_confidential_clients_and_stores_authenticated_id() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    for client in [
        confidential_device_client("device-post", "client_secret_post"),
        confidential_device_client("device-basic", "client_secret_basic"),
        device_test_client("device-public-id", "device-public"),
    ] {
        state.repo.create_client(&client).await.unwrap();
    }

    let cases = [
        (
            "device-post",
            vec![],
            "client_id=device-post&client_secret=secret&scope=api",
        ),
        (
            "device-basic",
            vec![(
                "Authorization",
                format!("Basic {}", basic_auth_header("device-basic", "secret")),
            )],
            "client_id=device-basic&scope=api",
        ),
        ("device-public", vec![], "client_id=device-public&scope=api"),
    ];
    for (client_id, headers, body) in cases {
        let response = token_with_headers(
            app.clone(),
            &state.paths.device_authorization,
            headers,
            body.into(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "client {client_id}");
        let json = json_body(response).await;
        let grant = state
            .repo
            .get_device_authorization_grant(&util::sha256_base64url(
                json["device_code"].as_str().unwrap(),
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(grant.client_id, client_id);
    }
}

#[tokio::test]
async fn device_authorization_refuses_credentials_a_client_must_not_use() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&confidential_device_client(
            "device-secret",
            "client_secret_post",
        ))
        .await
        .unwrap();
    state
        .repo
        .create_client(&device_test_client("device-open-id", "device-open"))
        .await
        .unwrap();

    for body in [
        "client_id=device-secret&scope=api",
        "client_id=device-secret&client_secret=wrong&scope=api",
        "client_id=device-open&client_secret=secret&scope=api",
    ] {
        assert_eq!(
            post_form(app.clone(), &state.paths.device_authorization, body)
                .await
                .status(),
            StatusCode::UNAUTHORIZED,
            "refused request: {body}"
        );
    }
    // A public client must not authenticate with Basic either, and a Basic
    // identity cannot name a different client in the form.
    for (headers, body) in [
        (
            vec![(
                "Authorization",
                format!("Basic {}", basic_auth_header("device-open", "secret")),
            )],
            "client_id=device-open&scope=api".to_string(),
        ),
        (
            vec![(
                "Authorization",
                format!("Basic {}", basic_auth_header("device-secret", "secret")),
            )],
            "client_id=device-open&scope=api".to_string(),
        ),
    ] {
        let response = token_with_headers(
            app.clone(),
            &state.paths.device_authorization,
            headers,
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    // The refusals did not change either client's registration: the correct
    // credential and the bare public client_id still issue codes.
    assert_eq!(
        post_form(
            app.clone(),
            &state.paths.device_authorization,
            "client_id=device-secret&client_secret=secret&scope=api",
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        post_form(
            app,
            &state.paths.device_authorization,
            "client_id=device-open&scope=api",
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn device_authorization_accepts_private_key_jwt_only_when_realm_enables_it() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.private_key_jwt.enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    let mut client = private_key_jwt_client("device-pkjwt");
    client.grant_types = vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()];
    state.repo.create_client(&client).await.unwrap();

    let request_body = |assertion: String| {
        format!(
            "client_id=device-pkjwt&scope=api&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}"
        )
    };
    for (i, aud) in [
        None,
        Some(serde_json::json!("https://id.example.com/oauth2/token")),
        Some(serde_json::json!([
            "https://id.example.com",
            "https://other.example"
        ])),
    ]
    .into_iter()
    .enumerate()
    {
        let assertion = build_audience_assertion("device-pkjwt", &format!("device-aud-{i}"), aud);
        let response = post_form(
            app.clone(),
            &state.paths.device_authorization,
            request_body(assertion),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "case {i}");
    }
    let body = request_body(build_client_assertion("device-pkjwt", "device-pkjwt-1"));
    let response = post_form(app.clone(), &state.paths.device_authorization, body.clone()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let grant = state
        .repo
        .get_device_authorization_grant(&util::sha256_base64url(
            json["device_code"].as_str().unwrap(),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(grant.client_id, "device-pkjwt");
    // The shared assertion replay cache also covers device authorization.
    assert_eq!(
        post_form(app, &state.paths.device_authorization, body)
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );

    let mut disabled_config = test_helpers::test_config();
    disabled_config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let disabled_state = Arc::new(
        SharedState::new(
            disabled_config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    let disabled_app = qid_oauth::routes(
        &disabled_state.paths,
        disabled_state.config.server.max_dcr_request_bytes,
    )
    .with_state(disabled_state);
    let assertion = build_client_assertion("device-pkjwt", "device-pkjwt-2");
    assert_eq!(
        post_form(
            disabled_app,
            &state.paths.device_authorization,
            format!(
                "client_id=device-pkjwt&scope=api&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}"
            ),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn device_authorization_authenticates_mtls_client() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("qid-pep-adapter".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    let (app, _, state) = setup_with_config(config).await;
    let mut client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "mtls-client")
        .await
        .unwrap()
        .unwrap();
    client
        .grant_types
        .push("urn:ietf:params:oauth:grant-type:device_code".to_string());
    state.repo.update_client(&client).await.unwrap();

    let thumbprint = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let adapter_auth =
        build_adapter_auth_token(&state, "egress-main", "qid-pep-adapter", thumbprint);
    let response = token_with_headers(
        app.clone(),
        &state.paths.device_authorization,
        vec![
            (
                "x-qid-pep-adapter-authorization",
                format!("Bearer {adapter_auth}"),
            ),
            ("x-qid-mtls-x5t-s256", thumbprint.to_string()),
        ],
        "client_id=mtls-client&scope=api".to_string(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let grant = state
        .repo
        .get_device_authorization_grant(&util::sha256_base64url(
            json["device_code"].as_str().unwrap(),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(grant.client_id, "mtls-client");
}

#[tokio::test]
async fn device_verification_uri_reaches_interaction_page() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client("device-verify-id", "device-verify"))
        .await
        .unwrap();

    let json = post_token_json(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=device-verify&scope=api".to_string(),
    )
    .await;
    let user_code = json["user_code"].as_str().unwrap();
    let verification_uri = json["verification_uri"].as_str().unwrap();
    let complete_uri = json["verification_uri_complete"].as_str().unwrap();
    assert!(complete_uri.contains(user_code));

    // The bare URI serves code entry, not grant creation.
    let entry = get_response(app.clone(), verification_uri).await;
    assert_eq!(entry.status(), StatusCode::OK);
    assert_eq!(entry.headers()["content-type"], "text/html; charset=utf-8");

    // The complete URI reaches the approval interaction for the grant.
    let page = get_response(app.clone(), complete_uri).await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = String::from_utf8(
        page.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains(user_code));
    assert!(html.contains("device-verify"));
    assert!(html.contains("approve"));

    // Unknown codes fail closed; the interaction path accepts no POSTs.
    let missing = get_response(app.clone(), "/oauth2/device?user_code=QID-UNKNOWN").await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let post_to_page = post_form(app, verification_uri, "user_code=whatever").await;
    assert_eq!(post_to_page.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn device_authorization_is_disabled_by_default() {
    let (app, _, state) = setup().await;
    state
        .repo
        .create_client(&device_test_client(
            "device-disabled-client-id",
            "device-disabled-client",
        ))
        .await
        .unwrap();

    let response = post_form(
        app,
        &state.paths.device_authorization,
        "client_id=device-disabled-client&scope=api",
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn device_browser_verification_and_approval_use_grant_realm_feature_flag() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client(
            "device-flag-client-id",
            "device-flag-client",
        ))
        .await
        .unwrap();

    let authorization = post_form(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=device-flag-client&scope=api",
    )
    .await;
    assert_eq!(authorization.status(), StatusCode::OK);
    let authorization = json_body(authorization).await;
    let user_code = authorization["user_code"].as_str().unwrap();

    // Disable the grant realm while another realm keeps the feature on: an
    // any-realm check would still let the browser surfaces through.
    let mut disabled_config = test_helpers::test_config();
    disabled_config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = false;
    let mut other_realm = disabled_config.realms[0].clone();
    other_realm.id = "other".into();
    other_realm.issuer = "https://other.example.com".into();
    other_realm.protocols.oauth.device_authorization.enabled = true;
    disabled_config.realms.push(other_realm);
    let disabled_state = Arc::new(
        SharedState::new(
            disabled_config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    let disabled_app = qid_oauth::routes(
        &disabled_state.paths,
        disabled_state.config.server.max_dcr_request_bytes,
    )
    .with_state(disabled_state);

    // Code entry is unrelated to any particular grant and stays available.
    let entry = get_response(disabled_app.clone(), &state.paths.device_verification).await;
    assert_eq!(entry.status(), StatusCode::OK);
    let page = get_response(
        disabled_app.clone(),
        authorization["verification_uri_complete"].as_str().unwrap(),
    )
    .await;
    assert_eq!(page.status(), StatusCode::NOT_FOUND);

    state
        .repo
        .create_user(&User {
            id: "device-flag-user".to_string(),
            realm_id: "test".to_string(),
            email: Some("device-flag@example.com".to_string()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let sessions = SessionManager::new(state.repo.clone(), 60, 24);
    let session = sessions
        .create("test", "device-flag-user", "password", &[])
        .await
        .unwrap();
    let cookie_name = &state.config.realms[0].sessions.browser.cookie_name;
    let approve_path = format!("{}/approve", state.paths.device_authorization);
    let approval_body = format!(r#"{{"user_code":"{user_code}"}}"#);
    let disabled_approval = disabled_app
        .oneshot(
            Request::post(&approve_path)
                .header("Content-Type", "application/json")
                .header("Cookie", format!("{cookie_name}={}", session.id))
                .body(Body::from(approval_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disabled_approval.status(), StatusCode::BAD_REQUEST);

    let grant = state
        .repo
        .get_device_authorization_grant_by_user_code(user_code)
        .await
        .unwrap()
        .expect("device grant must survive a disabled-feature approval attempt");
    assert!(grant.approved_at.is_none());
    assert!(grant.user_id.is_none());
    assert!(!grant.consumed);

    // The same grant is still approvable through the realm with the feature on.
    let approved = app
        .oneshot(
            Request::post(&approve_path)
                .header("Content-Type", "application/json")
                .header("Cookie", format!("{cookie_name}={}", session.id))
                .body(Body::from(approval_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approved.status(), StatusCode::OK);
    let grant = state
        .repo
        .get_device_authorization_grant_by_user_code(user_code)
        .await
        .unwrap()
        .unwrap();
    assert!(grant.approved_at.is_some());
    assert_eq!(grant.user_id.as_deref(), Some("device-flag-user"));
    assert!(!grant.consumed);
}

#[tokio::test]
async fn device_approval_from_a_second_same_realm_session_conflicts() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client(
            "device-approvers-id",
            "device-approvers",
        ))
        .await
        .unwrap();
    for (id, email) in [
        ("device-approver-one", "device-approver-one@example.com"),
        ("device-approver-two", "device-approver-two@example.com"),
    ] {
        state
            .repo
            .create_user(&User {
                id: id.to_string(),
                realm_id: "test".to_string(),
                email: Some(email.to_string()),
                email_verified: true,
                display_name: None,
                failed_login_attempts: 0,
                locked_until: None,
                org: None,
            })
            .await
            .unwrap();
    }

    let authorization = post_form(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=device-approvers&scope=api",
    )
    .await;
    assert_eq!(authorization.status(), StatusCode::OK);
    let authorization = json_body(authorization).await;
    let user_code = authorization["user_code"].as_str().unwrap().to_string();

    let sessions = SessionManager::new(state.repo.clone(), 60, 24);
    let first = sessions
        .create("test", "device-approver-one", "password", &[])
        .await
        .unwrap();
    let second = sessions
        .create("test", "device-approver-two", "password", &[])
        .await
        .unwrap();
    assert!(state.repo.get_session(&second.id).await.unwrap().is_some());

    let cookie_name = &state.config.realms[0].sessions.browser.cookie_name;
    let approve_path = format!("{}/approve", state.paths.device_authorization);
    let approval_body = format!(r#"{{"user_code":"{user_code}"}}"#);
    let approval_request = |session_id: &str| {
        Request::post(&approve_path)
            .header("Content-Type", "application/json")
            .header("Cookie", format!("{cookie_name}={session_id}"))
            .body(Body::from(approval_body.clone()))
            .unwrap()
    };

    let first_response = app
        .clone()
        .oneshot(approval_request(&first.id))
        .await
        .unwrap();
    assert_eq!(first_response.status(), StatusCode::OK);
    let first_grant = state
        .repo
        .get_device_authorization_grant_by_user_code(&user_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_grant.user_id.as_deref(), Some("device-approver-one"));

    let second_response = app
        .clone()
        .oneshot(approval_request(&second.id))
        .await
        .unwrap();
    assert_eq!(second_response.status(), StatusCode::CONFLICT);
    let error = json_body(second_response).await;
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .contains("device authorization grant is already approved"),
        "unexpected conflict body: {error}"
    );

    let stored = state
        .repo
        .get_device_authorization_grant_by_user_code(&user_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.device_code_hash, first_grant.device_code_hash);
    assert_eq!(stored.user_code, user_code);
    assert_eq!(stored.user_id.as_deref(), Some("device-approver-one"));
    assert_eq!(stored.approved_at, first_grant.approved_at);
    assert!(!stored.consumed);
}

#[tokio::test]
async fn device_code_grant_requires_approval_then_consumes_code() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.dpop.enabled = true;
    let cookie_name = config.realms[0].sessions.browser.cookie_name.clone();
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client(
            "device-client-flow-id",
            "device-client-flow",
        ))
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "device-user".to_string(),
            realm_id: "test".to_string(),
            email: Some("device@example.com".to_string()),
            email_verified: true,
            display_name: Some("Device User".to_string()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();

    let authorize_response = post_form(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=device-client-flow&scope=api",
    )
    .await;
    assert_eq!(authorize_response.status(), StatusCode::OK);
    let json = json_body(authorize_response).await;
    let device_code = json["device_code"].as_str().unwrap();
    let user_code = json["user_code"].as_str().unwrap();

    let pending_body = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=device-client-flow&device_code={device_code}"
    );
    let pending_response = post_form(app.clone(), &token_path, pending_body.clone()).await;
    assert_eq!(pending_response.status(), StatusCode::UNAUTHORIZED);
    let first_poll_grant = state
        .repo
        .get_device_authorization_grant(&util::sha256_base64url(device_code))
        .await
        .unwrap()
        .expect("device grant should exist after first poll");
    assert_eq!(first_poll_grant.poll_interval_seconds, 5);
    assert!(first_poll_grant.last_poll_at.is_some());

    let slow_down_response = post_form(app.clone(), &token_path, pending_body.clone()).await;
    assert_eq!(slow_down_response.status(), StatusCode::UNAUTHORIZED);
    let throttled_grant = state
        .repo
        .get_device_authorization_grant(&util::sha256_base64url(device_code))
        .await
        .unwrap()
        .expect("device grant should exist after slow_down");
    assert_eq!(throttled_grant.poll_interval_seconds, 10);

    let sessions = SessionManager::new(state.repo.clone(), 60, 24);
    let session = sessions
        .create("test", "device-user", "password", &["password".to_string()])
        .await
        .unwrap();

    let approve_path = format!("{}/approve", state.paths.device_authorization);
    let approve_request = Request::builder()
        .method(Method::POST)
        .uri(&approve_path)
        .header("Content-Type", "application/json")
        .header("Cookie", format!("{cookie_name}={}", session.id))
        .body(Body::from(format!(
            r#"{{"user_code":"{user_code}","user_id":"device-user"}}"#
        )))
        .unwrap();
    let approve_response = app.clone().oneshot(approve_request).await.unwrap();
    assert_eq!(approve_response.status(), StatusCode::OK);

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("device-code-dpop-response"))
        .body(Body::from(pending_body.clone()))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    assert_eq!(token_json["token_type"], "DPoP");
    let claims = decode_claims(&state, token_json["access_token"].as_str().unwrap());
    assert_eq!(
        claims.aud,
        Some(Audience::Single("device-client-flow".into()))
    );
    assert!(!claims.extra.contains_key("resource"));

    let replay_response = post_form(app, &token_path, pending_body).await;
    assert_eq!(replay_response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ciba_flow_requires_approval_then_consumes_auth_req_id() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0].protocols.oauth.dpop.enabled = true;
    let (app, token_path, state) = setup_with_config(config).await;
    let user = User {
        id: "ciba-user".to_string(),
        realm_id: "test".to_string(),
        email: Some("ciba@example.com".to_string()),
        email_verified: true,
        display_name: Some("CIBA User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    state.repo.create_user(&user).await.unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.backchannel_authentication)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "client_id=ciba-client&client_secret=secret&login_hint=ciba%40example.com&binding_message=login-123&scope=openid",
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let auth_req_id = json["auth_req_id"].as_str().unwrap();

    let pending_body = format!(
        "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-client&client_secret=secret&auth_req_id={auth_req_id}"
    );
    let pending_response = post_form(app.clone(), &token_path, pending_body.clone()).await;
    assert_eq!(pending_response.status(), StatusCode::UNAUTHORIZED);
    let first_poll_grant = state
        .repo
        .get_backchannel_authentication_grant(&util::sha256_base64url(auth_req_id))
        .await
        .unwrap()
        .expect("CIBA grant should exist after first poll");
    assert_eq!(first_poll_grant.poll_interval_seconds, 5);
    assert!(first_poll_grant.last_poll_at.is_some());

    let slow_down_response = post_form(app.clone(), &token_path, pending_body.clone()).await;
    assert_eq!(slow_down_response.status(), StatusCode::UNAUTHORIZED);
    let throttled_grant = state
        .repo
        .get_backchannel_authentication_grant(&util::sha256_base64url(auth_req_id))
        .await
        .unwrap()
        .expect("CIBA grant should exist after slow_down");
    assert_eq!(throttled_grant.poll_interval_seconds, 10);

    // Create a session so the CIBA approval can verify the user's identity.
    let cookie_name = &state.config.realms[0].sessions.browser.cookie_name.clone();
    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", "ciba-user", "password", &[])
        .await
        .unwrap();
    let cookie_value = format!("{}={}", cookie_name, session.id);

    let approve_path = format!("{}/approve", state.paths.backchannel_authentication);
    // A repeated session cookie is ambiguous: never select the first value,
    // even when that value names a live session for the approving user.
    let duplicate_cookie = format!("{cookie_name}={}; {cookie_name}=other", session.id);
    let duplicate_request = Request::builder()
        .method(Method::POST)
        .uri(&approve_path)
        .header("Content-Type", "application/json")
        .header(axum::http::header::COOKIE, &duplicate_cookie)
        .body(Body::from(
            serde_json::json!({
                "auth_req_id": auth_req_id,
                "user_id": "ciba-user"
            })
            .to_string(),
        ))
        .unwrap();
    let duplicate_response = app.clone().oneshot(duplicate_request).await.unwrap();
    assert_eq!(duplicate_response.status(), StatusCode::UNAUTHORIZED);

    let approve_request = Request::builder()
        .method(Method::POST)
        .uri(&approve_path)
        .header("Content-Type", "application/json")
        .header(axum::http::header::COOKIE, &cookie_value)
        .body(Body::from(
            serde_json::json!({
                "auth_req_id": auth_req_id,
                "user_id": "ciba-user"
            })
            .to_string(),
        ))
        .unwrap();
    let approve_response = app.clone().oneshot(approve_request).await.unwrap();
    assert_eq!(approve_response.status(), StatusCode::OK);

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", build_dpop_proof("ciba-dpop-response"))
        .body(Body::from(pending_body.clone()))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    assert_eq!(token_json["token_type"], "DPoP");
    let claims = decode_claims(&state, token_json["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("ciba-client".into())));
    assert!(!claims.extra.contains_key("resource"));
    assert!(token_json["id_token"].as_str().unwrap().len() > 10);

    let replay_response = post_form(app, &token_path, pending_body).await;
    assert_eq!(replay_response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ciba_ping_does_not_follow_redirect() {
    check_ciba_ping_delivery(true, true).await;
}

#[tokio::test]
async fn ciba_ping_posts_to_authorized_destination() {
    check_ciba_ping_delivery(true, false).await;
}

#[tokio::test]
async fn ciba_ping_denial_preserves_approval_without_delivery() {
    check_ciba_ping_delivery(false, false).await;
}

async fn check_ciba_ping_delivery(authorized: bool, redirect: bool) {
    let target_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let target_capture = target_requests.clone();
    let target_app = Router::new().fallback(move || async move {
        target_capture.fetch_add(1, Ordering::SeqCst);
        StatusCode::OK
    });
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_origin = format!("http://{}", target.local_addr().unwrap());
    let target_uri = format!("http://{}/target", target.local_addr().unwrap());
    let target_task = tokio::spawn(async move { axum::serve(target, target_app).await.unwrap() });

    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let capture = captured.clone();
    let redirect_app = Router::new().route(
        "/ping",
        axum::routing::post(
            move |axum::Json(payload): axum::Json<serde_json::Value>| async move {
                capture.lock().unwrap().push(payload);
                (
                    if redirect {
                        StatusCode::TEMPORARY_REDIRECT
                    } else {
                        StatusCode::OK
                    },
                    [("location", target_uri)],
                )
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/ping", listener.local_addr().unwrap());
    let endpoint_origin = format!("http://{}", listener.local_addr().unwrap());
    let redirect_task =
        tokio::spawn(async move { axum::serve(listener, redirect_app).await.unwrap() });

    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0].protocols.oauth.ciba.mode = qid_core::config::CibaMode::Ping;
    config.realms[0]
        .client_callback_destinations
        .ciba_notification
        .allowed_origins = vec![target_origin];
    if authorized {
        config.realms[0]
            .client_callback_destinations
            .ciba_notification
            .allowed_origins
            .push(endpoint_origin);
    } else {
        // An entry for the other callback purpose must not authorize CIBA.
        config.realms[0]
            .client_callback_destinations
            .backchannel_logout
            .allowed_origins
            .push(endpoint_origin);
    }
    let (app, _, state) = setup_with_config(config).await;
    let mut client = ciba_client("ciba-client");
    client.backchannel_client_notification_endpoint = Some(endpoint);
    state.repo.update_client(&client).await.unwrap();
    state
        .repo
        .create_user(&User {
            id: "ciba-ping-user".to_string(),
            realm_id: "test".to_string(),
            email: Some("ciba-ping@example.com".to_string()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let response = post_form(
        app.clone(),
        &state.paths.backchannel_authentication,
        "client_id=ciba-client&client_secret=secret&login_hint=ciba-ping%40example.com&scope=openid"
            .to_string(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let auth_req_id = json["auth_req_id"].as_str().unwrap();
    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", "ciba-ping-user", "password", &[])
        .await
        .unwrap();
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "{}/approve",
            state.paths.backchannel_authentication
        ))
        .header("Content-Type", "application/json")
        .header(
            axum::http::header::COOKIE,
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(
            serde_json::json!({ "auth_req_id": auth_req_id, "user_id": "ciba-ping-user" })
                .to_string(),
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let stored = state
        .repo
        .get_backchannel_authentication_grant(&util::sha256_base64url(auth_req_id))
        .await
        .unwrap()
        .unwrap();
    assert!(stored.approved_at.is_some());
    if authorized {
        // Require the actual POST before checking the redirect target.
        for _ in 0..100 {
            if !captured.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(captured.lock().unwrap().len(), 1);
        assert_eq!(captured.lock().unwrap()[0]["auth_req_id"], auth_req_id);
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(captured.lock().unwrap().len(), usize::from(authorized));
    assert_eq!(target_requests.load(Ordering::SeqCst), 0);
    redirect_task.abort();
    target_task.abort();
}

#[tokio::test]
async fn authorization_code_used_twice_fails() {
    let (app, token_path, state) = setup().await;

    let user = User {
        id: "test-user-replay".to_string(),
        realm_id: "test".to_string(),
        email: Some("replay@example.com".to_string()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    state.repo.create_user(&user).await.unwrap();

    let code = "replay-code";
    let code_hash = util::sha256_base64url(code);
    let verifier = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0abc";
    let challenge = util::sha256_base64url(verifier);

    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: code_hash.clone(),
        client_id: "test-client".to_string(),
        user_id: "test-user-replay".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: util::now_seconds() + 3600,
        used: false,
        created_at: util::now_seconds(),
        session_id: None,
        dpop_jkt: None,
    };
    state
        .repo
        .create_authorization_code(&auth_code)
        .await
        .unwrap();

    // First use - should succeed
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={}",
        code, verifier
    );
    let resp1 = post_form(app.clone(), &token_path, body.clone()).await;
    assert_eq!(resp1.status(), StatusCode::OK);

    // Second use with same code - should fail
    let resp2 = post_form(app, &token_path, body).await;
    assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn authorization_code_expired_fails() {
    let (app, token_path, state) = setup().await;

    let user = User {
        id: "user-expired".to_string(),
        realm_id: "test".to_string(),
        email: Some("expired@example.com".to_string()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    state.repo.create_user(&user).await.unwrap();

    let code = "expired-code";
    let code_hash = util::sha256_base64url(code);
    let verifier = "x1y2z3w4v5u6t7s8r9q0p1o2i3u4y5t6r7e8w9q0abc";
    let challenge = util::sha256_base64url(verifier);

    let auth_code = AuthorizationCode {
        client_registration_id: Some("client-test-client".into()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash,
        client_id: "test-client".to_string(),
        user_id: "user-expired".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: Some(challenge),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: util::now_seconds() - 10,
        used: false,
        created_at: util::now_seconds() - 3600,
        session_id: None,
        dpop_jkt: None,
    };
    state
        .repo
        .create_authorization_code(&auth_code)
        .await
        .unwrap();

    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri=https://app.example.com/callback&code_verifier={}",
        code, verifier
    );
    let response = post_form(app, &token_path, body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn introspection_fails_closed_without_resource_servers() {
    let (app, token_path, state) = setup().await;

    let token_request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api",
        ))
        .unwrap();
    let token_response = app.clone().oneshot(token_request).await.unwrap();
    assert_eq!(token_response.status(), StatusCode::OK);
    let token_json = json_body(token_response).await;
    let access_token = token_json["access_token"].as_str().unwrap().to_string();

    for body in [
        format!("token={}", urlencoding::encode(&access_token)),
        "token=invalid-token-value".to_string(),
    ] {
        let request = Request::builder()
            .method(Method::POST)
            .uri(&state.paths.introspect)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    let authenticated_body = format!(
        "token={}&client_id=service-client&client_secret=secret",
        urlencoding::encode(&access_token)
    );
    let authenticated_response =
        post_form(app.clone(), &state.paths.introspect, authenticated_body).await;
    assert_eq!(authenticated_response.status(), StatusCode::UNAUTHORIZED);

    let invalid_authenticated_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.introspect)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "token=invalid-token-value&client_id=service-client&client_secret=secret",
        ))
        .unwrap();
    let invalid_authenticated_response = app.oneshot(invalid_authenticated_request).await.unwrap();
    assert_eq!(invalid_authenticated_response.status(), StatusCode::OK);
    let introspection = json_body(invalid_authenticated_response).await;
    assert_eq!(introspection["active"], false);
}

#[tokio::test]
async fn introspection_rejects_unauthenticated_invalid_token_with_resource_servers() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://default", &[], "introspection-client")];
    let (app, _, state) = setup_with_config(config).await;

    let response = post_form(app, &state.paths.introspect, "token=invalid-token-value").await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

const INTROSPECTION_JWT: &str = "application/token-introspection+jwt";

async fn verified_introspection_jwt(
    response: axum::response::Response,
    key: &Jwk,
    issuer: &str,
    audience: &str,
) -> serde_json::Value {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], INTROSPECTION_JWT);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let compact = std::str::from_utf8(&bytes).unwrap();
    qid_crypto::jwt::verify_jwt_signature_with_jwk(compact, key, "ES256").unwrap();
    let mut parts = compact.split('.');
    let header = qid_core::jwt::decode_jwt_json_part(parts.next().unwrap()).unwrap();
    assert_eq!(header["typ"], "token-introspection+jwt");
    let mut payload = qid_core::jwt::decode_jwt_json_part(parts.next().unwrap()).unwrap();
    assert_eq!(payload["iss"], issuer);
    assert_eq!(payload["aud"], audience);
    assert!(payload["iat"].as_u64().is_some());
    let claims = payload.as_object_mut().unwrap();
    assert!(claims.contains_key("iss"));
    assert!(claims.contains_key("aud"));
    assert!(claims.contains_key("iat"));
    assert!(!claims.contains_key("sub"));
    assert!(!claims.contains_key("exp"));
    claims.remove("token_introspection").unwrap()
}

async fn verify_with_pinned_pyjwt(fixture: serde_json::Value) -> std::process::Output {
    use std::{
        io::Write,
        process::{Command, Stdio},
        time::Duration,
    };

    tokio::task::spawn_blocking(move || {
        let mut child = Command::new("python3")
            .args([
                "-c",
                include_str!("../../ci/rfc9701-introspection/verify.py"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start pinned PyJWT resource-server verifier");
        let input = serde_json::to_vec(&fixture).expect("encode verifier fixture");
        child
            .stdin
            .take()
            .expect("verifier stdin")
            .write_all(&input)
            .expect("write verifier fixture");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                result => {
                    let kill = child.kill();
                    let reap = child.wait_with_output();
                    panic!("PyJWT verifier wait/timeout: {result:?}; kill={kill:?}; reap={reap:?}");
                }
            }
        }
        child.wait_with_output().expect("collect verifier output")
    })
    .await
    .expect("join PyJWT verifier")
}

#[tokio::test]
async fn rfc9701_introspection_signs_only_claims_for_the_selected_resource_server() {
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    let issuer = realm.issuer.clone();
    let oauth = &mut realm.protocols.oauth;
    oauth.introspection.jwt_response = true;
    oauth.introspection.signed_response_alg = IntrospectionSigningAlgorithm::Es256;
    let mut bound_server = test_server("api://bound", &[], "introspection-client");
    bound_server.require_sender_constraint = true;
    oauth.resource_servers = vec![
        test_server("api://profile", &["api"], "introspection-jwt-client"),
        test_server("api://payments", &[], "introspection-client"),
        bound_server,
    ];
    oauth.resource_servers[0]
        .introspection_client_ids
        .push("introspection-client".into());
    let key = generate_es256("introspection-test").unwrap();
    let signer = LocalSigner::from_ec_pem(&key.kid, key.private_pem.as_bytes()).unwrap();
    let (app, _, state) = setup_with_signer(config, signer).await;

    let now = util::now_seconds();
    let mut record = AccessToken {
        jti: "introspection-active".into(),
        family_id: None,
        user_id: "service:service-client".into(),
        client_id: "service-client".into(),
        client_registration_id: Some("client-service-client".into()),
        realm_id: "test".into(),
        scopes: vec!["api".into(), "internal".into()],
        audience: vec!["api://profile".into(), "api://bound".into()],
        resource: vec![
            "https://api.example.com/profile".into(),
            "https://api.example.com/bound".into(),
        ],
        authorization_details: None,
        cnf: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        nonce: None,
        sender_constraint: None,
        pairwise_subject: None,
        token_format: TokenFormat::Opaque,
        expires_at: now + 300,
        revoked: false,
        issued_at: now,
    };
    state.repo.create_access_token(&record).await.unwrap();
    record.jti = "introspection-bound-active".into();
    record.cnf = Some(serde_json::json!({ "jkt": "bound-key-thumbprint" }));
    state.repo.create_access_token(&record).await.unwrap();
    record.cnf = None;
    record.jti = "introspection-expired".into();
    record.expires_at = now - 1;
    state.repo.create_access_token(&record).await.unwrap();

    let send = |token: &str, credentials: &str, params: &str| {
        post_form_with_accept(
            app.clone(),
            &state.paths.introspect,
            format!("token={token}&{credentials}{params}"),
            Some("application/json, application/token-introspection+jwt;q=0.5"),
        )
    };
    let single = "client_id=introspection-jwt-client&client_secret=secret";
    let multiple = "client_id=introspection-client&client_secret=secret";
    let active = "oat_introspection-active";
    let invalid = "invalid-token-value";
    let unauthenticated = post_form_with_accept(
        app.clone(),
        &state.paths.introspect,
        format!("token={active}"),
        Some(INTROSPECTION_JWT),
    )
    .await;
    assert_eq!(unauthenticated.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(unauthenticated).await["error"], "invalid_client");
    let profile = "&audience=api://profile&resource=https://api.example.com/profile";
    let payments = "&resource=https://api.example.com/payments";

    for (credentials, params) in [(single, ""), (multiple, profile)] {
        let response = send(active, credentials, params).await;
        let payload =
            verified_introspection_jwt(response, &key.public_jwk, &issuer, "api://profile").await;
        assert_eq!(
            payload,
            serde_json::json!({
                "active": true,
                "sub": "service:service-client",
                "client_id": "service-client",
                "exp": now + 300,
                "scope": "api",
                "aud": ["api://profile"],
                "resource": ["https://api.example.com/profile"],
                "token_format": "opaque",
            })
        );
    }
    for (selection, audience) in [
        (payments, "api://payments"),
        ("&audience=api://bound", "api://bound"),
    ] {
        let response = send(active, multiple, selection).await;
        assert_eq!(
            verified_introspection_jwt(response, &key.public_jwk, &issuer, audience).await,
            serde_json::json!({"active": false}),
        );
    }
    let bound = "&audience=api://bound";
    for format in ["", "&response_format=jwt"] {
        let response = post_form(
            app.clone(),
            &state.paths.introspect,
            format!("token={active}&{multiple}{bound}{format}"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let payload = json_body(response).await;
        assert_eq!(payload["active"], false, "{format}");
        assert!(payload.get("token_introspection").is_none(), "{format}");
    }
    let response = send("oat_introspection-bound-active", multiple, bound).await;
    let payload =
        verified_introspection_jwt(response, &key.public_jwk, &issuer, "api://bound").await;
    assert_eq!(payload["active"], true);
    assert_eq!(payload["cnf"]["jkt"], "bound-key-thumbprint");
    for format in ["", "&response_format=jwt"] {
        let response = post_form(
            app.clone(),
            &state.paths.introspect,
            format!("token=oat_introspection-bound-active&{multiple}{bound}{format}"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let payload = json_body(response).await;
        assert_eq!(payload["active"], true, "{format}");
        assert_eq!(payload["cnf"]["jkt"], "bound-key-thumbprint", "{format}");
    }
    for token in [active, invalid] {
        let response = send(
            token,
            "client_id=introspection-client&client_secret=wrong",
            "",
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_client");
    }
    for (credentials, params) in [
        (multiple, ""),
        (single, payments),
        (
            multiple,
            "&audience=api://profile&resource=https://api.example.com/payments",
        ),
        (single, "&response_format=json"),
        (single, "&response_format=jwt"),
    ] {
        let response = send(active, credentials, params).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{params}");
        assert!(json_body(response).await.get("active").is_none());
    }
    state
        .repo
        .revoke_access_token("introspection-active", "test")
        .await
        .unwrap();
    for token in [invalid, active, "oat_introspection-expired"] {
        let response = send(token, single, "").await;
        assert_eq!(
            verified_introspection_jwt(response, &key.public_jwk, &issuer, "api://profile").await,
            serde_json::json!({"active": false}),
        );
    }
}

#[tokio::test]
#[ignore = "requires the pinned Python PyJWT resource-server verifier installed by CI"]
async fn rfc9701_pinned_pyjwt_resource_server() {
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    let issuer = realm.issuer.clone();
    realm.protocols.oauth.introspection.jwt_response = true;
    realm.protocols.oauth.introspection.signed_response_alg = IntrospectionSigningAlgorithm::Es256;
    realm.protocols.oauth.resource_servers = vec![test_server(
        "api://resource",
        &[],
        "introspection-jwt-client",
    )];
    let key = generate_es256("rfc9701-pyjwt-test").unwrap();
    let signer = LocalSigner::from_ec_pem(&key.kid, key.private_pem.as_bytes()).unwrap();
    let public_jwk = serde_json::to_value(&key.public_jwk).unwrap();
    let jwks = serde_json::json!({"keys": [public_jwk.clone()]});
    let (app, _, state) = setup_with_signer_and_jwks(config, signer, jwks).await;
    let public_jwk = state.jwks["keys"][0].clone();
    let now = util::now_seconds();
    let expires_at = now + 300;
    state
        .repo
        .create_access_token(&AccessToken {
            jti: "rfc9701-pyjwt-active".into(),
            family_id: None,
            user_id: "service:service-client".into(),
            client_id: "service-client".into(),
            client_registration_id: Some("client-service-client".into()),
            realm_id: "test".into(),
            scopes: vec!["api".into()],
            audience: vec!["api://resource".into()],
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            nonce: None,
            sender_constraint: None,
            pairwise_subject: None,
            token_format: TokenFormat::Opaque,
            expires_at,
            revoked: false,
            issued_at: now,
        })
        .await
        .unwrap();

    for (token, active) in [("oat_rfc9701-pyjwt-active", true), ("invalid-token", false)] {
        let response = post_form_with_accept(
            app.clone(),
            &state.paths.introspect,
            format!("token={token}&client_id=introspection-jwt-client&client_secret=secret"),
            Some(INTROSPECTION_JWT),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], INTROSPECTION_JWT);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let compact = std::str::from_utf8(&bytes).unwrap().to_string();
        let output = verify_with_pinned_pyjwt(serde_json::json!({
            "jwt": compact,
            "jwk": public_jwk.clone(),
            "issuer": issuer.clone(),
            "audience": "api://resource",
            "active": active,
            "subject": "service:service-client",
            "expires_at": expires_at,
        }))
        .await;
        assert!(
            output.status.success(),
            "PyJWT verifier failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    state.repo.as_ref().clone().close().await;
}

struct FailingIntrospectionSigner {
    inner: LocalSigner,
}

impl qid_core::jwt::Signer for FailingIntrospectionSigner {
    fn sign(&self, _claims: &JwtClaims) -> anyhow::Result<String> {
        anyhow::bail!("introspection signing unavailable")
    }
    fn sign_with_typ(&self, _claims: &JwtClaims, _typ: &str) -> anyhow::Result<String> {
        anyhow::bail!("introspection signing unavailable")
    }
    fn decode_signature_only(
        &self,
        token: &str,
    ) -> anyhow::Result<qid_core::jwt::TokenData<JwtClaims>> {
        self.inner.decode_signature_only(token)
    }
    fn decode_with_aud(
        &self,
        token: &str,
        expected_audience: &str,
    ) -> anyhow::Result<qid_core::jwt::TokenData<JwtClaims>> {
        self.inner.decode_with_aud(token, expected_audience)
    }
    fn algorithm(&self) -> &'static str {
        self.inner.algorithm()
    }
}

#[tokio::test]
async fn jwt_introspection_signing_failure_fails_closed_without_disclosure() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.introspection.jwt_response = true;
    config.realms[0].protocols.oauth.resource_servers = vec![test_server(
        "api://default",
        &[],
        "introspection-jwt-client",
    )];
    let key = generate_es256("introspection-failure-test").unwrap();
    let signer = || LocalSigner::from_ec_pem(&key.kid, key.private_pem.as_bytes()).unwrap();
    let (app, token_path, state) = setup_with_signer(config.clone(), signer()).await;
    let token = mint_access_token(app.clone(), &token_path,
        "grant_type=client_credentials&client_id=introspection-jwt-client&client_secret=secret&scope=api&resource=https%3A%2F%2Fapi.example.com%2Fdefault",
    ).await;
    let form = format!("token={token}&client_id=introspection-jwt-client&client_secret=secret");

    // An omitted algorithm means RS256, even when a different public signer is present.
    let response =
        post_form_with_accept(app, &state.paths.introspect, &form, Some(INTROSPECTION_JWT)).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("algorithm is unavailable")
    );

    // With a matching algorithm, simulate a backend signing failure instead.
    config.realms[0]
        .protocols
        .oauth
        .introspection
        .signed_response_alg = IntrospectionSigningAlgorithm::Es256;
    let failing_state = Arc::new(
        SharedState::new(
            config,
            state.repo.clone(),
            Arc::new(FailingIntrospectionSigner { inner: signer() }),
            serde_json::json!({"keys": []}),
        )
        .unwrap(),
    );
    let failing_app = qid_oauth::routes(
        &failing_state.paths,
        failing_state.config.server.max_dcr_request_bytes,
    )
    .with_state(failing_state.clone());
    for (body, accept, status, error) in [
        (
            form.clone(),
            Some(INTROSPECTION_JWT),
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to sign JWT introspection response",
        ),
        (
            format!("{form}&response_format=jwt"),
            None,
            StatusCode::BAD_REQUEST,
            "crypto_error",
        ),
    ] {
        let response =
            post_form_with_accept(failing_app.clone(), &state.paths.introspect, body, accept).await;
        assert_eq!(response.status(), status);
        let body = json_body(response).await;
        assert!(body["error"].as_str().unwrap().contains(error));
        assert!(
            !body
                .to_string()
                .contains("introspection signing unavailable"),
            "signer diagnostics must not be exposed: {body}"
        );
        assert_eq!(
            body.as_object().unwrap().len(),
            1,
            "must not disclose token metadata: {body}"
        );
    }

    let json_response = post_form(failing_app, &state.paths.introspect, form).await;
    assert_eq!(json_response.status(), StatusCode::OK);
    let json = json_body(json_response).await;
    assert_eq!(json["active"], true);
    assert!(json.get("token_introspection").is_none());
}

#[tokio::test]
async fn multi_audience_issuance_names_every_resource_server() {
    let (app, token_path, state) = setup_with_oauth(|oauth| {
        oauth.resource_servers = vec![
            test_server("api://profile", &[], "introspection-client"),
            test_server("api://payments", &[], "introspection-client"),
        ]
    })
    .await;

    let token = mint_access_token(
        app.clone(),
        &token_path,
        "grant_type=client_credentials&client_id=service-client&client_secret=secret&scope=api&audience=api%3A%2F%2Fprofile%20api%3A%2F%2Fpayments",
    )
    .await;

    // The signed JWT names both audiences in array form — previously only
    // the first was signed, leaving the second RS unable to validate it.
    let claims = decode_claims(&state, &token);
    assert_eq!(claims.audiences(), ["api://payments", "api://profile"]);
    // Either named resource server validates the token locally.
    for audience in ["api://profile", "api://payments"] {
        assert!(state.signer.decode_with_aud(&token, audience).is_ok());
    }
    assert!(state.signer.decode_with_aud(&token, "api://other").is_err());

    // Introspection serves the stored audience set per resource server: the
    // caller disambiguates a multi-target token via `audience`, and the
    // response is filtered to that server.
    for audience in ["api://profile", "api://payments"] {
        let introspection = post_introspect(
            app.clone(),
            &state.paths.introspect,
            format!(
                "token={}&client_id=introspection-client&client_secret=secret&audience={}",
                urlencoding::encode(&token),
                urlencoding::encode(audience)
            ),
        )
        .await;
        assert_eq!(introspection["active"], true);
        assert_eq!(introspection["aud"], serde_json::json!([audience]));
    }
    // Without disambiguation a multi-target token stays inactive rather
    // than leaking another server's view.
    let ambiguous = post_introspect(
        app,
        &state.paths.introspect,
        format!(
            "token={}&client_id=introspection-client&client_secret=secret",
            urlencoding::encode(&token)
        ),
    )
    .await;
    assert_eq!(ambiguous["active"], serde_json::Value::Bool(false));
}

#[tokio::test]
async fn dynamic_client_registration_defaults_require_par_to_false() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let (app, _, state) = setup_with_config(config).await;
    let path = state.paths.dynamic_client_registration.clone();

    // A request that omits the RFC 9126 metadata registers an opt-out
    // client, so existing integrations keep their behavior.
    let request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-par-default","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(
        json["require_pushed_authorization_requests"],
        serde_json::Value::Bool(false)
    );
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-par-default")
        .await
        .unwrap()
        .expect("DCR should persist the default client");
    assert!(
        !client.require_pushed_authorization_requests,
        "an omitted PAR metadata must persist as false"
    );
}

#[tokio::test]
async fn dynamic_client_registration_round_trips_require_par() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    config.realms[0].protocols.oauth.par.enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    let create_path = state.paths.dynamic_client_registration.clone();
    let create_request = Request::builder()
        .method(Method::POST)
        .uri(&create_path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-par-flagged","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none","require_pushed_authorization_requests":true}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::OK);
    let create_json = json_body(create_response).await;
    assert_eq!(
        create_json["require_pushed_authorization_requests"],
        serde_json::Value::Bool(true)
    );
    let registration_access_token = create_json["registration_access_token"]
        .as_str()
        .expect("DCR must issue a management token")
        .to_string();

    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-par-flagged")
        .await
        .unwrap()
        .expect("DCR should persist the flagged client");
    assert!(
        client.require_pushed_authorization_requests,
        "the RFC 9126 metadata must persist on create"
    );

    // The management read answers the stored metadata.
    let update_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-par-flagged");
    let get_request = Request::builder()
        .method(Method::GET)
        .uri(&update_path)
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    assert_eq!(
        json_body(get_response).await["require_pushed_authorization_requests"],
        serde_json::Value::Bool(true)
    );

    // The management update carries the metadata back to opt-out.
    let update_request = Request::builder()
        .method(Method::PUT)
        .uri(&update_path)
        .header("Content-Type", "application/json")
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::from(
            r#"{"client_id":"dcr-par-flagged","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none","require_pushed_authorization_requests":false}"#,
        ))
        .unwrap();
    let update_response = app.oneshot(update_request).await.unwrap();
    assert_eq!(update_response.status(), StatusCode::OK);
    assert_eq!(
        json_body(update_response).await["require_pushed_authorization_requests"],
        serde_json::Value::Bool(false)
    );
    let updated = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-par-flagged")
        .await
        .unwrap()
        .expect("DCR management update should preserve client");
    assert!(
        !updated.require_pushed_authorization_requests,
        "the RFC 9126 metadata must persist on update"
    );
}

#[tokio::test]
async fn dynamic_client_registration_refuses_required_par_when_par_is_disabled() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    let (app, _, state) = setup_with_config(config).await;
    let path = state.paths.dynamic_client_registration.clone();

    let rejected_create = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-par-disabled","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none","require_pushed_authorization_requests":true}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(rejected_create).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(response).await["error"],
        "invalid_client_metadata"
    );

    // The rejected create left no client; an opt-out client can register in
    // this realm, but cannot change to requiring PAR while the endpoint is
    // disabled.
    let accepted_create = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-par-disabled","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(accepted_create).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let registration = json_body(response).await;
    let registration_access_token = registration["registration_access_token"]
        .as_str()
        .expect("DCR must issue a management token")
        .to_string();

    let update_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-par-disabled");
    let rejected_update = Request::builder()
        .method(Method::PUT)
        .uri(&update_path)
        .header("Content-Type", "application/json")
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::from(
            r#"{"client_id":"dcr-par-disabled","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none","require_pushed_authorization_requests":true}"#,
        ))
        .unwrap();
    let response = app.oneshot(rejected_update).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(response).await["error"],
        "invalid_client_metadata"
    );

    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-par-disabled")
        .await
        .unwrap()
        .expect("the original unmarked client must remain");
    assert!(
        !client.require_pushed_authorization_requests,
        "rejected DCR metadata must not mutate the existing client"
    );
}

// Exercise both public polling protocols against the same resource policy,
// without bypassing either approval surface or token-endpoint proof validation.
async fn resource_bound_polling_flow(ciba: bool, require_proof: bool) {
    let mut config = test_helpers::test_config();
    let oauth = &mut config.realms[0].protocols.oauth;
    oauth.device_authorization.enabled = true;
    oauth.ciba.enabled = true;
    oauth.dpop.enabled = true;
    let mut target = test_server("api://bound", &["read", "openid"], "unused");
    target.require_sender_constraint = require_proof;
    oauth.resource_servers = vec![target, test_server("api://other", &["read"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    let mut client = if ciba {
        ciba_client("ciba-client")
    } else {
        device_test_client("bound-device", "bound-device")
    };
    client.grant_types.push("refresh_token".into());
    if ciba {
        state.repo.update_client(&client).await.unwrap();
    } else {
        state.repo.create_client(&client).await.unwrap();
    }
    state
        .repo
        .create_user(&User {
            id: "bound-user".into(),
            realm_id: "test".into(),
            email: Some("bound@example.com".into()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let initiation_path = if ciba {
        &state.paths.backchannel_authentication
    } else {
        &state.paths.device_authorization
    };
    let client_form = if ciba {
        "client_id=ciba-client&client_secret=secret"
    } else {
        "client_id=bound-device"
    };
    let initiation = format!("{client_form}&login_hint=bound%40example.com");
    for suffix in [
        "scope=read",
        "scope=read&resource=https://api.example.com/unknown",
        "scope=admin&resource=https://api.example.com/bound",
    ] {
        let response = post_form(
            app.clone(),
            initiation_path,
            format!("{initiation}&{suffix}"),
        )
        .await;
        assert!(
            response.status().is_client_error(),
            "invalid initiation accepted: {suffix}"
        );
    }
    // Even a sender-constrained target is selectable without proof at initiation.
    let response = post_form(
        app.clone(),
        initiation_path,
        format!("{initiation}&scope=read%20openid&resource=https://api.example.com/bound"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let authorization = json_body(response).await;
    let secret = authorization[if ciba { "auth_req_id" } else { "device_code" }]
        .as_str()
        .unwrap();
    let secret_hash = util::sha256_base64url(secret);
    let poll = if ciba {
        format!("grant_type=urn:openid:params:grant-type:ciba&{client_form}&auth_req_id={secret}")
    } else {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&{client_form}&device_code={secret}"
        )
    };
    assert_eq!(
        post_token_status(app.clone(), &token_path, poll.clone()).await,
        StatusCode::UNAUTHORIZED
    );
    if !ciba {
        let page = get_response(
            app.clone(),
            authorization["verification_uri_complete"].as_str().unwrap(),
        )
        .await;
        assert_eq!(page.status(), StatusCode::OK);
        let html = String::from_utf8(
            page.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("Resource: https://api.example.com/bound"));
        assert!(html.contains("read openid"));
    }
    let session = SessionManager::new(state.repo.clone(), 15, 1)
        .create("test", "bound-user", "password", &[])
        .await
        .unwrap();
    let approval = if ciba {
        serde_json::json!({"auth_req_id": secret, "user_id": "bound-user", "resource": "https://api.example.com/other", "scope": "admin", "audience": "api://other"})
    } else {
        serde_json::json!({"user_code": authorization["user_code"], "resource": "https://api.example.com/other", "scope": "admin", "audience": "api://other"})
    };
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("{initiation_path}/approve"))
        .header("Content-Type", "application/json")
        .header(
            "Cookie",
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(approval.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::OK
    );
    for suffix in [
        "resource=https://api.example.com/other",
        "audience=api://other",
        "scope=admin",
        "scope=read%20openid%20admin",
    ] {
        assert!(
            post_token_status(app.clone(), &token_path, format!("{poll}&{suffix}"))
                .await
                .is_client_error()
        );
    }
    // Reopening the policy over the same durable grant must check the current
    // registration, audience, ceiling, and sender requirement before consumption.
    for mutation in 0..4 {
        let mut changed = state.config.clone();
        let servers = &mut changed.realms[0].protocols.oauth.resource_servers;
        match mutation {
            0 => servers.clear(),
            1 => servers[0].audience = "api://replacement".into(),
            2 => servers[0].scopes = vec!["unrelated".into()],
            _ => servers[0].require_sender_constraint = true,
        }
        let changed_state = Arc::new(
            SharedState::new(
                changed,
                state.repo.clone(),
                state.signer.clone(),
                state.jwks.clone(),
            )
            .unwrap(),
        );
        let changed_app = qid_oauth::routes(
            &changed_state.paths,
            changed_state.config.server.max_dcr_request_bytes,
        )
        .with_state(changed_state);
        assert!(
            post_token_status(changed_app, &token_path, poll.clone())
                .await
                .is_client_error()
        );
    }
    if require_proof {
        assert_eq!(
            post_token_status(app.clone(), &token_path, poll.clone()).await,
            StatusCode::UNAUTHORIZED
        );
        let forged = Request::builder()
            .method(Method::POST)
            .uri(&token_path)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("x-qid-mtls-x5t-s256", "forged-certificate")
            .body(Body::from(poll.clone()))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(forged).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let (resource, audience, scopes, consumed) = if ciba {
        let grant = state
            .repo
            .get_backchannel_authentication_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap();
        (grant.resource, grant.audience, grant.scopes, grant.consumed)
    } else {
        let grant = state
            .repo
            .get_device_authorization_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap();
        (grant.resource, grant.audience, grant.scopes, grant.consumed)
    };
    assert_eq!(resource, ["https://api.example.com/bound"]);
    assert_eq!(audience, ["api://bound"]);
    assert_eq!(scopes, ["read", "openid"]);
    assert!(!consumed, "refusals consumed the approved grant");
    // Cover omitted and explicit matching target/audience, plus valid downscope.
    let token_body = if require_proof {
        format!("{poll}&scope=read&resource=https://api.example.com/bound&audience=api://bound")
    } else {
        poll.clone()
    };
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded");
    if require_proof {
        request = request.header("DPoP", build_dpop_proof("bound-poll-issue"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(token_body)).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let token = json_body(response).await;
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
    assert_eq!(
        token["scope"],
        if require_proof { "read" } else { "read openid" }
    );
    if require_proof {
        assert!(claims.extra["cnf"]["jkt"].is_string());
    }
    if ciba {
        let id = decode_claims(&state, token["id_token"].as_str().unwrap());
        assert_eq!(id.aud, Some(Audience::Single("ciba-client".into())));
    }
    assert_eq!(
        post_token_status(app.clone(), &token_path, poll).await,
        StatusCode::UNAUTHORIZED
    );
    let refresh = format!(
        "grant_type=refresh_token&{client_form}&refresh_token={}",
        token["refresh_token"].as_str().unwrap()
    );
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded");
    if require_proof {
        request = request.header("DPoP", build_dpop_proof("bound-poll-refresh"));
    }
    let response = app
        .oneshot(request.body(Body::from(refresh)).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let refreshed = json_body(response).await;
    let claims = decode_claims(&state, refreshed["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
}

#[tokio::test]
async fn ciba_approval_context_returns_bound_target_without_approving() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://bound", &["read", "openid"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_user(&User {
            id: "context-user".into(),
            realm_id: "test".into(),
            email: Some("context-user@example.com".into()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "context-other".into(),
            realm_id: "test".into(),
            email: Some("context-other@example.com".into()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let response = post_form(
        app.clone(),
        &state.paths.backchannel_authentication,
        "client_id=ciba-client&client_secret=secret&login_hint=context-user%40example.com&scope=read%20openid&resource=https://api.example.com/bound",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let auth_req_id = json_body(response).await["auth_req_id"]
        .as_str()
        .unwrap()
        .to_string();
    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", "context-user", "password", &[])
        .await
        .unwrap();
    let cookie = format!(
        "{}={}",
        state.config.realms[0].sessions.browser.cookie_name, session.id
    );
    let other_session = sessions
        .create("test", "context-other", "password", &[])
        .await
        .unwrap();
    let other_cookie = format!(
        "{}={}",
        state.config.realms[0].sessions.browser.cookie_name, other_session.id
    );
    let context_path = format!(
        "{}/approve?auth_req_id={auth_req_id}",
        state.paths.backchannel_authentication
    );
    let context_request = Request::builder()
        .method(Method::GET)
        .uri(&context_path)
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let context_response = app.clone().oneshot(context_request).await.unwrap();
    assert_eq!(context_response.status(), StatusCode::OK);
    let context = json_body(context_response).await;
    assert_eq!(context["client_id"], "ciba-client");
    assert_eq!(context["scopes"], serde_json::json!(["read", "openid"]));
    assert_eq!(
        context["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
    assert_eq!(context["audience"], serde_json::json!(["api://bound"]));
    // No session cookie fails closed, and another user learns nothing.
    let anonymous = Request::builder()
        .method(Method::GET)
        .uri(&context_path)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(anonymous).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let wrong_user = Request::builder()
        .method(Method::GET)
        .uri(&context_path)
        .header(axum::http::header::COOKIE, &other_cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(wrong_user).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let unknown = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "{}/approve?auth_req_id=ciba_unknown",
            state.paths.backchannel_authentication
        ))
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(unknown).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    // The read-only context fetch approved and consumed nothing.
    let stored = state
        .repo
        .get_backchannel_authentication_grant(&util::sha256_base64url(&auth_req_id))
        .await
        .unwrap()
        .expect("context read must not remove the grant");
    assert!(stored.approved_at.is_none());
    assert!(!stored.consumed);
    // The existing approval path still completes the same grant.
    let approve = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "{}/approve",
            state.paths.backchannel_authentication
        ))
        .header("Content-Type", "application/json")
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::from(
            serde_json::json!({"auth_req_id": auth_req_id, "user_id": "context-user"}).to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(approve).await.unwrap().status(),
        StatusCode::OK
    );
    // After token redemption consumes the grant, the context is gone too.
    let redeemed = post_form(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-client&client_secret=secret&auth_req_id={auth_req_id}"
        ),
    )
    .await;
    assert_eq!(redeemed.status(), StatusCode::OK);
    let consumed = Request::builder()
        .method(Method::GET)
        .uri(&context_path)
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(consumed).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    // An expired grant is likewise invisible to the context reader.
    let expired_id = "ciba_expired_context";
    state
        .repo
        .store_backchannel_authentication_grant(&qid_core::models::BackchannelAuthenticationGrant {
            client_registration_id: Some("client-ciba-client".into()),
            auth_req_id_hash: util::sha256_base64url(expired_id),
            client_id: "ciba-client".to_string(),
            realm_id: "test".to_string(),
            login_hint: "context-user@example.com".to_string(),
            binding_message: None,
            scopes: vec!["read".to_string()],
            resource: vec!["https://api.example.com/bound".to_string()],
            audience: vec!["api://bound".to_string()],
            user_id: Some("context-user".to_string()),
            expires_at: util::now_seconds().saturating_sub(1),
            approved_at: None,
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: util::now_seconds().saturating_sub(700),
        })
        .await
        .unwrap();
    let expired = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "{}/approve?auth_req_id={expired_id}",
            state.paths.backchannel_authentication
        ))
        .header(axum::http::header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(expired).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn ciba_approval_context_returns_stored_binding_message() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_user(&User {
            id: "binding-user".into(),
            realm_id: "test".into(),
            email: Some("binding-user@example.com".into()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", "binding-user", "password", &[])
        .await
        .unwrap();
    let cookie = format!(
        "{}={}",
        state.config.realms[0].sessions.browser.cookie_name, session.id
    );
    let binding_message = "Approve payment of 42 EUR to Example Shop";
    let mut auth_req_ids = Vec::new();
    for message in [Some(binding_message), None] {
        let form = match message {
            Some(message) => format!(
                "client_id=ciba-client&client_secret=secret&login_hint=binding-user%40example.com&scope=openid&binding_message={}",
                urlencoding::encode(message)
            ),
            None => "client_id=ciba-client&client_secret=secret&login_hint=binding-user%40example.com&scope=openid".to_string(),
        };
        let response = post_form(app.clone(), &state.paths.backchannel_authentication, form).await;
        assert_eq!(response.status(), StatusCode::OK);
        auth_req_ids.push(
            json_body(response).await["auth_req_id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    let mut contexts = Vec::new();
    for auth_req_id in auth_req_ids {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "{}/approve?auth_req_id={auth_req_id}",
                state.paths.backchannel_authentication
            ))
            .header(axum::http::header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        contexts.push(json_body(response).await);
    }
    assert_eq!(contexts[0]["binding_message"], binding_message);
    assert!(contexts[1].get("binding_message").is_none());
}

#[tokio::test]
async fn device_resource_binding_survives_approval_and_polling() {
    for require_proof in [false, true] {
        resource_bound_polling_flow(false, require_proof).await;
    }
}

#[tokio::test]
async fn ciba_resource_binding_survives_approval_and_polling() {
    for require_proof in [false, true] {
        resource_bound_polling_flow(true, require_proof).await;
    }
}

#[tokio::test]
async fn unconfigured_resource_targets_are_rejected_without_changing_default_grants() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.ciba.enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client(
            "unconfigured-device",
            "unconfigured-device",
        ))
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "unconfigured-resource-user".into(),
            realm_id: "test".into(),
            email: Some("unconfigured-resource@example.com".into()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();

    for (path, request, fallback) in [
        (
            state.paths.device_authorization.as_str(),
            "client_id=unconfigured-device&scope=read&resource=https://api.example.com/unknown",
            "client_id=unconfigured-device&scope=read",
        ),
        (
            state.paths.backchannel_authentication.as_str(),
            "client_id=ciba-client&client_secret=secret&login_hint=unconfigured-resource%40example.com&scope=openid&resource=https://api.example.com/unknown",
            "client_id=ciba-client&client_secret=secret&login_hint=unconfigured-resource%40example.com&scope=openid",
        ),
    ] {
        assert!(
            post_form(app.clone(), path, request)
                .await
                .status()
                .is_client_error()
        );
        assert_eq!(
            post_form(app.clone(), path, fallback).await.status(),
            StatusCode::OK
        );
    }
}

fn basic_auth_header(client_id: &str, secret: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}").as_bytes())
}

async fn token_with_headers(
    app: Router,
    uri: &str,
    headers: Vec<(&str, String)>,
    form_body: String,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("Content-Type", "application/x-www-form-urlencoded");
    for (name, value) in headers {
        request = request.header(name, value);
    }
    app.oneshot(request.body(Body::from(form_body)).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn device_client_mismatch_cannot_redeem_bound_grant() {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.private_key_jwt.enabled = true;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://bound", &["read", "openid"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&device_test_client("mismatch-b-id", "mismatch-b"))
        .await
        .unwrap();
    let mut attacker = base_test_client(
        "attacker-a",
        ClientType::Confidential,
        "client_secret_basic",
        vec!["urn:ietf:params:oauth:grant-type:device_code".to_string()],
    );
    attacker.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    state.repo.create_client(&attacker).await.unwrap();
    let mut pkjwt_attacker = private_key_jwt_client("mismatch-pkjwt");
    pkjwt_attacker
        .grant_types
        .push("urn:ietf:params:oauth:grant-type:device_code".to_string());
    state.repo.create_client(&pkjwt_attacker).await.unwrap();
    state
        .repo
        .create_user(&User {
            id: "mismatch-user".into(),
            realm_id: "test".into(),
            email: Some("mismatch@example.com".into()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();

    let authorize = post_form(
        app.clone(),
        &state.paths.device_authorization,
        "client_id=mismatch-b&scope=read%20openid&resource=https%3A%2F%2Fapi.example.com%2Fbound",
    )
    .await;
    assert_eq!(authorize.status(), StatusCode::OK);
    let authorization = json_body(authorize).await;
    let device_code = authorization["device_code"].as_str().unwrap().to_string();
    let user_code = authorization["user_code"].as_str().unwrap().to_string();
    let device_code_hash = util::sha256_base64url(&device_code);

    let sessions = SessionManager::new(state.repo.clone(), 60, 24);
    let session = sessions
        .create(
            "test",
            "mismatch-user",
            "password",
            &["password".to_string()],
        )
        .await
        .unwrap();
    let approve = Request::builder()
        .method(Method::POST)
        .uri(format!("{}/approve", state.paths.device_authorization))
        .header("Content-Type", "application/json")
        .header(
            "Cookie",
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(format!(
            r#"{{"user_code":"{user_code}","user_id":"mismatch-user"}}"#
        )))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(approve).await.unwrap().status(),
        StatusCode::OK
    );

    // Confidential attacker A authenticates validly as itself but names B's
    // grant: both Basic and private_key_jwt attempts must fail unconsumed.
    let basic_poll = format!(
        "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=mismatch-b&device_code={device_code}"
    );
    let basic_attack = token_with_headers(
        app.clone(),
        &token_path,
        vec![(
            "Authorization",
            format!("Basic {}", basic_auth_header("attacker-a", "secret")),
        )],
        basic_poll,
    )
    .await;
    assert_eq!(basic_attack.status(), StatusCode::UNAUTHORIZED);
    let assertion = build_client_assertion("mismatch-pkjwt", "mismatch-pkjwt-1");
    let pkjwt_attack = token_with_headers(
        app.clone(),
        &token_path,
        vec![],
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=mismatch-b&device_code={device_code}&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={assertion}"
        ),
    )
    .await;
    assert_eq!(pkjwt_attack.status(), StatusCode::UNAUTHORIZED);
    let grant = state
        .repo
        .get_device_authorization_grant(&device_code_hash)
        .await
        .unwrap()
        .expect("mismatched attempts must leave the grant stored");
    assert!(
        !grant.consumed,
        "client mismatch must not consume another client's grant"
    );

    // B's own public polling still redeems the approved, resource-bound grant.
    let token = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=mismatch-b&device_code={device_code}"
        ),
    )
    .await;
    assert_eq!(token["scope"], "read openid");
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
}

#[tokio::test]
async fn ciba_client_mismatch_cannot_redeem_bound_grant() {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://bound", &["read", "openid"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    state
        .repo
        .create_client(&ciba_client("mismatch-ciba-b"))
        .await
        .unwrap();
    let mut attacker = base_test_client(
        "attacker-ciba-a",
        ClientType::Confidential,
        "client_secret_basic",
        vec!["urn:openid:params:grant-type:ciba".to_string()],
    );
    attacker.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    state.repo.create_client(&attacker).await.unwrap();
    state
        .repo
        .create_user(&User {
            id: "mismatch-ciba-user".into(),
            realm_id: "test".into(),
            email: Some("mismatch-ciba@example.com".into()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();

    let initiate = post_form(
        app.clone(),
        &state.paths.backchannel_authentication,
        "client_id=mismatch-ciba-b&client_secret=secret&login_hint=mismatch-ciba%40example.com&scope=read%20openid&resource=https%3A%2F%2Fapi.example.com%2Fbound",
    )
    .await;
    assert_eq!(initiate.status(), StatusCode::OK);
    let auth_req_id = json_body(initiate).await["auth_req_id"]
        .as_str()
        .unwrap()
        .to_string();
    let auth_req_id_hash = util::sha256_base64url(&auth_req_id);

    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", "mismatch-ciba-user", "password", &[])
        .await
        .unwrap();
    let approve = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "{}/approve",
            state.paths.backchannel_authentication
        ))
        .header("Content-Type", "application/json")
        .header(
            axum::http::header::COOKIE,
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(
            serde_json::json!({"auth_req_id": auth_req_id, "user_id": "mismatch-ciba-user"})
                .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(approve).await.unwrap().status(),
        StatusCode::OK
    );

    let attack = token_with_headers(
        app.clone(),
        &token_path,
        vec![(
            "Authorization",
            format!("Basic {}", basic_auth_header("attacker-ciba-a", "secret")),
        )],
        format!(
            "grant_type=urn:openid:params:grant-type:ciba&client_id=mismatch-ciba-b&auth_req_id={auth_req_id}"
        ),
    )
    .await;
    assert_eq!(attack.status(), StatusCode::UNAUTHORIZED);
    let grant = state
        .repo
        .get_backchannel_authentication_grant(&auth_req_id_hash)
        .await
        .unwrap()
        .expect("mismatched attempts must leave the grant stored");
    assert!(
        !grant.consumed,
        "client mismatch must not consume another client's grant"
    );

    let token = post_token_json(
        app.clone(),
        &token_path,
        format!(
            "grant_type=urn:openid:params:grant-type:ciba&client_id=mismatch-ciba-b&client_secret=secret&auth_req_id={auth_req_id}"
        ),
    )
    .await;
    assert_eq!(token["scope"], "read openid");
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
    let id_token = decode_claims(&state, token["id_token"].as_str().unwrap());
    assert_eq!(
        id_token.aud,
        Some(Audience::Single("mismatch-ciba-b".into()))
    );
}

async fn default_scope_tokenization_flow(ciba: bool) {
    let mut config = test_helpers::test_config();
    if ciba {
        config.realms[0].protocols.oauth.ciba.enabled = true;
        config.realms[0].protocols.oidc.default_scope = "read openid".to_string();
    } else {
        config.realms[0]
            .protocols
            .oauth
            .device_authorization
            .enabled = true;
        config.realms[0].protocols.oauth.default_scope = "read openid".to_string();
    }
    config.realms[0].protocols.oauth.resource_servers =
        vec![test_server("api://bound", &["read", "openid"], "unused")];
    let (app, token_path, state) = setup_with_config(config).await;
    let client_id = if ciba {
        "default-scope-ciba"
    } else {
        "default-scope-device"
    };
    if ciba {
        let mut client = ciba_client(client_id);
        client.grant_types.push("refresh_token".into());
        state.repo.create_client(&client).await.unwrap();
    } else {
        let mut client = device_test_client("default-scope-device-id", client_id);
        client.grant_types.push("refresh_token".into());
        state.repo.create_client(&client).await.unwrap();
    }
    state
        .repo
        .create_user(&User {
            id: format!("{client_id}-user"),
            realm_id: "test".into(),
            email: Some(format!("{client_id}-user@example.com")),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();

    // Omit scope at initiation: the configured "read openid" default must be
    // stored as two scopes so the resource ceiling still admits the target.
    let initiation_path = if ciba {
        state.paths.backchannel_authentication.clone()
    } else {
        state.paths.device_authorization.clone()
    };
    let initiation = if ciba {
        format!(
            "client_id={client_id}&client_secret=secret&login_hint={client_id}-user%40example.com&resource=https%3A%2F%2Fapi.example.com%2Fbound"
        )
    } else {
        format!("client_id={client_id}&resource=https%3A%2F%2Fapi.example.com%2Fbound")
    };
    let response = post_form(app.clone(), &initiation_path, initiation).await;
    assert_eq!(response.status(), StatusCode::OK);
    let authorization = json_body(response).await;
    let secret = authorization[if ciba { "auth_req_id" } else { "device_code" }]
        .as_str()
        .unwrap()
        .to_string();
    let secret_hash = util::sha256_base64url(&secret);
    let (stored_scopes, consumed) = if ciba {
        let grant = state
            .repo
            .get_backchannel_authentication_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap();
        (grant.scopes, grant.consumed)
    } else {
        let grant = state
            .repo
            .get_device_authorization_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap();
        (grant.scopes, grant.consumed)
    };
    assert_eq!(
        stored_scopes,
        vec!["read".to_string(), "openid".to_string()]
    );
    assert!(!consumed);

    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", &format!("{client_id}-user"), "password", &[])
        .await
        .unwrap();
    let approval = if ciba {
        serde_json::json!({"auth_req_id": secret, "user_id": format!("{client_id}-user")})
    } else {
        serde_json::json!({"user_code": authorization["user_code"], "user_id": format!("{client_id}-user")})
    };
    let approve = Request::builder()
        .method(Method::POST)
        .uri(format!("{initiation_path}/approve"))
        .header("Content-Type", "application/json")
        .header(
            axum::http::header::COOKIE,
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(approval.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(approve).await.unwrap().status(),
        StatusCode::OK
    );

    // Narrower polling against the tokenized default issues a bound token.
    let client_form = if ciba {
        format!("client_id={client_id}&client_secret=secret")
    } else {
        format!("client_id={client_id}")
    };
    let poll = if ciba {
        format!(
            "grant_type=urn:openid:params:grant-type:ciba&{client_form}&auth_req_id={secret}&scope=read"
        )
    } else {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&{client_form}&device_code={secret}&scope=read"
        )
    };
    let token = post_token_json(app.clone(), &token_path, poll).await;
    assert_eq!(token["scope"], "read");
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
}

#[tokio::test]
async fn device_omitted_scope_tokenizes_configured_default() {
    default_scope_tokenization_flow(false).await;
}

#[tokio::test]
async fn ciba_omitted_scope_tokenizes_configured_default() {
    default_scope_tokenization_flow(true).await;
}

async fn mtls_bound_polling_flow(ciba: bool) {
    const THUMBPRINT_A: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const THUMBPRINT_B: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("qid-pep-adapter".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    let mut target = test_server("api://bound", &["read", "openid"], "unused");
    target.require_sender_constraint = true;
    config.realms[0].protocols.oauth.resource_servers = vec![target];
    let (app, token_path, state) = setup_with_config(config).await;
    let client_id = if ciba { "mtls-ciba" } else { "mtls-device" };
    let client = if ciba {
        let mut client = ciba_client(client_id);
        client.grant_types.push("refresh_token".to_string());
        client
    } else {
        let mut client = device_test_client(client_id, client_id);
        client.grant_types.push("refresh_token".to_string());
        client
    };
    state.repo.create_client(&client).await.unwrap();
    state
        .repo
        .create_user(&User {
            id: format!("{client_id}-user"),
            realm_id: "test".into(),
            email: Some(format!("{client_id}-user@example.com")),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();

    let initiation_path = if ciba {
        state.paths.backchannel_authentication.clone()
    } else {
        state.paths.device_authorization.clone()
    };
    let initiation = if ciba {
        format!(
            "client_id={client_id}&client_secret=secret&login_hint={client_id}-user%40example.com&scope=read%20openid&resource=https%3A%2F%2Fapi.example.com%2Fbound"
        )
    } else {
        format!(
            "client_id={client_id}&scope=read%20openid&resource=https%3A%2F%2Fapi.example.com%2Fbound"
        )
    };
    let response = post_form(app.clone(), &initiation_path, initiation).await;
    assert_eq!(response.status(), StatusCode::OK);
    let authorization = json_body(response).await;
    let secret = authorization[if ciba { "auth_req_id" } else { "device_code" }]
        .as_str()
        .unwrap()
        .to_string();
    let secret_hash = util::sha256_base64url(&secret);

    let sessions = SessionManager::new(state.repo.clone(), 15, 1);
    let session = sessions
        .create("test", &format!("{client_id}-user"), "password", &[])
        .await
        .unwrap();
    let approval = if ciba {
        serde_json::json!({"auth_req_id": secret, "user_id": format!("{client_id}-user")})
    } else {
        serde_json::json!({"user_code": authorization["user_code"], "user_id": format!("{client_id}-user")})
    };
    let approve = Request::builder()
        .method(Method::POST)
        .uri(format!("{initiation_path}/approve"))
        .header("Content-Type", "application/json")
        .header(
            axum::http::header::COOKIE,
            format!(
                "{}={}",
                state.config.realms[0].sessions.browser.cookie_name, session.id
            ),
        )
        .body(Body::from(approval.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(approve).await.unwrap().status(),
        StatusCode::OK
    );

    let adapter_a =
        build_adapter_auth_token(&state, "egress-main", "qid-pep-adapter", THUMBPRINT_A);
    let adapter_b =
        build_adapter_auth_token(&state, "egress-main", "qid-pep-adapter", THUMBPRINT_B);
    let poll_secret = if ciba {
        format!("auth_req_id={secret}")
    } else {
        format!("device_code={secret}")
    };
    let poll_token_type = if ciba {
        "urn:openid:params:grant-type:ciba"
    } else {
        "urn:ietf:params:oauth:grant-type:device_code"
    };
    let client_form = if ciba {
        format!("client_id={client_id}&client_secret=secret")
    } else {
        format!("client_id={client_id}")
    };
    let poll = format!("grant_type={poll_token_type}&{client_form}&{poll_secret}");

    // Proof-free polling and forged adapter metadata both fail unconsumed.
    assert_eq!(
        post_token_status(app.clone(), &token_path, poll.clone()).await,
        StatusCode::UNAUTHORIZED
    );
    let forged = Request::builder()
        .method(Method::POST)
        .uri(&token_path)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("x-qid-mtls-x5t-s256", "forged-certificate")
        .body(Body::from(poll.clone()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(forged).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let consumed = if ciba {
        state
            .repo
            .get_backchannel_authentication_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap()
            .consumed
    } else {
        state
            .repo
            .get_device_authorization_grant(&secret_hash)
            .await
            .unwrap()
            .unwrap()
            .consumed
    };
    assert!(!consumed, "refused mTLS proofs must not consume the grant");

    // The registered thumbprint issues the target-bound token with its cnf.
    let issued = token_with_headers(
        app.clone(),
        &token_path,
        vec![
            (
                "x-qid-pep-adapter-authorization",
                format!("Bearer {adapter_a}"),
            ),
            ("x-qid-mtls-x5t-s256", THUMBPRINT_A.to_string()),
        ],
        format!("{poll}&scope=read"),
    )
    .await;
    assert_eq!(issued.status(), StatusCode::OK);
    let token = json_body(issued).await;
    assert_eq!(token["token_type"], "Bearer");
    assert_eq!(token["scope"], "read");
    let claims = decode_claims(&state, token["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(
        claims.extra["resource"],
        serde_json::json!(["https://api.example.com/bound"])
    );
    assert_eq!(claims.extra["cnf"]["x5t#S256"], THUMBPRINT_A);
    let refresh_token = token["refresh_token"].as_str().unwrap().to_string();

    // A different registered thumbprint passes client auth but fails the
    // family binding without consuming it; the original proof still refreshes.
    let wrong = token_with_headers(
        app.clone(),
        &token_path,
        vec![
            (
                "x-qid-pep-adapter-authorization",
                format!("Bearer {adapter_b}"),
            ),
            ("x-qid-mtls-x5t-s256", THUMBPRINT_B.to_string()),
        ],
        format!("grant_type=refresh_token&{client_form}&refresh_token={refresh_token}"),
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    let renewed = token_with_headers(
        app.clone(),
        &token_path,
        vec![
            (
                "x-qid-pep-adapter-authorization",
                format!("Bearer {adapter_a}"),
            ),
            ("x-qid-mtls-x5t-s256", THUMBPRINT_A.to_string()),
        ],
        format!("grant_type=refresh_token&{client_form}&refresh_token={refresh_token}"),
    )
    .await;
    assert_eq!(renewed.status(), StatusCode::OK);
    let refreshed = json_body(renewed).await;
    let claims = decode_claims(&state, refreshed["access_token"].as_str().unwrap());
    assert_eq!(claims.aud, Some(Audience::Single("api://bound".into())));
    assert_eq!(claims.extra["cnf"]["x5t#S256"], THUMBPRINT_A);
}

#[tokio::test]
async fn device_mtls_polling_binds_registered_thumbprint() {
    mtls_bound_polling_flow(false).await;
}

#[tokio::test]
async fn ciba_mtls_polling_binds_registered_thumbprint() {
    mtls_bound_polling_flow(true).await;
}

#[tokio::test]
async fn challenge_defaults_to_phr_and_reflects_explicit_acr_values() {
    let (app, _token_path, state) = setup().await;
    let challenge_user = User {
        id: "challenge-user".to_string(),
        realm_id: "test".to_string(),
        email: Some("challenge@example.com".to_string()),
        email_verified: true,
        display_name: Some("Challenge User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    state.repo.create_user(&challenge_user).await.unwrap();
    let [password_token, phr_token] = [
        ("challenge-password", "urn:qid:acr:password", vec!["pwd"]),
        ("challenge-phr", "phr", vec!["webauthn"]),
    ]
    .map(|(jti, acr, amr)| {
        let now = util::now_seconds() - 60;
        AccessToken {
            jti: jti.to_string(),
            family_id: None,
            user_id: "challenge-user".to_string(),
            client_id: "test-client".to_string(),
            client_registration_id: Some("client-test-client".into()),
            realm_id: "test".to_string(),
            scopes: Vec::new(),
            audience: Vec::new(),
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: Some(acr.to_string()),
            amr: amr.into_iter().map(str::to_string).collect(),
            nonce: None,
            sender_constraint: None,
            pairwise_subject: None,
            token_format: TokenFormat::Jwt,
            expires_at: now + 300,
            revoked: false,
            issued_at: now,
        }
    });
    for token in [&password_token, &phr_token] {
        state.repo.create_access_token(token).await.unwrap();
    }
    // Present formatted JWTs: the challenge must decode the stored JTI.
    let [password_token, phr_token] = [password_token, phr_token].map(|token| {
        let signed = qid_oauth::endpoints::sign_access_token(
            &state,
            "https://id.example.com",
            &token,
            Default::default(),
        )
        .unwrap();
        let claims = state.signer.decode_signature_only(&signed).unwrap().claims;
        assert_eq!(claims.iat, Some(token.issued_at as usize));
        assert_eq!(claims.exp, Some(token.expires_at as usize));
        signed
    });

    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": password_token }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
    assert_eq!(body["acr_values"], serde_json::json!(["phr"]));
    assert_eq!(
        body["claims"]["id_token"]["acr"]["values"],
        serde_json::json!(["phr"])
    );

    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": password_token.clone(),
            "acr_values": ["phr"],
            "max_age": 60
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["acr_values"], serde_json::json!(["phr"]));
    assert_eq!(body["max_age"], 60);

    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": phr_token.clone() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], true);
    assert_eq!(body["acr"], "phr");

    let (status, body) = post_json(
        app,
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": phr_token,
            "acr_values": ["urn:qid:acr:password"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body["acr_values"],
        serde_json::json!(["urn:qid:acr:password"])
    );
}

#[tokio::test]
async fn challenge_max_age_uses_stored_auth_time() {
    let (app, _token_path, state) = setup().await;
    state
        .repo
        .create_user(&User {
            id: "challenge-max-age-user".to_string(),
            realm_id: "test".to_string(),
            email: Some("challenge-max-age@example.com".to_string()),
            email_verified: true,
            display_name: Some("Challenge Max Age User".to_string()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let now = util::now_seconds();
    for (jti, auth_time, revoked, expires_at) in [
        ("challenge-fresh", Some(now), false, now + 300),
        (
            "challenge-stale",
            Some(now.saturating_sub(120)),
            false,
            now + 300,
        ),
        ("challenge-missing", None, false, now + 300),
        (
            "challenge-future",
            Some(now.saturating_add(600)),
            false,
            now + 300,
        ),
        ("challenge-expired", Some(now), false, now.saturating_sub(1)),
        ("challenge-revoked", Some(now), true, now + 300),
    ] {
        state
            .repo
            .create_access_token(&AccessToken {
                jti: jti.to_string(),
                family_id: None,
                user_id: "challenge-max-age-user".to_string(),
                client_id: "test-client".to_string(),
                client_registration_id: Some("client-test-client".into()),
                realm_id: "test".to_string(),
                scopes: Vec::new(),
                audience: Vec::new(),
                resource: Vec::new(),
                authorization_details: None,
                cnf: None,
                auth_time,
                acr: Some("urn:qid:acr:password".to_string()),
                amr: vec!["pwd".to_string()],
                nonce: None,
                sender_constraint: None,
                pairwise_subject: None,
                token_format: TokenFormat::Opaque,
                expires_at,
                revoked,
                issued_at: now,
            })
            .await
            .unwrap();
    }

    // Freshness-only requests impose no implicit `phr` requirement: a fresh
    // password-ACR token satisfies a `max_age`-only check.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-fresh"), "max_age": 60 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], true);
    assert_eq!(body["acr"], "urn:qid:acr:password");

    // Stale authentication fails closed with the requested `max_age` echoed
    // and no ACR hint, since none was required.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-stale"), "max_age": 60 }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
    assert_eq!(body["max_age"], 60);
    assert!(
        body.get("acr_values")
            .is_none_or(serde_json::Value::is_null)
    );
    assert!(body.get("claims").is_none_or(serde_json::Value::is_null));

    // Missing `auth_time` fails closed.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-missing"), "max_age": 60 }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
    assert_eq!(body["max_age"], 60);

    // A future `auth_time` fails closed even with a generous `max_age`.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-future"), "max_age": 3600 }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");

    // Stored records that are expired or revoked are not active tokens.
    for access_token in [
        qid_oauth::endpoints::encode_opaque_access_token("challenge-expired"),
        qid_oauth::endpoints::encode_opaque_access_token("challenge-revoked"),
    ] {
        let (status, body) = post_json(
            app.clone(),
            "/oauth2/challenge",
            serde_json::json!({ "access_token": access_token }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid_token");
    }

    // Combined ACR and `max_age`: both must hold.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-fresh"),
            "acr_values": ["urn:qid:acr:password"],
            "max_age": 60
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], true);

    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-stale"),
            "acr_values": ["urn:qid:acr:password"],
            "max_age": 60
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
    assert_eq!(body["max_age"], 60);
    assert_eq!(
        body["acr_values"],
        serde_json::json!(["urn:qid:acr:password"])
    );

    let (status, _) = post_json(
        app,
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-fresh"),
            "acr_values": ["phr"],
            "max_age": 60
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn dynamic_client_registration_authorizes_callbacks_on_create_and_update() {
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    realm.protocols.oauth.dynamic_client_registration.enabled = true;
    realm
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    // CIBA remains disabled: callback metadata must still be authorized.
    realm
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec!["https://logout.example".into()];
    realm
        .client_callback_destinations
        .ciba_notification
        .allowed_origins = vec!["https://ping.example".into()];
    let mut other = realm.clone();
    other.id = "other".into();
    other.issuer = "https://other.example".into();
    other
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = false;
    other
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec![
        "https://unauthorized.example".into(),
        "https://ping.example".into(),
    ];
    other
        .client_callback_destinations
        .ciba_notification
        .allowed_origins = vec![
        "https://unauthorized.example".into(),
        "https://logout.example".into(),
    ];
    config.realms.insert(0, other);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let baseline = serde_json::json!({
        "client_id": "dcr-callbacks", "redirect_uris": ["https://app.example.com/cb"],
        "grant_types": ["authorization_code"], "token_endpoint_auth_method": "none",
        "backchannel_logout_uri": "https://logout.example/logout?app=1",
        "backchannel_client_notification_endpoint": "https://ping.example/ping",
    });
    // Each unauthorized field independently rejects creation without persisting.
    for (field, denied) in [
        ("backchannel_logout_uri", "https://ping.example/logout"),
        (
            "backchannel_client_notification_endpoint",
            "https://logout.example/ping",
        ),
    ] {
        let mut body = baseline.clone();
        body[field] = denied.into();
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            json_body(response).await["error"],
            "invalid_client_metadata"
        );
        assert!(
            state
                .repo
                .get_client_by_client_id(&"test".into(), "dcr-callbacks")
                .await
                .unwrap()
                .is_none()
        );
    }
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("Content-Type", "application/json")
        .body(Body::from(baseline.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let registration = json_body(response).await;
    let token = registration["registration_access_token"].as_str().unwrap();
    let path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-callbacks");
    let prior = state
        .repo
        .get_client_by_client_id(&"test".into(), "dcr-callbacks")
        .await
        .unwrap()
        .unwrap();
    for field in [
        "backchannel_logout_uri",
        "backchannel_client_notification_endpoint",
    ] {
        let mut body = baseline.clone();
        body[field] = "https://unauthorized.example/callback".into();
        body["client_name"] = "must not be persisted".into();
        let request = Request::builder()
            .method(Method::PUT)
            .uri(&path)
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            json_body(response).await["error"],
            "invalid_client_metadata"
        );
        let after = state
            .repo
            .get_client_by_client_id(&"test".into(), "dcr-callbacks")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::to_value(&after).unwrap(),
            serde_json::to_value(&prior).unwrap()
        );
    }
    let mut body = baseline;
    body["backchannel_logout_uri"] = "https://logout.example/new-path".into();
    let request = Request::builder()
        .method(Method::PUT)
        .uri(&path)
        .header("Content-Type", "application/json")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    assert_eq!(app.oneshot(request).await.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn dynamic_client_registration_round_trips_logout_uris() {
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    realm.protocols.oauth.dynamic_client_registration.enabled = true;
    realm
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    realm
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec!["https://logout.example".into()];
    let (app, _, state) = setup_with_config(config).await;
    let backchannel = "https://logout.example/logout?app=1";
    let frontchannel = "https://app.example.com/logout?app=1";
    let (status, registration) = post_json(
        app.clone(),
        &state.paths.dynamic_client_registration,
        serde_json::json!({
            "client_id": "dcr-logout-round-trip",
            "client_name": "Original name",
            "redirect_uris": ["https://app.example.com/cb"],
            "grant_types": ["authorization_code"],
            "token_endpoint_auth_method": "none",
            "backchannel_logout_uri": backchannel,
            "frontchannel_logout_uri": frontchannel,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(registration["backchannel_logout_uri"], backchannel);
    assert_eq!(registration["frontchannel_logout_uri"], frontchannel);
    let stored = state
        .repo
        .get_client_by_client_id(&"test".into(), "dcr-logout-round-trip")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.backchannel_logout_uri.as_deref(), Some(backchannel));
    assert_eq!(
        stored.frontchannel_logout_uri.as_deref(),
        Some(frontchannel)
    );

    let token = registration["registration_access_token"].as_str().unwrap();
    let path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-logout-round-trip");
    let request = Request::builder()
        .method(Method::GET)
        .uri(&path)
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut metadata = json_body(response).await;
    assert_eq!(metadata["backchannel_logout_uri"], backchannel);
    assert_eq!(metadata["frontchannel_logout_uri"], frontchannel);
    metadata["client_name"] = "Updated name".into();

    // First round-trip the GET metadata; then omit both endpoints to clear them.
    for clear in [false, true] {
        if clear {
            let object = metadata.as_object_mut().unwrap();
            object.remove("backchannel_logout_uri");
            object.remove("frontchannel_logout_uri");
        }
        let request = Request::builder()
            .method(Method::PUT)
            .uri(&path)
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::from(metadata.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        metadata = json_body(response).await;
        let stored = state
            .repo
            .get_client_by_client_id(&"test".into(), "dcr-logout-round-trip")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(metadata["client_name"], "Updated name");
        assert_eq!(stored.client_name.as_deref(), Some("Updated name"));
        assert_eq!(
            stored.backchannel_logout_uri.as_deref(),
            (!clear).then_some(backchannel)
        );
        assert_eq!(
            stored.frontchannel_logout_uri.as_deref(),
            (!clear).then_some(frontchannel)
        );
        if clear {
            assert!(metadata.get("backchannel_logout_uri").is_none());
            assert!(metadata.get("frontchannel_logout_uri").is_none());
        } else {
            assert_eq!(metadata["backchannel_logout_uri"], backchannel);
            assert_eq!(metadata["frontchannel_logout_uri"], frontchannel);
        }
    }
}

#[tokio::test]
async fn dual_dpop_and_mtls_cnf_requires_both_proofs() {
    let (_app, _token_path, state) = setup().await;
    let access_token = "dual-dpop-mtls-access-token";
    let jti = format!("dual-dpop-mtls-{}", util::now_seconds());
    let proof = build_dpop_proof_with_ath(&jti, access_token);
    let jkt = qid_oauth::dpop::dpop_jkt_from_proof(&proof).unwrap();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("DPoP", proof.parse().unwrap());
    let decoded = qid_oauth::endpoints::DecodedAccessToken {
        user_id: "user".to_string(),
        client_id: "test".to_string(),
        realm_id: "test".to_string(),
        exp: util::now_seconds() + 300,
        scope: "read".to_string(),
        family_id: None,
        cnf: Some(serde_json::json!({ "jkt": jkt, "x5t#S256": "expected-thumbprint" })),
        aud: vec![],
        resource: vec![],
        auth_time: None,
        acr: None,
        amr: vec![],
        nonce: None,
        pairwise_subject: None,
        token_format: TokenFormat::Jwt,
        act: None,
    };

    let error = qid_oauth::endpoints::enforce_sender_constrained_access_token(
        &state,
        &headers,
        &Method::POST,
        "https://id.example.com/oauth2/token",
        access_token,
        &decoded,
    )
    .expect_err("a dual-bound token must require both the DPoP proof and the client certificate");
    assert!(matches!(
        error,
        qid_core::error::QidError::Unauthorized { .. }
    ));
    assert!(error.message().contains("mTLS thumbprint"));
}

#[tokio::test]
async fn dpop_only_cnf_still_accepts_valid_proof() {
    let (_app, _token_path, state) = setup().await;
    let access_token = "dpop-only-access-token";
    let jti = format!("dpop-only-{}", util::now_seconds());
    let proof = build_dpop_proof_with_ath(&jti, access_token);
    let jkt = qid_oauth::dpop::dpop_jkt_from_proof(&proof).unwrap();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("DPoP", proof.parse().unwrap());
    let decoded = qid_oauth::endpoints::DecodedAccessToken {
        user_id: "user".to_string(),
        client_id: "test".to_string(),
        realm_id: "test".to_string(),
        exp: util::now_seconds() + 300,
        scope: "read".to_string(),
        family_id: None,
        cnf: Some(serde_json::json!({ "jkt": jkt })),
        aud: vec![],
        resource: vec![],
        auth_time: None,
        acr: None,
        amr: vec![],
        nonce: None,
        pairwise_subject: None,
        token_format: TokenFormat::Jwt,
        act: None,
    };

    qid_oauth::endpoints::enforce_sender_constrained_access_token(
        &state,
        &headers,
        &Method::POST,
        "https://id.example.com/oauth2/token",
        access_token,
        &decoded,
    )
    .expect("a DPoP-only token must still be accepted with a valid proof");
}

const PAIRWISE_TEST_SECRET: &str = "0123456789abcdef0123456789abcdef";

const PAIRWISE_USER: &str = "pairwise-user";
const PAIRWISE_REDIRECT: &str = "https://app.example.com/callback";

async fn pairwise_code_app(config: QidConfig) -> (Router, Arc<SharedState<SqlRepository>>) {
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_user(&User {
            id: PAIRWISE_USER.into(),
            realm_id: "test".into(),
            email: Some("pairwise-user@example.com".into()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    (app, state)
}

async fn redeem_pairwise_code(
    app: &Router,
    state: &SharedState<SqlRepository>,
    client_id: &str,
) -> axum::response::Response {
    let code = format!("pairwise-code-{client_id}");
    let verifier = "9102a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";
    state
        .repo
        .create_authorization_code(&AuthorizationCode {
            client_registration_id: Some(
                state
                    .repo
                    .get_client_by_client_id(&RealmId::from("test"), client_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .id,
            ),
            id_token_verified_claims: None,
            userinfo_verified_claims: None,
            code_hash: util::sha256_base64url(&code),
            client_id: client_id.into(),
            user_id: PAIRWISE_USER.into(),
            realm_id: "test".into(),
            redirect_uri: PAIRWISE_REDIRECT.into(),
            state: None,
            nonce: None,
            auth_time: None,
            acr: None,
            amr: vec![],
            code_challenge: Some(util::sha256_base64url(verifier)),
            code_challenge_method: Some("S256".into()),
            scopes: vec!["openid".into()],
            resource: vec![],
            authorization_details: None,
            expires_at: util::now_seconds() + 300,
            used: false,
            created_at: util::now_seconds(),
            session_id: None,
            dpop_jkt: None,
        })
        .await
        .unwrap();
    post_form(
        app.clone(),
        &state.paths.token,
        format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&client_id={client_id}&code_verifier={verifier}",
            urlencoding::encode(PAIRWISE_REDIRECT),
        ),
    )
    .await
}

/// Persist metadata directly to exercise issuance independently of DCR.
async fn persisted_subject_code_token(
    config: QidConfig,
    subject_type: &str,
    sector_uri: Option<&str>,
) -> (axum::response::Response, Arc<SharedState<SqlRepository>>) {
    let (app, state) = pairwise_code_app(config).await;
    let mut client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "test-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some(subject_type.into());
    client.sector_identifier_uri = sector_uri.map(str::to_owned);
    state.repo.update_client(&client).await.unwrap();
    let response = redeem_pairwise_code(&app, &state, &client.client_id).await;
    (response, state)
}

#[tokio::test]
async fn persisted_pairwise_client_fails_closed_without_a_matching_binding_and_secret() {
    for (binding, sector_uri, secret, diagnostic) in [
        (
            Some("rp.example.com"),
            "https://rp.example.com/sector.json",
            None,
            "pairwise_subject_secret",
        ),
        (
            None,
            "https://rp.example.com/sector.json",
            Some(PAIRWISE_TEST_SECRET),
            "must bind this pairwise client record",
        ),
        (
            Some("app.example.com"),
            "https://rp.example.com/sector.json",
            Some(PAIRWISE_TEST_SECRET),
            "does not match",
        ),
        (
            Some("app.example.com"),
            "invalid-sector-uri",
            Some(PAIRWISE_TEST_SECRET),
            "does not match",
        ),
    ] {
        let mut config = test_helpers::test_config();
        if let Some(host) = binding {
            // Record id for seeded `test-client` is `client-test-client`.
            config.realms[0]
                .pairwise_sector_memberships
                .insert("client-test-client".into(), host.into());
        }
        config.realms[0].pairwise_subject_secret =
            secret.map(qid_core::config::PairwiseSubjectSecret::new);
        let (response, state) =
            persisted_subject_code_token(config, "pairwise", Some(sector_uri)).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = json_body(response).await;
        assert!(
            body["error"].as_str().unwrap().contains(diagnostic),
            "{body}"
        );
        assert!(body.get("access_token").is_none());
        assert!(body.get("id_token").is_none());
        assert!(
            state
                .repo
                .list_token_families("test", Some(PAIRWISE_USER), None)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn public_subject_does_not_require_a_pairwise_binding_or_secret() {
    let (response, state) =
        persisted_subject_code_token(test_helpers::test_config(), "public", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    let claims = decode_claims(&state, body["id_token"].as_str().unwrap());
    assert_eq!(claims.sub.as_deref(), Some(PAIRWISE_USER));
}

#[tokio::test]
async fn dynamic_client_registration_checks_pairwise_binding_on_create_and_update() {
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    realm.protocols.oauth.dynamic_client_registration.enabled = true;
    // Decoy keyed by the public name: it must not authorize any record, even
    // when the requested `client_id` matches it byte-for-byte.
    realm.pairwise_sector_memberships =
        HashMap::from([("dcr-other".into(), "app.example.com".into())]);
    let (app, _, state) = setup_with_config(config).await;
    let iat = dcr_iat(&state, "enrollment");
    let path = state.paths.dynamic_client_registration.clone();
    let metadata = |client_id: &str, redirect_uris: &[&str], sector_uri: Option<&str>| {
        serde_json::json!({
            "client_id": client_id,
            "subject_type": "pairwise",
            "token_endpoint_auth_method": "none",
            "redirect_uris": redirect_uris,
            "sector_identifier_uri": sector_uri,
        })
        .to_string()
    };
    // A fresh POST with `subject_type: pairwise` fails closed even though the
    // public name is mapped; only an enrolled record id could authorize it,
    // and a fresh record id is random.
    for (redirects, sector, diagnostic) in [
        (
            vec![PAIRWISE_REDIRECT],
            Some("https://app.example.com/sector.json"),
            "must bind this pairwise client record",
        ),
        (
            vec![PAIRWISE_REDIRECT],
            Some("https://owner.example.com/sector.json"),
            "must bind this pairwise client record",
        ),
        (
            vec![PAIRWISE_REDIRECT],
            Some("http://app.example.com/sector.json"),
            "must use https",
        ),
        (
            vec![PAIRWISE_REDIRECT, "https://owner.example.com/callback"],
            None,
            "multiple redirect URI hosts",
        ),
    ] {
        let response = dcr_register(
            &app,
            &path,
            Some(&iat),
            &metadata("dcr-other", &redirects, sector),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_body(response).await;
        assert!(
            body["error"].as_str().unwrap().contains(diagnostic),
            "{body}"
        );
    }
    // Case alone does not help either: the decoy is a public name, not a record.
    let response = dcr_register(
        &app,
        &path,
        Some(&iat),
        &metadata(
            "Dcr-other",
            &[PAIRWISE_REDIRECT],
            Some("https://app.example.com/sector.json"),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("must bind this pairwise client record")
    );
    // Safe step one: register as an ordinary public client.
    let response = dcr_register(&app, &path, Some(&iat), &dcr_metadata("dcr-other")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let registered = json_body(response).await;
    let rat = registered["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let stored = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-other")
        .await
        .unwrap()
        .unwrap();
    let record_id = stored.id.clone();
    assert_ne!(record_id, "dcr-other");
    let management_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-other");
    let build_put = |rat: &str, body: String| {
        Request::builder()
            .method(Method::PUT)
            .uri(management_path.clone())
            .header("Authorization", format!("Bearer {rat}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap()
    };
    // Before operator enrollment the authenticated record still fails closed.
    let response = app
        .clone()
        .oneshot(build_put(
            &rat,
            metadata("dcr-other", &[PAIRWISE_REDIRECT], None),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("must bind this pairwise client record")
    );
    // Safe step two: the operator reviews the exact record `id` (as exposed
    // via the admin clients listing) and maps that id to the intended host.
    let mut enrolled_config = state.config.clone();
    enrolled_config.realms[0]
        .pairwise_sector_memberships
        .insert(record_id.clone(), "app.example.com".into());
    let enrolled_state = Arc::new(
        SharedState::new(
            enrolled_config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    let enrolled_app = qid_oauth::routes(
        &enrolled_state.paths,
        enrolled_state.config.server.max_dcr_request_bytes,
    )
    .with_state(enrolled_state.clone());
    // A mismatched host for the enrolled record fails with the metadata diagnostic.
    let response = enrolled_app
        .clone()
        .oneshot(build_put(
            &rat,
            metadata(
                "dcr-other",
                &[PAIRWISE_REDIRECT],
                Some("https://owner.example.com/sector.json"),
            ),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("does not match")
    );
    // Syntax checks still apply on the enrolled path.
    let response = enrolled_app
        .clone()
        .oneshot(build_put(
            &rat,
            metadata(
                "dcr-other",
                &[PAIRWISE_REDIRECT],
                Some("http://app.example.com/sector.json"),
            ),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("must use https")
    );
    let response = enrolled_app
        .clone()
        .oneshot(build_put(
            &rat,
            metadata(
                "dcr-other",
                &[PAIRWISE_REDIRECT, "https://owner.example.com/callback"],
                None,
            ),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("multiple redirect URI hosts")
    );
    // With the enrolled binding and matching metadata the update succeeds.
    let response = enrolled_app
        .clone()
        .oneshot(build_put(
            &rat,
            metadata("dcr-other", &[PAIRWISE_REDIRECT], None),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["subject_type"], "pairwise");
    let stored = enrolled_state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-other")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.id, record_id);
    assert_eq!(stored.subject_type.as_deref(), Some("pairwise"));
}

#[tokio::test]
async fn dynamic_client_registration_explicit_pairwise_members_share_the_keyed_subject() {
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    realm.protocols.oauth.dynamic_client_registration.enabled = true;
    realm.pairwise_subject_secret = Some(qid_core::config::PairwiseSubjectSecret::new(
        PAIRWISE_TEST_SECRET,
    ));
    // Start with no memberships: both records enroll via the two-step flow.
    let (app, state) = pairwise_code_app(config).await;
    let iat = dcr_iat(&state, "enrollment");
    let register_path = state.paths.dynamic_client_registration.clone();
    // Step one: ordinary public registrations for both future members.
    let mut rats = Vec::new();
    let mut record_ids = Vec::new();
    for (client_id, redirects) in [
        ("dcr-member-one", vec![PAIRWISE_REDIRECT]),
        (
            "dcr-member-two",
            vec!["https://other.example.com/callback", PAIRWISE_REDIRECT],
        ),
    ] {
        let registration = dcr_register(
            &app,
            &register_path,
            Some(&iat),
            &serde_json::json!({
                "client_id": client_id,
                "token_endpoint_auth_method": "none",
                "redirect_uris": redirects,
            })
            .to_string(),
        )
        .await;
        assert_eq!(registration.status(), StatusCode::OK, "{client_id}");
        let body = json_body(registration).await;
        rats.push(
            body["registration_access_token"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        let stored = state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), client_id)
            .await
            .unwrap()
            .unwrap();
        record_ids.push(stored.id.clone());
    }
    assert_ne!(record_ids[0], record_ids[1]);
    // A fresh pairwise POST for another public name still fails: the decoy
    // of matching redirect hosts is not membership.
    let fresh_pairwise = dcr_register(
        &app,
        &register_path,
        Some(&iat),
        &serde_json::json!({
            "client_id": "dcr-member-fresh",
            "subject_type": "pairwise",
            "token_endpoint_auth_method": "none",
            "redirect_uris": [PAIRWISE_REDIRECT],
        })
        .to_string(),
    )
    .await;
    assert_eq!(fresh_pairwise.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(fresh_pairwise).await["error"]
            .as_str()
            .unwrap()
            .contains("must bind this pairwise client record")
    );
    // Step two: the operator maps both record ids to the same host.
    // Sharing requires a separate entry for each record id.
    let mut enrolled_config = state.config.clone();
    for record_id in &record_ids {
        enrolled_config.realms[0]
            .pairwise_sector_memberships
            .insert(record_id.clone(), "app.example.com".into());
    }
    let enrolled_state = Arc::new(
        SharedState::new(
            enrolled_config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    let enrolled_app = qid_oauth::routes(
        &enrolled_state.paths,
        enrolled_state.config.server.max_dcr_request_bytes,
    )
    .with_state(enrolled_state.clone());
    let expected = qid_core::compute_pairwise_sub(
        PAIRWISE_USER,
        "app.example.com",
        &enrolled_state.config.realms[0].issuer,
        PAIRWISE_TEST_SECRET.as_bytes(),
    );
    for ((client_id, sector_uri), (rat, record_id)) in [
        (("dcr-member-one", None), (&rats[0], &record_ids[0])),
        (
            (
                "dcr-member-two",
                Some("https://app.example.com/sector.json"),
            ),
            (&rats[1], &record_ids[1]),
        ),
    ] {
        let management_path = enrolled_state
            .paths
            .dynamic_client_registration_management
            .replace(":client_id", client_id);
        let update = serde_json::json!({
            "client_id": client_id,
            "subject_type": "pairwise",
            "token_endpoint_auth_method": "none",
            "redirect_uris": if client_id == "dcr-member-one" {
                vec![PAIRWISE_REDIRECT]
            } else {
                vec!["https://other.example.com/callback", PAIRWISE_REDIRECT]
            },
            "sector_identifier_uri": sector_uri,
        })
        .to_string();
        let response = enrolled_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(&management_path)
                    .header("Authorization", format!("Bearer {rat}"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(update))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{client_id}");
        assert_eq!(json_body(response).await["subject_type"], "pairwise");
        let stored = enrolled_state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), client_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&stored.id, record_id);
        let response = redeem_pairwise_code(&enrolled_app, &enrolled_state, client_id).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let claims = decode_claims(&enrolled_state, body["id_token"].as_str().unwrap());
        assert_eq!(claims.sub.as_deref(), Some(expected.as_str()));
        assert_ne!(claims.sub.as_deref(), Some(PAIRWISE_USER));
    }
}

async fn pairwise_ciba_token(
    secret: Option<&str>,
    binding: Option<&str>,
) -> (axum::response::Response, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.ciba.enabled = true;
    if let Some(secret) = secret {
        config.realms[0].pairwise_subject_secret =
            Some(qid_core::config::PairwiseSubjectSecret::new(secret));
    }
    if let Some(host) = binding {
        // Record id for seeded `ciba-client` is `client-ciba-client`.
        config.realms[0]
            .pairwise_sector_memberships
            .insert("client-ciba-client".into(), host.into());
    }
    let (app, token_path, state) = setup_with_config(config).await;
    let mut client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "ciba-client")
        .await
        .unwrap()
        .unwrap();
    client.subject_type = Some("pairwise".to_string());
    client.sector_identifier_uri = Some("https://rp.example.com/callback".to_string());
    state.repo.update_client(&client).await.unwrap();
    state
        .repo
        .create_user(&User {
            id: "ciba-pairwise-user".to_string(),
            realm_id: "test".to_string(),
            email: Some("ciba-pairwise@example.com".to_string()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let now = util::now_seconds();
    state
        .repo
        .store_backchannel_authentication_grant(&BackchannelAuthenticationGrant {
            client_registration_id: Some("client-ciba-client".into()),
            auth_req_id_hash: util::sha256_base64url("ciba-pairwise-request"),
            client_id: "ciba-client".to_string(),
            realm_id: "test".to_string(),
            login_hint: "ciba-pairwise@example.com".to_string(),
            binding_message: None,
            scopes: vec!["openid".to_string()],
            resource: vec![],
            audience: vec![],
            user_id: Some("ciba-pairwise-user".to_string()),
            expires_at: now + 300,
            approved_at: Some(now),
            consumed: false,
            last_poll_at: None,
            poll_interval_seconds: 5,
            created_at: now,
        })
        .await
        .unwrap();
    let response = post_form(
        app,
        &token_path,
        "grant_type=urn:openid:params:grant-type:ciba&client_id=ciba-client&client_secret=secret&auth_req_id=ciba-pairwise-request",
    )
    .await;
    (response, state)
}

#[tokio::test]
async fn ciba_pairwise_issuance_requires_a_matching_binding_and_secret() {
    for (secret, binding, diagnostic) in [
        (None, Some("rp.example.com"), "pairwise_subject_secret"),
        (
            Some(PAIRWISE_TEST_SECRET),
            None,
            "must bind this pairwise client record",
        ),
        (
            Some(PAIRWISE_TEST_SECRET),
            Some("other.example.com"),
            "does not match",
        ),
    ] {
        let (denied, state) = pairwise_ciba_token(secret, binding).await;
        assert_eq!(denied.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = json_body(denied).await;
        assert!(
            body["error"].as_str().unwrap().contains(diagnostic),
            "{body}"
        );
        assert!(body.get("access_token").is_none());
        assert!(body.get("id_token").is_none());
        assert!(
            !state
                .repo
                .get_backchannel_authentication_grant(&util::sha256_base64url(
                    "ciba-pairwise-request"
                ))
                .await
                .unwrap()
                .unwrap()
                .consumed,
            "pairwise configuration failure must not consume the grant"
        );
    }

    let (issued, state) =
        pairwise_ciba_token(Some(PAIRWISE_TEST_SECRET), Some("rp.example.com")).await;
    assert_eq!(issued.status(), StatusCode::OK);
    let body = json_body(issued).await;
    let claims = decode_claims(&state, body["id_token"].as_str().unwrap());
    assert_eq!(
        claims.sub.as_deref(),
        Some(
            qid_core::compute_pairwise_sub(
                "ciba-pairwise-user",
                "rp.example.com",
                &state.config.realms[0].issuer,
                PAIRWISE_TEST_SECRET.as_bytes(),
            )
            .as_str()
        )
    );
}

#[tokio::test]
async fn pairwise_membership_does_not_survive_public_id_reuse() {
    // Deleting a pairwise registration and re-registering the same public
    // `client_id` yields a different record `id` that inherits no membership.
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config.realms[0].pairwise_subject_secret = Some(qid_core::config::PairwiseSubjectSecret::new(
        PAIRWISE_TEST_SECRET,
    ));
    let (app, state) = pairwise_code_app(config).await;
    let iat = dcr_iat(&state, "enrollment");
    let path = state.paths.dynamic_client_registration.clone();
    let public_id = "reuse-client";
    let first = dcr_register(&app, &path, Some(&iat), &dcr_metadata(public_id)).await;
    assert_eq!(first.status(), StatusCode::OK);
    let first_body = json_body(first).await;
    let first_rat = first_body["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let first_record = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), public_id)
        .await
        .unwrap()
        .unwrap();
    let first_id = first_record.id.clone();
    let mut enrolled_config = state.config.clone();
    enrolled_config.realms[0]
        .pairwise_sector_memberships
        .insert(first_id.clone(), "app.example.com".into());
    let enrolled_state = Arc::new(
        SharedState::new(
            enrolled_config,
            state.repo.clone(),
            state.signer.clone(),
            state.jwks.clone(),
        )
        .unwrap(),
    );
    let enrolled_app = qid_oauth::routes(
        &enrolled_state.paths,
        enrolled_state.config.server.max_dcr_request_bytes,
    )
    .with_state(enrolled_state.clone());
    let management_path = enrolled_state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", public_id);
    let pairwise_payload = serde_json::json!({
        "client_id": public_id,
        "subject_type": "pairwise",
        "token_endpoint_auth_method": "none",
        "redirect_uris": [PAIRWISE_REDIRECT],
    })
    .to_string();
    let upgraded = enrolled_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(&management_path)
                .header("Authorization", format!("Bearer {first_rat}"))
                .header("Content-Type", "application/json")
                .body(Body::from(pairwise_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upgraded.status(), StatusCode::OK);
    let issued = redeem_pairwise_code(&enrolled_app, &enrolled_state, public_id).await;
    assert_eq!(issued.status(), StatusCode::OK);
    // Delete the registration with its RAT.
    let deleted = enrolled_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&management_path)
                .header("Authorization", format!("Bearer {first_rat}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    assert!(
        enrolled_state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), public_id)
            .await
            .unwrap()
            .is_none()
    );
    // Re-registering the same public id is allowed but creates a new record.
    let second = dcr_register(
        &enrolled_app,
        &enrolled_state.paths.dynamic_client_registration,
        Some(&iat),
        &dcr_metadata(public_id),
    )
    .await;
    assert_eq!(second.status(), StatusCode::OK);
    let second_body = json_body(second).await;
    let second_rat = second_body["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let second_record = enrolled_state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), public_id)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(second_record.id, first_id);
    // The old record binding does not authorize the new record: PUT still fails.
    let retry = enrolled_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(&management_path)
                .header("Authorization", format!("Bearer {second_rat}"))
                .header("Content-Type", "application/json")
                .body(Body::from(pairwise_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retry.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(retry).await["error"]
            .as_str()
            .unwrap()
            .contains("must bind this pairwise client record")
    );
    // A fresh pairwise POST for an unused name also fails despite the stale mapping.
    let fresh = dcr_register(
        &enrolled_app,
        &enrolled_state.paths.dynamic_client_registration,
        Some(&iat),
        &serde_json::json!({
            "client_id": "reuse-fresh",
            "subject_type": "pairwise",
            "token_endpoint_auth_method": "none",
            "redirect_uris": [PAIRWISE_REDIRECT],
        })
        .to_string(),
    )
    .await;
    assert_eq!(fresh.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(fresh).await["error"]
            .as_str()
            .unwrap()
            .contains("must bind this pairwise client record")
    );
}
