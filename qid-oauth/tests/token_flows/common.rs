pub(crate) use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
pub(crate) use base64::Engine;
pub(crate) use http_body_util::BodyExt;
pub(crate) use qid_core::{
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
pub(crate) use qid_crypto::{
    Audience, Jwk, JwtClaims, LocalSigner, jwk::generate_es256, jwt::sign_es256_jwt_with_jwk_header,
};
pub(crate) use qid_session::browser::SessionManager;
pub(crate) use qid_storage::{SqlRepository, prelude::*};
pub(crate) use sha2::{Digest, Sha256};
pub(crate) use std::collections::HashMap;
pub(crate) use std::path::{Path, PathBuf};
pub(crate) use std::sync::Arc;
pub(crate) use std::sync::OnceLock;
pub(crate) use std::sync::atomic::{AtomicU16, Ordering};
pub(crate) use tower::ServiceExt;

pub(crate) static DB_SEQ: AtomicU16 = AtomicU16::new(0);
pub(crate) static SCHEMA_TEMPLATE: tokio::sync::OnceCell<PathBuf> =
    tokio::sync::OnceCell::const_new();

pub(crate) fn sqlite_main_path(path: &Path) -> PathBuf {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return path.to_path_buf();
    };
    ["-wal", "-shm", "-journal"]
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .map_or_else(|| path.to_path_buf(), |name| path.with_file_name(name))
}

pub(crate) fn remove_sqlite_database_files(path: &Path) -> std::io::Result<()> {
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

pub(crate) fn clean_oauth_test_databases(dir: &Path) -> std::io::Result<()> {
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
pub(crate) async fn schema_template_path() -> &'static PathBuf {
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

pub(crate) fn db_url() -> String {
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

pub(crate) fn build_dpop_proof(jti: &str) -> String {
    build_dpop_proof_with_nonce(jti, None)
}

pub(crate) async fn json_body(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

pub(crate) async fn post_form(
    app: Router,
    uri: &str,
    form_body: impl Into<String>,
) -> axum::response::Response {
    post_form_with_accept(app, uri, form_body, None).await
}

pub(crate) async fn post_form_with_accept(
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

pub(crate) async fn get_response(app: Router, uri: &str) -> axum::response::Response {
    app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

pub(crate) async fn post_json(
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

pub(crate) async fn mint_access_token(app: Router, token_path: &str, form_body: &str) -> String {
    let response = post_form(app, token_path, form_body.to_string()).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await["access_token"]
        .as_str()
        .unwrap()
        .to_string()
}

pub(crate) fn decode_claims(state: &Arc<SharedState<SqlRepository>>, token: &str) -> JwtClaims {
    state.signer.decode_signature_only(token).unwrap().claims
}

pub(crate) async fn post_token_json(
    app: Router,
    token_path: &str,
    form_body: String,
) -> serde_json::Value {
    let response = post_form(app, token_path, form_body).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

pub(crate) fn test_server(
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

pub(crate) fn unrestricted_server(audience: &str, resources: &[&str]) -> OAuthResourceServerConfig {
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

pub(crate) async fn post_introspect(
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

pub(crate) async fn post_token_status(
    app: Router,
    token_path: &str,
    form_body: String,
) -> StatusCode {
    post_form(app, token_path, form_body).await.status()
}

pub(crate) fn dpop_private_pem_and_jwk() -> (String, Jwk) {
    static KEY: OnceLock<(String, Jwk)> = OnceLock::new();
    KEY.get_or_init(|| {
        let generated = generate_es256("dpop-flow-key").expect("DPoP key generation failed");
        (generated.private_pem, generated.public_jwk)
    })
    .clone()
}

pub(crate) fn sign_dpop_proof(jti: &str, nonce: Option<&str>, key: &(String, Jwk)) -> String {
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

pub(crate) fn build_dpop_proof_with_nonce(jti: &str, nonce: Option<&str>) -> String {
    sign_dpop_proof(jti, nonce, &dpop_private_pem_and_jwk())
}

pub(crate) fn build_dpop_proof_with_ath(jti: &str, access_token: &str) -> String {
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

pub(crate) fn private_key_jwt_jwks() -> serde_json::Value {
    let (_, jwk) = dpop_private_pem_and_jwk();
    serde_json::json!({ "keys": [serde_json::to_value(jwk).expect("JWK serialization failed")] })
}

pub(crate) fn build_client_assertion(client_id: &str, jti: &str) -> String {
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

pub(crate) fn build_audience_assertion(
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

pub(crate) fn build_adapter_auth_token(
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
pub(crate) async fn setup() -> (Router, String, Arc<SharedState<SqlRepository>>) {
    setup_with_config(test_helpers::test_config()).await
}

pub(crate) async fn setup_with_config(
    config: QidConfig,
) -> (Router, String, Arc<SharedState<SqlRepository>>) {
    let signer = LocalSigner::from_secret("test", b"test-secret-for-tests");
    setup_with_signer(config, signer).await
}

pub(crate) async fn setup_with_signer(
    config: QidConfig,
    signer: LocalSigner,
) -> (Router, String, Arc<SharedState<SqlRepository>>) {
    setup_with_signer_and_jwks(config, signer, serde_json::json!({"keys": []})).await
}

pub(crate) async fn setup_with_signer_and_jwks(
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

pub(crate) async fn setup_with_oauth(
    tweak: impl FnOnce(&mut OAuthProtocolConfig),
) -> (Router, String, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    tweak(&mut config.realms[0].protocols.oauth);
    setup_with_config(config).await
}

pub(crate) fn verified_user(id: &str, email: &str) -> User {
    User {
        id: id.into(),
        realm_id: "test".into(),
        email: Some(email.into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_user_with_code(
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
            display_name: Some(user_id.to_string()),
            ..verified_user(user_id, &format!("{user_id}@example.com"))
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
            redemption: None,
            created_at: util::now_seconds(),
            session_id: None,
            dpop_jkt: None,
        })
        .await
        .unwrap();
}

pub(crate) async fn seed_token_flow_clients(state: &Arc<SharedState<SqlRepository>>) {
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

pub(crate) fn base_test_client(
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

pub(crate) fn private_key_jwt_client(client_id: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        "private_key_jwt",
        vec!["client_credentials".to_string()],
    );
    client.jwks = private_key_jwt_jwks();
    client
}

pub(crate) fn ciba_client(client_id: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        "client_secret_post",
        vec!["urn:openid:params:grant-type:ciba".to_string()],
    );
    client.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    client
}

pub(crate) fn client_credentials_client(client_id: &str, auth_method: &str) -> Client {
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

pub(crate) fn token_exchange_client(client_id: &str) -> Client {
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

pub(crate) fn jwt_bearer_client(client_id: &str) -> Client {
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
