#![cfg(test)]

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{Method, Request, StatusCode},
    routing::get,
};
use http_body_util::BodyExt;
use qid_core::{
    cache::{MemoryCache, SharedCache},
    error::QidResult,
    models::User,
    state::SharedState,
    test_helpers, util,
};
use qid_crypto::{LocalSigner, jwk::generate_es256, jwt::sign_es256_jwt_with_jwk_header};
use qid_oauth::endpoints::{TokenIssueClaims, issue_access_token};
use qid_storage::{SqlRepository, prelude::*};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tempfile::TempDir;
use tokio::sync::OnceCell;
use tower::ServiceExt;

#[path = "credential_endpoint/dc_sd_jwt.rs"]
mod dc_sd_jwt;
#[path = "credential_endpoint/oid4vci_jwt_nonce.rs"]
mod oid4vci_jwt_nonce;
#[path = "credential_endpoint/standard_credential.rs"]
mod standard_credential;
#[path = "credential_endpoint/token_status_list.rs"]
mod token_status_list;

async fn test_jwks(
    State(state): State<Arc<SharedState<SqlRepository>>>,
) -> Json<serde_json::Value> {
    Json(state.jwks.clone())
}

struct TestDb {
    repo: SqlRepository,
    dir: TempDir,
}

impl TestDb {
    async fn new() -> Self {
        // Retain only bytes, not a pool or path tied to the first test's runtime.
        static SCHEMA: OnceCell<Vec<u8>> = OnceCell::const_new();
        let schema = SCHEMA
            .get_or_init(|| async {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("schema.db");
                let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
                    .await
                    .unwrap();
                let migration = repo.migrate().await;
                repo.close().await;
                migration.unwrap();
                for suffix in ["-wal", "-shm", "-journal"] {
                    let mut sidecar = path.as_os_str().to_os_string();
                    sidecar.push(suffix);
                    assert!(
                        !std::path::Path::new(&sidecar).try_exists().unwrap(),
                        "closed SQLite schema template retained sidecar {suffix}"
                    );
                }
                let bytes = std::fs::read(path).unwrap();
                dir.close().unwrap();
                bytes
            })
            .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        std::fs::write(&path, schema).unwrap();
        let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
            .await
            .unwrap();
        Self { repo, dir }
    }

    async fn close(self) {
        // Clones in router state share this pool; close it after all requests/tasks.
        self.repo.close().await;
        self.dir.close().unwrap();
    }
}

fn vc_keyring(realm: &str, name: &str) -> qid_core::config::KeyringConfig {
    qid_core::config::KeyringConfig {
        name: name.into(),
        realm_id: Some(realm.into()),
        purposes: vec!["other:vc_issuer".into()],
        signer: Default::default(),
        rotation: Default::default(),
    }
}

const CREDENTIAL_AUDIENCE: &str = "api://qid/vc";
const STATUS_AUDIENCE: &str = "api://qid/vc-status";

fn vc_audiences() -> Vec<String> {
    vec![CREDENTIAL_AUDIENCE.into(), STATUS_AUDIENCE.into()]
}

fn vc_config() -> qid_core::config::QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.vc.issuer_key_ref = Some("vc-test".into());
    config.crypto.keyrings = vec![
        qid_core::config::KeyringConfig {
            name: "oidc-primary".into(),
            realm_id: None,
            purposes: vec!["oidc_token".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
        vc_keyring("test", "vc-test"),
    ];
    config.realms[0].protocols.vc.credential_audience = Some(CREDENTIAL_AUDIENCE.into());
    config.realms[0].protocols.vc.status_audience = Some(STATUS_AUDIENCE.into());
    config
}

async fn setup() -> (Router, Arc<SharedState<SqlRepository>>, User, TestDb) {
    let db = TestDb::new().await;
    let repo = Arc::new(db.repo.clone());
    repo.create_realm(
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    let user = User {
        id: "vc-user".to_string(),
        realm_id: "test".to_string(),
        email: Some("vc@example.com".to_string()),
        email_verified: true,
        display_name: Some("VC User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await.unwrap();

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-vc"));
    let config = vc_config();
    let mut state = SharedState::new(config, repo, signer, serde_json::json!({})).unwrap();
    state.vc_issuer_signers.insert(
        "test".into(),
        Arc::new(LocalSigner::from_secret("vc-test", b"dedicated-vc-secret")),
    );
    let state = Arc::new(state);
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());
    (app, state, user, db)
}

async fn issue_identity_access_token(state: &SharedState<SqlRepository>, user: &User) -> String {
    issue_access_token_with_scopes(
        state,
        user,
        &["openid".to_string(), "qid_identity".to_string()],
    )
    .await
}

async fn issue_access_token_with_scopes(
    state: &SharedState<SqlRepository>,
    user: &User,
    scopes: &[String],
) -> String {
    let (access_token, _) = issue_access_token(
        state,
        "https://id.example.com",
        user,
        "vc-client",
        "test",
        scopes,
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(&vc_audiences()),
            resource: None,
            authorization_details: None,
            cnf: None,
            auth_time: Some(util::now_seconds()),
            acr: None,
            amr: Some(&["pwd".to_string()]),
            nonce: None,
            act: None,
        },
        None,
        None,
    )
    .await
    .unwrap();
    access_token
}

fn credential_proof(private_pem: &str, public_jwk: &qid_crypto::Jwk, nonce: &str) -> String {
    credential_proof_for_issuer(private_pem, public_jwk, nonce, "https://id.example.com")
}

fn credential_proof_for_issuer(
    private_pem: &str,
    public_jwk: &qid_crypto::Jwk,
    nonce: &str,
    issuer: &str,
) -> String {
    let binding = qid_vc::holder_binding_from_jwk(public_jwk).unwrap();
    sign_es256_jwt_with_jwk_header(
        private_pem.as_bytes(),
        public_jwk,
        "openid4vci-proof+jwt",
        &serde_json::json!({
            "iss": binding.jwk_thumbprint,
            "aud": issuer,
            "nonce": nonce,
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
            "cnf": { "jkt": binding.jwk_thumbprint }
        }),
    )
    .unwrap()
}

fn public_jwk_json(public_jwk: &qid_crypto::Jwk) -> serde_json::Value {
    let mut value = serde_json::to_value(public_jwk).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .retain(|_, member| !member.is_null());
    value
}

fn stripped_public_jwk(public_jwk: &qid_crypto::Jwk) -> serde_json::Value {
    let mut value = public_jwk_json(public_jwk);
    let object = value.as_object_mut().unwrap();
    object.remove("kid");
    object.remove("alg");
    value
}

fn sign_standard_proof_with_header_jwk(
    private_pem: &str,
    header_jwk: serde_json::Value,
    extra_header: Option<serde_json::Value>,
    payload: &serde_json::Value,
) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let mut header_map = serde_json::Map::new();
    header_map.insert("alg".to_string(), serde_json::json!("ES256"));
    header_map.insert("typ".to_string(), serde_json::json!("openid4vci-proof+jwt"));
    header_map.insert("jwk".to_string(), header_jwk);
    if let Some(extra) = extra_header
        && let Some(extra_object) = extra.as_object()
    {
        for (key, value) in extra_object {
            header_map.insert(key.clone(), value.clone());
        }
    }
    let header = serde_json::Value::Object(header_map);
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::DecodePrivateKey;
    let signing_key = p256::ecdsa::SigningKey::from_pkcs8_pem(private_pem).unwrap();
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

async fn fetch_c_nonce(app: &Router, nonce_uri: &str) -> (String, u64) {
    let request = Request::builder()
        .method(Method::POST)
        .uri(nonce_uri)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("cache-control").unwrap(),
        "no-store",
        "nonce responses must not be cached"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let nonce = body["c_nonce"]
        .as_str()
        .expect("c_nonce must be a string")
        .to_string();
    let expires_in = body["c_nonce_expires_in"]
        .as_u64()
        .expect("c_nonce_expires_in must be a number");
    assert!(
        !nonce.is_empty(),
        "c_nonce must be unpredictable and non-empty"
    );
    (nonce, expires_in)
}

async fn sign_proof_with_fresh_nonce(
    app: &Router,
    private_pem: &str,
    header_jwk: serde_json::Value,
    extra_header: Option<serde_json::Value>,
    mut payload: serde_json::Value,
) -> String {
    let (nonce, _) = fetch_c_nonce(app, "/vc/v1/nonce").await;
    payload["nonce"] = serde_json::Value::String(nonce);
    sign_standard_proof_with_header_jwk(private_pem, header_jwk, extra_header, &payload)
}

async fn setup_es256_issuer_app() -> (Router, Arc<SharedState<SqlRepository>>, User, TestDb) {
    let (app, state, user, db) = setup().await;
    drop(app);
    let issuer_key = generate_es256("vc-test").unwrap();
    let issuer_signer =
        Arc::new(LocalSigner::from_ec_pem("vc-test", issuer_key.private_pem.as_bytes()).unwrap());
    let mut state_mut = Arc::try_unwrap(state).ok().expect("exclusive test state");
    state_mut
        .vc_issuer_signers
        .insert("test".into(), issuer_signer);
    state_mut.jwks = serde_json::json!({ "keys": [issuer_key.public_jwk] });
    let state = Arc::new(state_mut);
    let app = Router::new()
        .route(&state.paths.jwks, get(test_jwks))
        .merge(qid_vc::vc_routes::<SqlRepository>())
        .with_state(state.clone());
    (app, state, user, db)
}
