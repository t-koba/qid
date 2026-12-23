//! Real route, durable SQL challenge and strict COSE device-proof tests.
#![allow(clippy::unwrap_used)]
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    response::Response,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use http_body_util::BodyExt;
use qid_core::{
    config::ServerNotificationConfig, models::*, notification::*, state::SharedState, test_helpers,
    util,
};
use qid_crypto::{ARGON2ID_ALGORITHM, Argon2idParams, LocalSigner, hash_password_with_params};
use qid_storage::{SqlRepository, prelude::*};
use ring::{
    rand::SystemRandom,
    signature::{self, KeyPair},
};
use serde_json::{Value as JsonValue, json};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const BASE: &str = "/api/v1/corp/auth/password";
static SCHEMA_TEMPLATE: tokio::sync::OnceCell<Vec<u8>> = tokio::sync::OnceCell::const_new();

async fn schema_template() -> &'static [u8] {
    SCHEMA_TEMPLATE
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
            let schema = std::fs::read(path).unwrap();
            dir.close().unwrap();
            schema
        })
        .await
}
const PASSWORD: &str = "correct-password-123!";
#[derive(Default)]
struct Delivery {
    requests: Mutex<Vec<NotificationRequest>>,
    fail: std::sync::atomic::AtomicBool,
    hang: bool,
}
#[async_trait::async_trait]
impl NotificationTransport for Delivery {
    async fn send(&self, req: NotificationRequest) -> Result<NotificationResponse, String> {
        self.requests.lock().unwrap().push(req);
        if self.hang {
            std::future::pending::<()>().await;
        }
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("sensitive provider diagnostic must not reach the browser".into());
        }
        Ok(NotificationResponse {
            status: 202,
            sent: true,
            provider_message_id: None,
        })
    }
}
struct Fixture {
    app: Router,
    state: Arc<SharedState<SqlRepository>>,
    delivery: Arc<Delivery>,
    url: String,
    _dir: tempfile::TempDir,
}
async fn fixture(enabled: bool, provider: bool, fail: bool) -> Fixture {
    fixture_with_options(enabled, provider, fail, false).await
}
async fn fixture_with_options(enabled: bool, provider: bool, fail: bool, hang: bool) -> Fixture {
    fixture_policy(enabled, provider, fail, hang, 2, 5, 30).await
}
async fn fixture_policy(
    enabled: bool,
    provider: bool,
    fail: bool,
    hang: bool,
    attempts: u32,
    sends: u32,
    cooldown: u64,
) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    // Storage tests cover fresh migrations; writing the migrated schema bytes keeps
    // each push case isolated without rerunning every migration for each fixture.
    std::fs::write(&db_path, schema_template().await).unwrap();
    let url = format!("sqlite:{}", db_path.display());
    let repo = Arc::new(SqlRepository::connect(&url).await.unwrap());
    repo.create_realm(
        &"tenant-1".into(),
        &"corp".into(),
        "https://login.example.com",
        Some("Corp"),
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-1".into(),
        realm_id: "corp".into(),
        email: Some("alice@example.com".into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.store_password_credential(&PasswordCredential {
        user_id: "user-1".into(),
        hash: hash_password_with_params(PASSWORD, &Argon2idParams::new(8, 1, 1)).unwrap(),
        algorithm: ARGON2ID_ALGORITHM.into(),
    })
    .await
    .unwrap();
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    realm.id = "corp".into();
    realm.authentication.password.argon2id.memory_kib = 8;
    realm.authentication.password.argon2id.time_cost = 1;
    realm.authentication.password.argon2id.parallelism = 1;
    realm.authentication.mfa.push.enabled = enabled;
    realm.authentication.mfa.totp.enabled = true;
    realm.authentication.mfa.push.max_attempts = attempts;
    realm.authentication.mfa.push.resend_cooldown_seconds = cooldown;
    realm.authentication.mfa.push.max_issuances_per_window = sends;
    if provider {
        config.server.notification = Some(ServerNotificationConfig {
            provider: "https://delivery.example.com".into(),
            timeout_seconds: if hang { 1 } else { 5 },
            max_concurrent_deliveries: 1,
        });
    }
    let delivery = Arc::new(Delivery {
        fail: fail.into(),
        hang,
        ..Delivery::default()
    });
    let mut state = SharedState::new(
        config,
        repo,
        Arc::new(LocalSigner::from_secret("test", b"test-secret")),
        json!({"keys":[]}),
    )
    .unwrap();
    if provider {
        state = state.with_notification_transport(delivery.clone());
    }
    let state = Arc::new(state);
    let app = qid_session::auth_routes(&state.paths).with_state(state.clone());
    Fixture {
        app,
        state,
        delivery,
        url,
        _dir: dir,
    }
}
fn device_key() -> signature::EcdsaKeyPair {
    let rng = SystemRandom::new();
    let pkcs8 =
        signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap();
    signature::EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        pkcs8.as_ref(),
        &rng,
    )
    .unwrap()
}
fn sign(key: &signature::EcdsaKeyPair, payload: Vec<u8>) -> Vec<u8> {
    let protected = vec![0xa1, 1, 0x26];
    let mut signed = Vec::new();
    ciborium::into_writer(
        &(
            "Signature1",
            Value::Bytes(protected.clone()),
            Value::Bytes(vec![]),
            Value::Bytes(payload.clone()),
        ),
        &mut signed,
    )
    .unwrap();
    let signature = key.sign(&SystemRandom::new(), &signed).unwrap();
    let mut proof = Vec::new();
    ciborium::into_writer(
        &Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(vec![]),
            Value::Bytes(payload),
            Value::Bytes(signature.as_ref().to_vec()),
        ]),
        &mut proof,
    )
    .unwrap();
    proof
}
async fn enroll(f: &Fixture) -> signature::EcdsaKeyPair {
    let key = device_key();
    let point = key.public_key().as_ref();
    let nonce = URL_SAFE_NO_PAD.encode([1; 32]);
    let now = util::now_seconds();
    let c = PushRegistrationChallenge {
        authenticator: PushAuthenticator {
            id: "device".into(),
            realm_id: "corp".into(),
            user_id: "user-1".into(),
            destination: "account-owned-destination".into(),
            device_name: "Test Phone".into(),
            device_platform: "android".into(),
            public_jwk: PushPublicJwk::EC {
                crv: "P-256".into(),
                x: URL_SAFE_NO_PAD.encode(&point[1..33]),
                y: URL_SAFE_NO_PAD.encode(&point[33..]),
            },
            created_at: now,
            revoked_at: None,
        },
        nonce_verifier: util::sha256_hex(nonce.as_bytes()),
        expires_at: now + 300,
        max_attempts: 2,
        attempt_count: 0,
    };
    assert!(
        f.state
            .repo
            .try_issue_push_registration(&c, 5, 3600)
            .await
            .unwrap()
    );
    let proof = sign(
        &key,
        qid_mfa::push::registration_payload(&c, &nonce).unwrap(),
    );
    qid_mfa::push::verify_registration(&c, &nonce, &proof).unwrap();
    assert!(
        f.state
            .repo
            .attempt_push_registration(&c, true, util::now_seconds())
            .await
            .unwrap()
    );
    key
}
async fn post(f: &Fixture, path: &str, cookie: Option<&str>, body: JsonValue) -> Response {
    post_raw(f, path, cookie, &body.to_string()).await
}
async fn post_raw(f: &Fixture, path: &str, cookie: Option<&str>, body: &str) -> Response {
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json");
    if let Some(cookie) = cookie {
        req = req.header("cookie", cookie);
    }
    f.app
        .clone()
        .oneshot(req.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap()
}
fn with_duplicate_member(body: &JsonValue, key: &str, value: JsonValue) -> String {
    let mut raw = body.to_string();
    raw.pop(); // closing brace; append a later member of the same name
    format!("{raw},\"{key}\":{value}}}")
}
async fn refused_duplicate(response: Response) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json = body(response).await;
    assert!(
        json["error"]
            .as_str()
            .unwrap()
            .contains("duplicate JSON member name")
    );
}
async fn body(response: Response) -> JsonValue {
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
}
async fn login(f: &Fixture) -> Response {
    post(
        f,
        BASE,
        None,
        json!({"email":"alice@example.com", "password":PASSWORD}),
    )
    .await
}
async fn no_sessions(f: &Fixture) {
    assert!(
        f.state
            .repo
            .list_sessions("corp", Some("user-1"))
            .await
            .unwrap()
            .is_empty()
    );
}
async fn pending(f: &Fixture) -> (String, NotificationRequest) {
    let response = login(f).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["referrer-policy"], "no-referrer");
    let cookie = response.headers()["set-cookie"].to_str().unwrap();
    for protection in [
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Path=/",
        "Max-Age=",
    ] {
        assert!(cookie.contains(protection));
    }
    assert!(cookie.starts_with("__Host-qid-password-push="));
    let cookie = cookie.split(';').next().unwrap().to_string();
    let json = body(response).await;
    assert_eq!(json["challenge"], "push_required");
    for secret in [
        "session",
        "nonce",
        "proof",
        "browser_binding_verifier",
        "destination",
    ] {
        assert!(json.get(secret).is_none());
    }
    no_sessions(f).await;
    let delivery = f.delivery.requests.lock().unwrap().last().unwrap().clone();
    assert_eq!(delivery.channel, NotificationChannel::Push);
    assert_eq!(delivery.recipient, "account-owned-destination");
    assert_eq!(json["challenge_id"], delivery.data_json["challenge_id"]);
    assert_eq!(
        json["transaction_number"],
        delivery.data_json["transaction_number"]
    );
    let number = json["transaction_number"].as_str().unwrap();
    assert_eq!(number.len(), 6);
    assert!(number.bytes().all(|b| b.is_ascii_digit()));
    let c = challenge(f, &delivery).await;
    assert_ne!(
        c.nonce_verifier,
        delivery.data_json["nonce"].as_str().unwrap()
    );
    assert!(c.decision.is_none()); // delivery acceptance is not approval
    (cookie, delivery)
}
async fn challenge(f: &Fixture, d: &NotificationRequest) -> PushLoginChallenge {
    f.state
        .repo
        .get_push_login(
            &"corp".into(),
            "user-1",
            d.data_json["challenge_id"].as_str().unwrap(),
        )
        .await
        .unwrap()
        .unwrap()
}
async fn decision_body(
    f: &Fixture,
    key: &signature::EcdsaKeyPair,
    d: &NotificationRequest,
    decision: PushDecision,
) -> JsonValue {
    let c = challenge(f, d).await;
    let nonce = d.data_json["nonce"].as_str().unwrap();
    let proof = sign(
        key,
        qid_mfa::push::login_payload(&c, nonce, decision).unwrap(),
    );
    json!({"realm_id":"corp", "user_id":"user-1", "challenge_id": c.id, "nonce": nonce, "decision": decision, "proof": URL_SAFE_NO_PAD.encode(proof)})
}
async fn decide(
    f: &Fixture,
    key: &signature::EcdsaKeyPair,
    d: &NotificationRequest,
    decision: PushDecision,
) -> Response {
    post(
        f,
        &format!("{BASE}/push/decision"),
        None,
        decision_body(f, key, d, decision).await,
    )
    .await
}
fn completion(d: &NotificationRequest) -> JsonValue {
    json!({"user_id":"user-1", "challenge_id": d.data_json["challenge_id"]})
}
async fn finish(f: &Fixture, cookie: Option<&str>, d: &NotificationRequest) -> Response {
    post(f, &format!("{BASE}/push/complete"), cookie, completion(d)).await
}
fn refused(r: &Response) {
    assert!(r.status().is_client_error(), "{}", r.status());
    assert!(r.headers().get("set-cookie").is_none());
    assert!(r.headers().get("location").is_none());
}

fn reconfigure(
    f: &mut Fixture,
    edit: impl FnOnce(&mut qid_core::config::QidConfig),
    transport: bool,
) {
    let mut config = f.state.config.clone();
    edit(&mut config);
    let mut state = SharedState::new(
        config,
        f.state.repo.clone(),
        Arc::new(LocalSigner::from_secret("test", b"test-secret")),
        json!({"keys":[]}),
    )
    .unwrap();
    if transport {
        state = state.with_notification_transport(f.delivery.clone());
    }
    let state = Arc::new(state);
    f.app = qid_session::auth_routes(&state.paths).with_state(state.clone());
    f.state = state;
}

async fn get(f: &Fixture, path: &str, cookie: Option<&str>) -> Response {
    let mut req = Request::builder().method("GET").uri(path);
    if let Some(cookie) = cookie {
        req = req.header("cookie", cookie);
    }
    f.app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
}
async fn account_cookie(f: &Fixture, user: &str) -> String {
    if f.state.repo.get_user_by_id(user).await.unwrap().is_none() {
        f.state
            .repo
            .create_user(&User {
                id: user.into(),
                realm_id: "corp".into(),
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
    let now = util::now_seconds();
    let sid = format!("sid_{}", ulid::Ulid::new());
    f.state
        .repo
        .create_session(&Session {
            id: sid.clone(),
            user_id: user.into(),
            realm_id: "corp".into(),
            auth_time: now,
            acr: None,
            amr: vec!["pwd".into()],
            idle_expires_at: now + 1000,
            absolute_expires_at: now + 2000,
            revoked: false,
            created_at: now,
            cnf: None,
        })
        .await
        .unwrap();
    format!(
        "{}={sid}",
        f.state.plan.realms[0].browser_session.cookie_name
    )
}

#[path = "../support/push_enrollment/mod.rs"]
mod enrollment;

async fn resend(f: &Fixture, cookie: Option<&str>, d: &NotificationRequest) -> Response {
    post(f, &format!("{BASE}/push/resend"), cookie, completion(d)).await
}

mod approval;
mod delivery;
mod denial;
mod devices;
mod expiry;
mod registration;
mod resend;
mod revocation;
