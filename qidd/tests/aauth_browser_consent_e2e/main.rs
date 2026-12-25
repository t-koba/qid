//! Sequence 835: browser-usable AAuth consent on the Person Server host.
//!
//! Drives the real assembled routers (`qid_oidc::routes` merged with
//! `qid_session::auth_routes`, plus the production CSRF layer) with the
//! Person Server `Host`: enrollment and the interaction come from the agent
//! flow, but the browser session comes only from an HTTP password login on
//! the Person Server host. No session is ever seeded or injected.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode},
};
use qid_core::{
    config::ServerPaths,
    models::{AuditEvent, PasswordCredential, User},
    state::SharedState,
    tenant::{RealmId, TenantId},
};
use qid_crypto::{ARGON2ID_ALGORITHM, Argon2idParams, LocalSigner, hash_password_with_params};
use qid_storage::{SqlRepository, prelude::*};
use std::sync::Arc;
use tower::ServiceExt;

#[path = "../support/aauth_signing.rs"]
mod aauth_signing;
use aauth_signing::{ec_sign, hwk, signature_input, signature_value};

const ISSUER: &str = "https://ps.example.com";
const PS_HOST: &str = "ps.example.com";
const REALM: &str = "test";
const OWNER: &str = "owner";
const OWNER_EMAIL: &str = "alice@example.com";
const PASSWORD: &str = "correct-password-123!";
const AGENT: &str = "aauth:alice@example.com";
const RESOURCE: &str = "https://api.example.com";
const SUBJECT_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

async fn setup() -> (
    axum::Router,
    Arc<SharedState<SqlRepository>>,
    serde_json::Value,
    String,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ps-subject.bin"), SUBJECT_SECRET).unwrap();
    let repo = SqlRepository::connect(&format!("sqlite:{}", dir.path().join("e2e.db").display()))
        .await
        .unwrap();
    repo.migrate().await.unwrap();

    let mut config = qid_core::test_helpers::test_config();
    config.realms[0].id = REALM.to_string();
    config.realms[0].issuer = "https://id.example.com".to_string();
    config.realms[0].protocols.aauth.person_server_issuer = Some(ISSUER.to_string());
    config.realms[0].protocols.aauth.subject_secret_file = Some(
        dir.path()
            .join("ps-subject.bin")
            .to_string_lossy()
            .into_owned(),
    );
    let cookie_name = config.realms[0].sessions.browser.cookie_name.clone();

    repo.create_realm(
        &TenantId::from("tenant-e2e"),
        &RealmId::from(REALM),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: OWNER.into(),
        realm_id: REALM.into(),
        email: Some(OWNER_EMAIL.into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.store_password_credential(&PasswordCredential {
        user_id: OWNER.into(),
        hash: hash_password_with_params(PASSWORD, &Argon2idParams::new(8, 1, 1)).unwrap(),
        algorithm: ARGON2ID_ALGORITHM.to_string(),
    })
    .await
    .unwrap();

    let generated = qid_crypto::jwk::generate_es256("e2e").unwrap();
    let public_jwk = serde_json::to_value(&generated.public_jwk).unwrap();
    let now = qid_core::util::now_seconds();
    repo.put_aauth_agent_enrollment(
        &qid_core::aauth::AgentEnrollment {
            realm_id: REALM.into(),
            person_server_issuer: ISSUER.into(),
            agent_id: AGENT.into(),
            user_id: OWNER.into(),
            public_key_jwk: public_jwk.clone(),
            created_at_epoch_seconds: now - 60,
            expires_at_epoch_seconds: now + 3600,
            revoked_at_epoch_seconds: None,
        },
        &AuditEvent {
            id: "enroll".into(),
            realm_id: Some(REALM.into()),
            actor: "admin".into(),
            action: "aauth.agent_enrollment.put".into(),
            target_type: "user".into(),
            target_id: OWNER.into(),
            reason: String::new(),
            metadata_json: serde_json::json!({}),
            created_at: now,
            previous_hash: None,
            event_hash: None,
        },
    )
    .await
    .unwrap();

    let repo = Arc::new(repo);
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(
        SharedState::new(
            config,
            Arc::clone(&repo),
            signer,
            serde_json::json!({"keys": []}),
        )
        .unwrap(),
    );
    let paths = ServerPaths::default();
    let limiter = Arc::new(qid_session::PasswordAttemptLimiter::new());
    // Same composition production serves (see qidd/src/main.rs
    // `with_http_middleware`): OIDC routes (including AAuth) plus the
    // session password API, behind the same same-origin CSRF layer and the
    // production CSP layer (`script-src 'none'`).
    let app = qid_oidc::routes_with_password_attempt_limiter(&paths, Arc::clone(&limiter))
        .merge(qid_session::auth_routes_with_password_attempt_limiter(
            &paths, limiter,
        ))
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            qid_http::CsrfConfig::new(
                paths,
                "https",
                state
                    .config
                    .realms
                    .iter()
                    .map(|realm| realm.sessions.browser.cookie_name.clone()),
            ),
            qid_http::csrf_protection_layer,
        ))
        .layer(axum::middleware::from_fn(qid_http::csp_headers_layer));
    assert_eq!(cookie_name, "__Host-qid", "host-only cookie prefix");
    (app, state, public_jwk, generated.private_pem, dir)
}

// --- Minimal RFC 9421 signing helpers (mirrors qid-oidc test support) ---

fn content_digest(body: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(body))
    )
}

fn signature_base(
    method: &str,
    authority: &str,
    path: &str,
    key: &str,
    digest: &str,
    params_text: &str,
    order: &[&str],
) -> Vec<u8> {
    let mut lines = Vec::new();
    for component in order {
        let value = match *component {
            "@method" => method.to_ascii_uppercase(),
            "@authority" => authority.to_ascii_lowercase(),
            "@path" => path.to_owned(),
            "content-digest" => digest.to_owned(),
            "signature-key" => key.to_owned(),
            _ => unreachable!("test covered set"),
        };
        lines.push(format!("\"{component}\": {value}"));
    }
    lines.push(format!("\"@signature-params\": {params_text}"));
    lines.join("\n").into_bytes()
}

fn signed_headers(
    method: &str,
    path: &str,
    public_jwk: &serde_json::Value,
    private_pem: &str,
    created: u64,
    digest: Option<&str>,
) -> HeaderMap {
    let components: &[&str] = match digest {
        Some(_) => &[
            "@method",
            "@authority",
            "@path",
            "content-digest",
            "signature-key",
        ],
        None => &["@method", "@authority", "@path", "signature-key"],
    };
    let key = hwk(public_jwk);
    let input = signature_input("sig1", components, created, "ES256");
    let params_text = input[input.find('(').unwrap()..].to_owned();
    let base = signature_base(
        method,
        PS_HOST,
        path,
        &key,
        digest.unwrap_or_default(),
        &params_text,
        components,
    );
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static(PS_HOST));
    headers.insert("signature-key", key.parse().unwrap());
    headers.insert("signature-input", input.parse().unwrap());
    headers.insert(
        "signature",
        signature_value("sig1", &ec_sign(private_pem, &base))
            .parse()
            .unwrap(),
    );
    if let Some(digest) = digest {
        headers.insert("content-digest", digest.parse().unwrap());
    }
    headers
}

async fn send(
    app: axum::Router,
    method: Method,
    uri: &str,
    headers: HeaderMap,
    body: Option<serde_json::Value>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let request = builder
        .body(body.map_or_else(Body::empty, |json| {
            Body::from(serde_json::to_vec(&json).unwrap())
        }))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let response_headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, response_headers, bytes)
}

async fn send_form(
    app: axum::Router,
    method: Method,
    uri: &str,
    headers: HeaderMap,
    fields: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let body = fields
        .iter()
        .map(|(k, v)| format!("{}={}", urlencoding_encode(k), urlencoding_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    builder = builder.header("content-type", "application/x-www-form-urlencoded");
    let request = builder.body(Body::from(body)).unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let response_headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, response_headers, bytes)
}

fn html_unescape(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
}

fn form_action(page: &str) -> String {
    let marker = "action=\"";
    let start = page.find(marker).expect("form action missing") + marker.len();
    let rest = &page[start..];
    let end = rest.find('"').expect("form action unterminated");
    html_unescape(&rest[..end])
}

fn hidden_input(page: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\"");
    let start = page
        .find(&marker)
        .unwrap_or_else(|| panic!("hidden input {name} missing"));
    let rest = &page[start..];
    let value_marker = "value=\"";
    let value_start = rest.find(value_marker).expect("hidden value missing") + value_marker.len();
    let value_rest = &rest[value_start..];
    let end = value_rest.find('"').expect("hidden value unterminated");
    html_unescape(&value_rest[..end])
}

fn assert_no_credentials_in_url(url: &str) {
    assert!(
        !url.contains(PASSWORD),
        "credentials must never appear in a URL: {url}"
    );
    assert!(
        !url.contains(OWNER_EMAIL),
        "credentials must never appear in a URL: {url}"
    );
}

fn requirement_code(headers: &HeaderMap) -> String {
    let value = headers
        .get("aauth-requirement")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let start = value.find("code=\"").unwrap() + 6;
    let rest = &value[start..];
    rest[..rest.find('"').unwrap()].to_owned()
}

fn pending_id(headers: &HeaderMap) -> String {
    headers
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .strip_prefix("/person-token/pending/")
        .unwrap()
        .to_owned()
}

fn session_cookie_value(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("__Host-qid=")
        .unwrap()
        .to_owned()
}

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as PUSH_URL_SAFE};
use qid_core::{
    config::ServerNotificationConfig,
    models::{PushAuthenticator, PushDecision, PushPublicJwk, PushRegistrationChallenge},
    notification::{NotificationRequest, NotificationResponse, NotificationTransport},
};

#[derive(Default)]
struct PushDelivery {
    requests: std::sync::Mutex<Vec<NotificationRequest>>,
}

#[async_trait::async_trait]
impl NotificationTransport for PushDelivery {
    async fn send(&self, req: NotificationRequest) -> Result<NotificationResponse, String> {
        self.requests.lock().unwrap().push(req);
        Ok(NotificationResponse {
            status: 202,
            sent: true,
            provider_message_id: None,
        })
    }
}

fn push_device_key() -> ring::signature::EcdsaKeyPair {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &rng,
    )
    .unwrap();
    ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        pkcs8.as_ref(),
        &rng,
    )
    .unwrap()
}

fn push_sign(key: &ring::signature::EcdsaKeyPair, payload: Vec<u8>) -> Vec<u8> {
    use ring::rand::SystemRandom;
    let protected = vec![0xa1, 1, 0x26];
    let mut signed = Vec::new();
    ciborium::into_writer(
        &(
            "Signature1",
            ciborium::Value::Bytes(protected.clone()),
            ciborium::Value::Bytes(vec![]),
            ciborium::Value::Bytes(payload.clone()),
        ),
        &mut signed,
    )
    .unwrap();
    let signature = key.sign(&SystemRandom::new(), &signed).unwrap();
    let mut proof = Vec::new();
    ciborium::into_writer(
        &ciborium::Value::Array(vec![
            ciborium::Value::Bytes(protected),
            ciborium::Value::Map(vec![]),
            ciborium::Value::Bytes(payload),
            ciborium::Value::Bytes(signature.as_ref().to_vec()),
        ]),
        &mut proof,
    )
    .unwrap();
    proof
}

async fn push_enroll(state: &Arc<SharedState<SqlRepository>>) -> ring::signature::EcdsaKeyPair {
    use ring::signature::KeyPair as _;
    let key = push_device_key();
    let point = key.public_key().as_ref();
    let now = qid_core::util::now_seconds();
    let nonce = PUSH_URL_SAFE.encode([1; 32]);
    let registration = PushRegistrationChallenge {
        authenticator: PushAuthenticator {
            id: "push-device".into(),
            realm_id: REALM.into(),
            user_id: OWNER.into(),
            destination: "account-owned-destination".into(),
            device_name: "Test Phone".into(),
            device_platform: "android".into(),
            public_jwk: PushPublicJwk::EC {
                crv: "P-256".into(),
                x: PUSH_URL_SAFE.encode(&point[1..33]),
                y: PUSH_URL_SAFE.encode(&point[33..]),
            },
            created_at: now,
            revoked_at: None,
        },
        nonce_verifier: qid_core::util::sha256_hex(nonce.as_bytes()),
        expires_at: now + 300,
        max_attempts: 2,
        attempt_count: 0,
    };
    assert!(
        state
            .repo
            .try_issue_push_registration(&registration, 5, 3600)
            .await
            .unwrap()
    );
    let proof = push_sign(
        &key,
        qid_mfa::push::registration_payload(&registration, &nonce).unwrap(),
    );
    qid_mfa::push::verify_registration(&registration, &nonce, &proof).unwrap();
    assert!(
        state
            .repo
            .attempt_push_registration(&registration, true, qid_core::util::now_seconds())
            .await
            .unwrap()
    );
    key
}

async fn setup_push() -> (
    axum::Router,
    Arc<SharedState<SqlRepository>>,
    serde_json::Value,
    String,
    Arc<PushDelivery>,
    ring::signature::EcdsaKeyPair,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ps-subject.bin"), SUBJECT_SECRET).unwrap();
    let repo = SqlRepository::connect(&format!(
        "sqlite:{}",
        dir.path().join("e2e-push.db").display()
    ))
    .await
    .unwrap();
    repo.migrate().await.unwrap();

    let mut config = qid_core::test_helpers::test_config();
    config.realms[0].id = REALM.to_string();
    config.realms[0].issuer = "https://id.example.com".to_string();
    config.realms[0].protocols.aauth.person_server_issuer = Some(ISSUER.to_string());
    config.realms[0].protocols.aauth.subject_secret_file = Some(
        dir.path()
            .join("ps-subject.bin")
            .to_string_lossy()
            .into_owned(),
    );
    // Same push policy the session tests use: push required once enrolled,
    // with a real delivery stub so the challenge actually sends.
    config.realms[0].authentication.mfa.push.enabled = true;
    config.server.public_base_url = "https://id.example.com".to_string();
    config.server.notification = Some(ServerNotificationConfig {
        provider: "https://delivery.example.com".to_string(),
        timeout_seconds: 5,
        max_concurrent_deliveries: 1,
    });
    let cookie_name = config.realms[0].sessions.browser.cookie_name.clone();

    repo.create_realm(
        &TenantId::from("tenant-e2e"),
        &RealmId::from(REALM),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: OWNER.into(),
        realm_id: REALM.into(),
        email: Some(OWNER_EMAIL.into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.store_password_credential(&PasswordCredential {
        user_id: OWNER.into(),
        hash: hash_password_with_params(PASSWORD, &Argon2idParams::new(8, 1, 1)).unwrap(),
        algorithm: ARGON2ID_ALGORITHM.to_string(),
    })
    .await
    .unwrap();

    let generated = qid_crypto::jwk::generate_es256("e2e").unwrap();
    let public_jwk = serde_json::to_value(&generated.public_jwk).unwrap();
    let now = qid_core::util::now_seconds();
    repo.put_aauth_agent_enrollment(
        &qid_core::aauth::AgentEnrollment {
            realm_id: REALM.into(),
            person_server_issuer: ISSUER.into(),
            agent_id: AGENT.into(),
            user_id: OWNER.into(),
            public_key_jwk: public_jwk.clone(),
            created_at_epoch_seconds: now - 60,
            expires_at_epoch_seconds: now + 3600,
            revoked_at_epoch_seconds: None,
        },
        &AuditEvent {
            id: "enroll".into(),
            realm_id: Some(REALM.into()),
            actor: "admin".into(),
            action: "aauth.agent_enrollment.put".into(),
            target_type: "user".into(),
            target_id: OWNER.into(),
            reason: String::new(),
            metadata_json: serde_json::json!({}),
            created_at: now,
            previous_hash: None,
            event_hash: None,
        },
    )
    .await
    .unwrap();

    let repo = Arc::new(repo);
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let delivery = Arc::new(PushDelivery::default());
    let mut state = SharedState::new(
        config,
        Arc::clone(&repo),
        signer,
        serde_json::json!({"keys": []}),
    )
    .unwrap();
    state = state.with_notification_transport(delivery.clone());
    let state = Arc::new(state);
    let device_key = push_enroll(&state).await;
    let paths = ServerPaths::default();
    let limiter = Arc::new(qid_session::PasswordAttemptLimiter::new());
    let app = qid_oidc::routes_with_password_attempt_limiter(&paths, Arc::clone(&limiter))
        .merge(qid_session::auth_routes_with_password_attempt_limiter(
            &paths, limiter,
        ))
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            qid_http::CsrfConfig::new(
                paths,
                "https",
                state
                    .config
                    .realms
                    .iter()
                    .map(|realm| realm.sessions.browser.cookie_name.clone()),
            ),
            qid_http::csrf_protection_layer,
        ))
        .layer(axum::middleware::from_fn(qid_http::csp_headers_layer));
    assert_eq!(cookie_name, "__Host-qid", "host-only cookie prefix");
    (
        app,
        state,
        public_jwk,
        generated.private_pem,
        delivery,
        device_key,
        dir,
    )
}

fn push_binding_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("__Host-qid-password-push="))
        .and_then(|value| value.split(';').next().map(str::to_string))
}

fn has_session_cookie(headers: &HeaderMap) -> bool {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| {
            value.starts_with("__Host-qid=") && !value.starts_with("__Host-qid-password-push=")
        })
}

fn urlencoding_encode(value: &str) -> String {
    // Crockford codes need no escapes, but keep the return-target builder
    // honest for any code shape the server may emit.
    value
        .chars()
        .flat_map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
                vec![c.to_string()]
            } else {
                vec![format!("%{:02X}", c as u32)]
            }
        })
        .collect::<Vec<_>>()
        .concat()
}

mod consent;
mod push;
