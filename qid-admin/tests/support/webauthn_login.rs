//! Synthetic authenticator inputs for qid-session's production login routes.
//!
//! Only the ceremony evidence is synthetic. Registration, assertion
//! verification, session creation and cookie issuance all happen inside
//! qid-session's handlers against the repository the admin router uses.

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::value::Value as CborValue;
use p256::{
    FieldBytes,
    ecdsa::{SigningKey, signature::Signer},
};
use qid_core::state::SharedState;
use qid_storage::prelude::Repository;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tower::ServiceExt;

const RP_ID: &str = "id.example.com";
const ORIGIN: &str = "https://id.example.com";

#[derive(Clone)]
pub(crate) struct WebAuthnTestConfig {
    pub(crate) rp_id: String,
    pub(crate) origin: String,
}
const USER: &str = "operator";
const EMAIL: &str = "operator@example.com";

fn signing_key() -> SigningKey {
    // One fixed synthetic authenticator key: it registers the credential and
    // signs later assertions, so verification proves a real ceremony.
    SigningKey::from_bytes(&FieldBytes::from([0x11; 32])).unwrap()
}

fn cbor(value: CborValue) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(&value, &mut bytes).unwrap();
    bytes
}

/// One router owns the in-memory WebAuthn ceremony state, so start/finish
/// pairs must use clones of it rather than separately built routers.
pub(crate) fn auth_router<R: Repository>(state: &Arc<SharedState<R>>) -> Router {
    qid_session::auth_routes(&state.paths).with_state(state.clone())
}

async fn post(
    router: &Router,
    path: &str,
    body: Value,
    cookie: Option<&str>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json");
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    let response = router
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 16384)
        .await
        .unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, parsed)
}

fn cookie_from(headers: &HeaderMap) -> String {
    let value = headers.get("set-cookie").unwrap().to_str().unwrap();
    value.split(';').next().unwrap().to_string()
}

/// Real password route: credential verification and session creation both run
/// in qid-session. The returned cookie is the one the production handler set.
pub(crate) async fn password_login(router: &Router, password: &str) -> (String, String) {
    let (status, headers, body) = post(
        router,
        "/api/v1/test/auth/password",
        json!({"email": EMAIL, "password": password}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "password login: {body}");
    let session_id = body["session"].as_str().unwrap().to_string();
    let cookie = cookie_from(&headers);
    assert!(cookie.ends_with(&session_id));
    (cookie, session_id)
}

/// Real WebAuthn registration through qid-session's start/finish routes, using
/// the password session solely as the enrollment session the routes require.
pub(crate) async fn register(router: &Router, cookie: &str, authenticator: &WebAuthnTestConfig) {
    let (status, _, challenge) = post(
        router,
        "/api/v1/test/auth/webauthn/start",
        json!({"email": EMAIL}),
        Some(cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "registration start: {challenge}");

    let response = synthetic_registration_response(
        challenge["challenge"]["challenge"].as_str().unwrap(),
        &authenticator.rp_id,
        &authenticator.origin,
    );
    let (status, _, body) = post(
        router,
        "/api/v1/test/auth/webauthn/finish",
        json!({"user_id": USER, "response": response}),
        Some(cookie),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "registration finish: {body}");
}

/// Build one synthetic registration credential for the browser page harness
/// and direct route tests. Registration, verification and storage still run
/// in qid-session's production handlers.
pub(crate) fn synthetic_registration_response(
    challenge_b64u: &str,
    rp_id: &str,
    origin: &str,
) -> Value {
    let point = signing_key().verifying_key().to_sec1_point(false);
    let point = point.as_bytes();
    let cose = CborValue::Map(vec![
        (1.into(), 2.into()),
        (3.into(), (-7).into()),
        ((-1).into(), 1.into()),
        ((-2).into(), CborValue::Bytes(point[1..33].to_vec())),
        ((-3).into(), CborValue::Bytes(point[33..65].to_vec())),
    ]);
    let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
    auth_data.push(0x41); // UP + attested credential data.
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&[0x11; 16]); // AAGUID.
    auth_data.extend_from_slice(&4u16.to_be_bytes());
    auth_data.extend_from_slice(b"cred");
    auth_data.extend(cbor(cose));
    let attestation = cbor(CborValue::Map(vec![
        ("fmt".into(), "none".into()),
        ("authData".into(), CborValue::Bytes(auth_data)),
        ("attStmt".into(), CborValue::Map(vec![])),
    ]));
    let client_data = URL_SAFE_NO_PAD.encode(
        json!({
            "type": "webauthn.create",
            "challenge": challenge_b64u,
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string(),
    );
    json!({
        "id": URL_SAFE_NO_PAD.encode(b"cred"),
        "rawId": URL_SAFE_NO_PAD.encode(b"cred"),
        "type": "public-key",
        "response": {
            "clientDataJSON": client_data,
            "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
        },
    })
}

/// Real WebAuthn authentication: the assertion is verified by qid-session and
/// `complete_webauthn_authentication` creates the `phr`/`webauthn` session.
pub(crate) async fn webauthn_login(router: &Router) -> (String, String) {
    webauthn_login_at(
        router,
        "/api/v1/test/auth/webauthn/auth/start",
        "/api/v1/test/auth/webauthn/auth/finish",
        EMAIL,
        None,
    )
    .await
}

/// Build one synthetic assertion for `challenge_b64u` with the fixed
/// authenticator key `register` enrolled. The page-script harness exposes
/// this to JavaScript as its `navigator.credentials.get` backing store, so
/// the delivered page's own challenge/credential conversion is what feeds
/// the signature. `allow_credential_id_b64u`, when non-empty, must name the
/// enrolled credential.
pub(crate) fn synthetic_assertion(
    challenge_b64u: &str,
    allow_credential_id_b64u: &str,
    rp_id: &str,
    origin: &str,
) -> Value {
    if !allow_credential_id_b64u.is_empty() {
        let allow_id = URL_SAFE_NO_PAD
            .decode(allow_credential_id_b64u)
            .expect("allow credential id must be base64url");
        assert_eq!(
            allow_id, b"cred",
            "synthetic authenticator holds only the enrolled credential"
        );
    }
    let client_data = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": challenge_b64u,
        "origin": origin,
        "crossOrigin": false,
    }))
    .unwrap();
    let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
    auth_data.push(0x01); // User present, same as enrollment.
    auth_data.extend_from_slice(&1u32.to_be_bytes());
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data));
    let signature: p256::ecdsa::Signature = signing_key().sign(&signed);
    json!({
        "id": URL_SAFE_NO_PAD.encode(b"cred"),
        "rawId": URL_SAFE_NO_PAD.encode(b"cred"),
        "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
        "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
        "signature": URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
        "userHandle": URL_SAFE_NO_PAD.encode(&Sha256::digest(USER.as_bytes())[..16]),
    })
}

/// WebAuthn authentication through caller-supplied concrete routes.
///
/// `cookie` is the browser cookie header the caller captured from an earlier
/// response, if any; the returned cookie is the first `name=value` pair from
/// this ceremony's `Set-Cookie` response header.
pub(crate) async fn webauthn_login_at(
    router: &Router,
    start_path: &str,
    finish_path: &str,
    email: &str,
    cookie: Option<&str>,
) -> (String, String) {
    let (status, _, challenge) = post(router, start_path, json!({"email": email}), cookie).await;
    assert_eq!(status, StatusCode::OK, "authentication start: {challenge}");

    let fields = synthetic_assertion(
        challenge["challenge"]["challenge"].as_str().unwrap(),
        "",
        RP_ID,
        ORIGIN,
    );
    let (status, headers, body) = post(
        router,
        finish_path,
        json!({
            "email": email,
            "response": {
                "id": fields["id"],
                "rawId": fields["rawId"],
                "type": "public-key",
                "response": {
                    "clientDataJSON": fields["clientDataJSON"],
                    "authenticatorData": fields["authenticatorData"],
                    "signature": fields["signature"],
                    "userHandle": fields["userHandle"],
                },
            },
        }),
        cookie,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "authentication finish: {body}");
    let session_id = body["session"].as_str().unwrap().to_string();
    let cookie = cookie_from(&headers);
    assert!(cookie.ends_with(&session_id));
    (cookie, session_id)
}
