#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::super::*;
use super::signing_support::*;
use axum::body::Body;
use axum::http::{Method, Request};
use http_body_util::BodyExt as _;
use qid_core::models::{AuditEvent, Session, User};
use qid_storage::SqlRepository;
use qid_storage::prelude::*;
use tower::ServiceExt as _;

const REALM: &str = "r";
const OWNER: &str = "owner";
const OTHER: &str = "other";
const AGENT: &str = "aauth:alice@example.com";
const AGENT_TWO: &str = "aauth:bob@example.com";
const RESOURCE: &str = "https://api.example.com";
const COOKIE_NAME: &str = "__Host-qid-pt-session";
const OWNER_SESSION: &str = "sid-owner";
const OTHER_SESSION: &str = "sid-other";

struct ConsentFixture {
    state: Arc<SharedState<SqlRepository>>,
    app: axum::Router,
    public_jwk: serde_json::Value,
    private_pem: String,
    dir: TestDirectory,
}

impl ConsentFixture {
    async fn close(self) {
        drop(self.app);
        // If a handler still owns state or the repository, leave cleanup to Drop.
        if let Some(state) = Arc::into_inner(self.state)
            && let Some(repo) = Arc::into_inner(state.repo)
        {
            repo.close().await;
            self.dir.remove_now();
        } else {
            eprintln!("warning: AAuth fixture still shared at teardown");
        }
    }
}

fn enrollment_audit(id: &str) -> AuditEvent {
    AuditEvent {
        id: id.into(),
        realm_id: Some(REALM.into()),
        actor: "admin".into(),
        action: "aauth.agent_enrollment.put".into(),
        target_type: "user".into(),
        target_id: OWNER.into(),
        reason: String::new(),
        metadata_json: serde_json::json!({}),
        created_at: qid_core::util::now_seconds(),
        previous_hash: None,
        event_hash: None,
    }
}

/// Subject secret bytes backing person-token `sub` derivation in tests.
/// Kept at 32 bytes (the loader minimum) and shared by every fixture
/// that exercises issuance, so the expected `sub` is reproducible.
const SUBJECT_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

async fn fixture() -> ConsentFixture {
    build_fixture(true).await
}

async fn fixture_without_secret() -> ConsentFixture {
    build_fixture(false).await
}

async fn build_fixture(with_secret: bool) -> ConsentFixture {
    let signer: Arc<dyn qid_core::jwt::Signer> = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-tests",
    ));
    build_fixture_with_signer(with_secret, signer, serde_json::json!({"keys": []})).await
}

/// Issuing fixture whose Person Server signer is ES256 with the matching
/// public JWKS advertised, so the routed end-to-end test can verify the
/// issued person token externally against `/.well-known/jwks.json` only.
async fn es256_issuing_fixture() -> ConsentFixture {
    let generated = qid_crypto::jwk::generate_es256("test-ps-es256").expect("ps signing key");
    let signer: Arc<dyn qid_core::jwt::Signer> = Arc::new(
        qid_crypto::LocalSigner::from_ec_pem("test-ps-es256", generated.private_pem.as_bytes())
            .expect("ps signer"),
    );
    let jwks =
        serde_json::json!({"keys": [serde_json::to_value(&generated.public_jwk).expect("ps jwk")]});
    build_fixture_with_signer(true, signer, jwks).await
}

async fn build_fixture_with_signer(
    with_secret: bool,
    signer: Arc<dyn qid_core::jwt::Signer>,
    jwks: serde_json::Value,
) -> ConsentFixture {
    let mut config = qid_core::test_helpers::test_config();
    config.realms[0].id = REALM.to_string();
    config.realms[0].protocols.aauth.person_server_issuer = Some(ISSUER.to_string());
    config.realms[0].sessions.browser.cookie_name = COOKIE_NAME.to_string();

    let dir = TestDirectory::new();
    if with_secret {
        let secret_path = dir.0.join("ps-subject.bin");
        std::fs::write(&secret_path, SUBJECT_SECRET).expect("subject secret");
        config.realms[0].protocols.aauth.subject_secret_file =
            Some(secret_path.to_string_lossy().into_owned());
    }
    let repo = dir.repository().await;
    repo.create_realm(
        &"tenant".into(),
        &REALM.into(),
        "https://id.example.com",
        None,
    )
    .await
    .expect("realm");
    for user in [OWNER, OTHER] {
        repo.create_user(&User {
            id: user.into(),
            realm_id: REALM.into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("user");
    }
    let now = qid_core::util::now_seconds();
    for (id, user) in [(OWNER_SESSION, OWNER), (OTHER_SESSION, OTHER)] {
        repo.create_session(&Session {
            id: id.into(),
            realm_id: REALM.into(),
            user_id: user.into(),
            auth_time: now,
            acr: None,
            amr: vec!["pwd".into()],
            idle_expires_at: now + 3600,
            absolute_expires_at: now + 3600,
            revoked: false,
            created_at: now,
            cnf: None,
        })
        .await
        .expect("session");
    }
    let (public_jwk, private_pem) = ed_keys();
    repo.put_aauth_agent_enrollment(
        &qid_core::aauth::AgentEnrollment {
            realm_id: REALM.into(),
            person_server_issuer: ISSUER.into(),
            agent_id: AGENT.into(),
            user_id: OWNER.into(),
            public_key_jwk: public_jwk.clone(),
            created_at_epoch_seconds: now - 3600,
            expires_at_epoch_seconds: now + 3600,
            revoked_at_epoch_seconds: None,
        },
        &enrollment_audit("enroll"),
    )
    .await
    .expect("enroll");
    let repo = Arc::new(repo);
    let state =
        Arc::new(SharedState::new(config, Arc::clone(&repo), signer, jwks).expect("shared state"));
    let app = routes::<SqlRepository>().with_state(Arc::clone(&state));
    ConsentFixture {
        state,
        app,
        public_jwk,
        private_pem,
        dir,
    }
}

async fn enroll_second_agent(fixture: &ConsentFixture) -> (serde_json::Value, String) {
    let (public_jwk, private_pem) = ed_keys();
    let now = qid_core::util::now_seconds();
    fixture
        .state
        .repo
        .put_aauth_agent_enrollment(
            &qid_core::aauth::AgentEnrollment {
                realm_id: REALM.into(),
                person_server_issuer: ISSUER.into(),
                agent_id: AGENT_TWO.into(),
                user_id: OWNER.into(),
                public_key_jwk: public_jwk.clone(),
                created_at_epoch_seconds: now - 3600,
                expires_at_epoch_seconds: now + 3600,
                revoked_at_epoch_seconds: None,
            },
            &enrollment_audit("enroll-two"),
        )
        .await
        .expect("enroll second agent");
    (public_jwk, private_pem)
}

fn signed_headers(
    method: &str,
    path: &str,
    public_jwk: &serde_json::Value,
    private_pem: &str,
    created: u64,
    label: &str,
) -> HeaderMap {
    let signed = signed_request(
        method,
        "ps.example.com",
        path,
        public_jwk,
        |base| ed_sign(private_pem, base),
        label,
        &components(),
        created,
        Some("EdDSA"),
    );
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("ps.example.com"));
    headers.insert(
        "signature-key",
        signed.signature_key.parse().expect("signature-key"),
    );
    headers.insert(
        "signature-input",
        signed.signature_input.parse().expect("signature-input"),
    );
    headers.insert("signature", signed.signature.parse().expect("signature"));
    headers
}

fn signed_post_headers(
    public_jwk: &serde_json::Value,
    private_pem: &str,
    created: u64,
    label: &str,
    body: &serde_json::Value,
) -> HeaderMap {
    let body_bytes = serde_json::to_vec(body).expect("json body");
    let digest = content_digest_value(&body_bytes);
    let key = hwk(public_jwk);
    let comps = post_components();
    let signature_input = input(label, &comps, created, Some("EdDSA"));
    let params_text = signature_input[signature_input.find('(').unwrap()..].to_owned();
    let base = hand_base(
        "POST",
        "ps.example.com",
        PERSON_TOKEN_PATH,
        &key,
        &digest,
        &params_text,
        &comps,
    );
    let signature = sig(label, &ed_sign(private_pem, &base));
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("ps.example.com"));
    headers.insert("signature-key", key.parse().expect("signature-key"));
    headers.insert(
        "signature-input",
        signature_input.parse().expect("signature-input"),
    );
    headers.insert("signature", signature.parse().expect("signature"));
    headers.insert("content-digest", digest.parse().expect("content-digest"));
    headers
}

fn with_session(mut headers: HeaderMap, session_id: &str) -> HeaderMap {
    headers.insert(
        "cookie",
        format!("{COOKIE_NAME}={session_id}")
            .parse()
            .expect("cookie"),
    );
    headers
}

async fn send(
    app: axum::Router,
    method: Method,
    uri: &str,
    headers: HeaderMap,
    body: Option<serde_json::Value>,
) -> (StatusCode, HeaderMap, serde_json::Value) {
    let bytes = body.map_or_else(Vec::new, |json| {
        serde_json::to_vec(&json).expect("json body")
    });
    send_raw(app, method, uri, headers, bytes).await
}

async fn send_raw(
    app: axum::Router,
    method: Method,
    uri: &str,
    headers: HeaderMap,
    bytes: Vec<u8>,
) -> (StatusCode, HeaderMap, serde_json::Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    let request = builder.body(Body::from(bytes)).expect("request");
    let response = app.oneshot(request).await.expect("response");
    let status = response.status();
    let response_headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("json response")
    };
    (status, response_headers, json)
}

fn requirement_code(headers: &HeaderMap) -> String {
    let value = headers
        .get("aauth-requirement")
        .expect("aauth-requirement")
        .to_str()
        .expect("ascii");
    let start = value.find("code=\"").expect("code param") + 6;
    let rest = &value[start..];
    let end = rest.find('"').expect("code end");
    rest[..end].to_owned()
}

fn pending_location_id(headers: &HeaderMap) -> String {
    headers
        .get("location")
        .expect("location")
        .to_str()
        .expect("ascii")
        .strip_prefix("/person-token/pending/")
        .expect("pending location")
        .to_owned()
}

async fn open_interaction(
    fixture: &ConsentFixture,
    created: u64,
    label: &str,
    body: serde_json::Value,
) -> (String, String) {
    let headers = signed_post_headers(
        &fixture.public_jwk,
        &fixture.private_pem,
        created,
        label,
        &body,
    );
    let (status, headers, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        headers,
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{json}");
    assert_eq!(
        headers
            .get("cache-control")
            .expect("cache")
            .to_str()
            .expect("ascii"),
        "no-store"
    );
    assert_eq!(
        headers
            .get("retry-after")
            .expect("retry")
            .to_str()
            .expect("ascii"),
        "5"
    );
    (pending_location_id(&headers), requirement_code(&headers))
}

fn realm_id() -> qid_core::tenant::RealmId {
    qid_core::tenant::RealmId::from(REALM)
}

/// Approve the interaction behind `code` as the bound owner session.
async fn approve_code(fixture: &ConsentFixture, code: &str) -> serde_json::Value {
    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host, OWNER_SESSION),
        Some(serde_json::json!({ "code": code, "decision": "approve" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["status"], "approved");
    json
}

/// Check a person-token issuance response end to end: `200` JSON shape,
/// `no-store`, exact JWT claim set, directed `sub`, bound `cnf.jwk`,
/// the 1h/enrollment/grant expiry bound, and a valid test-signer
/// signature. The HS256 fixture signer verifies directly.
fn assert_person_token(
    fixture: &ConsentFixture,
    json: &serde_json::Value,
    grant: &qid_core::aauth::PersonTokenConsentGrant,
    enrollment_expires_at: u64,
) {
    let token = json
        .get("person_token")
        .and_then(|value| value.as_str())
        .expect("person_token");
    let expires_in = json
        .get("expires_in")
        .and_then(|value| value.as_u64())
        .expect("expires_in");
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "compact JWT");
    let header = qid_core::jwt::decode_jwt_json_part(parts[0]).expect("header JSON");
    assert_eq!(
        header.get("typ").and_then(|value| value.as_str()),
        Some("aa-person+jwt")
    );
    let alg = header
        .get("alg")
        .and_then(|value| value.as_str())
        .expect("alg");
    assert_ne!(alg, "none");
    let payload = qid_core::jwt::decode_jwt_json_part(parts[1]).expect("payload JSON");
    let object = payload.as_object().expect("payload object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["aud", "cnf", "dwk", "exp", "iat", "iss", "jti", "sub"],
        "no scope/account or extra authority claims, got {payload}"
    );
    assert_eq!(
        payload.get("iss").and_then(|value| value.as_str()),
        Some(ISSUER)
    );
    assert_eq!(
        payload.get("dwk").and_then(|value| value.as_str()),
        Some("aauth-person.json")
    );
    assert_eq!(
        payload.get("aud").and_then(|value| value.as_str()),
        Some(RESOURCE)
    );
    let expected_sub =
        qid_core::aauth::pairwise_subject_for_issuer(SUBJECT_SECRET, ISSUER, OWNER, RESOURCE)
            .expect("directed sub");
    assert_eq!(
        payload.get("sub").and_then(|value| value.as_str()),
        Some(expected_sub.as_str())
    );
    assert_eq!(
        payload.get("cnf"),
        Some(&serde_json::json!({ "jwk": fixture.public_jwk }))
    );
    assert!(
        payload["cnf"]["jwk"]
            .as_object()
            .is_some_and(|jwk| !jwk.contains_key("d")),
        "no private JWK member, got {}",
        payload["cnf"]
    );
    assert!(
        payload
            .get("jti")
            .and_then(|value| value.as_str())
            .is_some()
    );
    let iat = payload
        .get("iat")
        .and_then(|value| value.as_u64())
        .expect("iat");
    let exp = payload
        .get("exp")
        .and_then(|value| value.as_u64())
        .expect("exp");
    assert!(exp <= iat + 3600, "token lives at most one hour");
    assert_eq!(
        exp,
        iat.saturating_add(3600)
            .min(enrollment_expires_at)
            .min(grant.expires_at),
        "token never outlives the enrollment or the grant"
    );
    assert_eq!(expires_in, exp - iat);
    let decoded = fixture
        .state
        .signer
        .decode_signature_only(token)
        .expect("test signer verifies the token");
    assert_eq!(decoded.claims.sub.as_deref(), Some(expected_sub.as_str()));
    assert_eq!(decoded.claims.iss.as_deref(), Some(ISSUER));
}

/// Re-enroll the fixture agent key with a new expiry (same agent, user
/// and JWK), so issuance bounds can be probed without touching the
/// already-recorded grant.
async fn reenroll_with_expiry(fixture: &ConsentFixture, expires_at: u64) {
    let stored = fixture
        .state
        .repo
        .aauth_agent_enrollment_by_thumbprint(
            &realm_id(),
            ISSUER,
            &qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint"),
        )
        .await
        .expect("enrollment lookup")
        .expect("enrollment");
    fixture
        .state
        .repo
        .put_aauth_agent_enrollment(
            &qid_core::aauth::AgentEnrollment {
                expires_at_epoch_seconds: expires_at,
                ..stored
            },
            &enrollment_audit(&format!("reenroll-{expires_at}")),
        )
        .await
        .expect("re-enroll");
}

/// Open an interaction, approve it, and return the recorded grant.
async fn approve_fixture_grant(
    fixture: &ConsentFixture,
    now: u64,
    label: &str,
) -> qid_core::aauth::PersonTokenConsentGrant {
    let (_, code) = open_interaction(
        fixture,
        now,
        label,
        serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        }),
    )
    .await;
    approve_code(fixture, &code).await;
    let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
    // Read the clock after approval: `now` predates the round trip, and on a
    // loaded runner `now + 1` can be earlier than the grant's `granted_at`.
    let at = qid_core::util::now_seconds();
    fixture
        .state
        .repo
        .aauth_person_token_consent_grant(
            &realm_id(),
            ISSUER,
            AGENT,
            &thumbprint,
            OWNER,
            RESOURCE,
            at,
        )
        .await
        .expect("grant lookup")
        .expect("active grant")
}

/// Signed active-grant `POST /person-token`. The caller supplies
/// `created`: it must differ from the interaction-opening request's
/// `created` (the signature label itself is not part of the signed
/// base, so the same body and `created` would replay).
async fn post_with_grant(
    fixture: &ConsentFixture,
    created: u64,
    label: &str,
) -> (StatusCode, HeaderMap, serde_json::Value) {
    let body = serde_json::json!({
        "resource": RESOURCE,
        "capabilities": ["interaction"],
    });
    send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            created,
            label,
            &body,
        ),
        Some(body),
    )
    .await
}

mod consent;
mod interaction;
mod issuance;
mod validation;
