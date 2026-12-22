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
const COOKIE_NAME: &str = "qid-pt-session";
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
            now + 1,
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

#[tokio::test]
async fn signed_post_without_grant_opens_interaction() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let (id, code) = open_interaction(
        &fixture,
        now,
        "open",
        serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
            "justification": "demo",
        }),
    )
    .await;
    let stored = fixture
        .state
        .repo
        .aauth_person_token_interaction_by_id(&realm_id(), ISSUER, &id)
        .await
        .expect("lookup")
        .expect("stored interaction");
    assert_eq!(stored.agent_id, AGENT);
    assert_eq!(stored.user_id, OWNER);
    assert_eq!(stored.resource, RESOURCE);
    // The stored hash must never equal the raw code in either form.
    assert_ne!(stored.code_hash, code);
    assert_ne!(stored.code_hash, code.replace('-', ""));
    assert_eq!(stored.expires_at - stored.created_at, 600);
    fixture.close().await;
}

#[tokio::test]
async fn failed_body_digest_is_rejected_without_replay_or_grant() {
    // A wrong body with valid headers must fail the digest check before
    // recording the replay entry or creating any grant, so the genuine
    // request with the same headers still verifies once and only its
    // immediate repeat is rejected as a replay.
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let body = serde_json::json!({
        "resource": RESOURCE,
        "capabilities": ["interaction"],
    });
    let body_bytes = serde_json::to_vec(&body).expect("json body");
    let headers = signed_post_headers(
        &fixture.public_jwk,
        &fixture.private_pem,
        now,
        "digest-defer",
        &body,
    );
    let wrong = serde_json::json!({
        "resource": "https://evil.example.com",
        "capabilities": ["interaction"],
    });
    let wrong_bytes = serde_json::to_vec(&wrong).expect("json body");
    let (status, response_headers, json) = send_raw(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        headers.clone(),
        wrong_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    assert_eq!(json["error"], "invalid_signature");
    assert!(response_headers.get("location").is_none());
    assert!(response_headers.get("aauth-requirement").is_none());
    // No grant was created for either resource.
    let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
    for resource in [RESOURCE, "https://evil.example.com"] {
        let grant = fixture
            .state
            .repo
            .aauth_person_token_consent_grant(
                &realm_id(),
                ISSUER,
                AGENT,
                &thumbprint,
                OWNER,
                resource,
                now + 1,
            )
            .await
            .expect("grant lookup");
        assert!(grant.is_none(), "{resource}");
    }
    // Genuine body with the same captured headers is accepted (a pending
    // interaction is opened) because the failed attempt consumed nothing.
    let (status, _, json) = send_raw(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        headers.clone(),
        body_bytes.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{json}");
    // Immediate repeat of the genuine request replays.
    let (status, _, json) = send_raw(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        headers,
        body_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    assert_eq!(json["error"], "invalid_signature");
    fixture.close().await;
}

#[tokio::test]
async fn interaction_lookup_needs_session_and_binding() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let (_, code) = open_interaction(
        &fixture,
        now,
        "open",
        serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        }),
    )
    .await;
    let uri = format!("{PERSON_TOKEN_INTERACTION_PATH}?code={code}");
    // Unknown host never reaches the session check.
    let bare = HeaderMap::new();
    let (status, _, json) = send(fixture.app.clone(), Method::GET, &uri, bare, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{json}");

    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };
    let (status, _, json) = send(fixture.app.clone(), Method::GET, &uri, host.clone(), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");

    // Wrong user.
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        &uri,
        with_session(host.clone(), OTHER_SESSION),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::GONE, "{json}");
    assert_eq!(json["error"], "invalid_code");

    // Bound session, with separator/case folding.
    let folded = code.replace('-', " ").to_lowercase();
    let folded_uri = format!(
        "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
        folded.replace(' ', "%20")
    );
    let (status, headers, json) = send(
        fixture.app.clone(),
        Method::GET,
        &folded_uri,
        with_session(host, OWNER_SESSION),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["status"], "pending");
    assert_eq!(json["agent_id"], AGENT);
    assert_eq!(json["resource"], RESOURCE);
    assert!(
        json.get("interaction_id")
            .and_then(|v| v.as_str())
            .is_some()
    );
    assert!(json.get("code_hash").is_none());
    assert_eq!(
        headers
            .get("cache-control")
            .expect("cache")
            .to_str()
            .expect("ascii"),
        "no-store"
    );
    fixture.close().await;
}

#[tokio::test]
async fn interaction_states_report_outcomes_and_terminal_codes_reject_reuse() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };

    let (id, code) = open_interaction(
        &fixture,
        now,
        "open",
        serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        }),
    )
    .await;
    let (other_jwk, other_private) = enroll_second_agent(&fixture).await;
    // A foreign agent cannot observe the pending interaction.
    let poll = format!("/person-token/pending/{id}");
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        &poll,
        signed_headers("GET", &poll, &other_jwk, &other_private, now + 1, "poll"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
    // A mismatched session cannot decide.
    let (status, _, _) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host.clone(), OTHER_SESSION),
        Some(serde_json::json!({"code": code, "decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Deny as the bound user.
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host.clone(), OWNER_SESSION),
        Some(serde_json::json!({"code": code, "decision": "deny"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["status"], "denied");

    // The bound agent observes the denial.
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        &poll,
        signed_headers(
            "GET",
            &poll,
            &fixture.public_jwk,
            &fixture.private_pem,
            now + 1,
            "poll",
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
    assert_eq!(json["error"], "denied");
    assert_eq!(json["status"], "denied");

    // An expired interaction is reported as expired on lookup...
    let (grouped, normalized) = generate_interaction_code();
    let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
    fixture
        .state
        .repo
        .put_aauth_person_token_interaction(&qid_core::aauth::PersonTokenInteraction {
            id: ulid::Ulid::new().to_string(),
            code_hash: interaction_code_hash(&normalized),
            realm_id: REALM.into(),
            person_server_issuer: ISSUER.into(),
            agent_id: AGENT.into(),
            agent_key_thumbprint: thumbprint,
            user_id: OWNER.into(),
            resource: "https://expired.example.com".into(),
            status: qid_core::aauth::PersonTokenInteractionStatus::Pending,
            created_at: now - 700,
            expires_at: now - 100,
            decided_at: None,
        })
        .await
        .expect("store expired interaction");
    let uri = format!(
        "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
        grouped.replace('-', "%2D")
    );
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        &uri,
        with_session(host.clone(), OWNER_SESSION),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{json}");
    assert_eq!(json["error"], "expired");

    // ...and terminal codes cannot be decided again.
    for (name, code, expected_status, expected_error) in [
        ("denied", code.as_str(), StatusCode::GONE, "invalid_code"),
        (
            "expired",
            grouped.as_str(),
            StatusCode::CONFLICT,
            "interaction_unavailable",
        ),
    ] {
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_INTERACTION_PATH,
            with_session(host.clone(), OWNER_SESSION),
            Some(serde_json::json!({"code": code, "decision": "approve"})),
        )
        .await;
        assert_eq!(status, expected_status, "{name}: {json}");
        assert_eq!(json["error"], expected_error, "{name}");
    }
    fixture.close().await;
}

#[tokio::test]
async fn approve_flow_grants_consent_and_issues_person_token() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let (id, code) = open_interaction(
        &fixture,
        now,
        "open",
        serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction", "token"],
        }),
    )
    .await;
    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host.clone(), OWNER_SESSION),
        Some(serde_json::json!({"code": code, "decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["status"], "approved");
    assert!(
        json.get("grant_expires_at")
            .and_then(|v| v.as_u64())
            .is_some()
    );

    let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
    let grant = fixture
        .state
        .repo
        .aauth_person_token_consent_grant(
            &realm_id(),
            ISSUER,
            AGENT,
            &thumbprint,
            OWNER,
            RESOURCE,
            now + 2,
        )
        .await
        .expect("grant lookup")
        .expect("active grant");
    assert!(grant.is_active_at(now + 2));

    // The agent poll observes approval without any token.
    let poll = format!("/person-token/pending/{id}");
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        &poll,
        signed_headers(
            "GET",
            &poll,
            &fixture.public_jwk,
            &fixture.private_pem,
            now + 3,
            "poll",
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["status"], "approved");
    assert!(json.get("token").is_none());

    // The owner's own grants list the consent.
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        PERSON_TOKEN_CONSENTS_PATH,
        with_session(host.clone(), OWNER_SESSION),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let consents = json["consents"].as_array().expect("consents");
    assert_eq!(consents.len(), 1);
    assert_eq!(consents[0]["agent_id"], AGENT);
    assert_eq!(consents[0]["active"], true);

    // With an active grant the agent is issued a person token, not a new
    // interaction.
    let again_body = serde_json::json!({
        "resource": RESOURCE,
        "capabilities": ["interaction"],
    });
    let (status, headers, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            now + 4,
            "again",
            &again_body,
        ),
        Some(again_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(
        headers
            .get("cache-control")
            .expect("cache")
            .to_str()
            .expect("ascii"),
        "no-store"
    );
    assert_person_token(
        &fixture,
        &json,
        &grant,
        fixture
            .state
            .repo
            .aauth_agent_enrollment_by_thumbprint(&realm_id(), ISSUER, &thumbprint)
            .await
            .expect("enrollment lookup")
            .expect("enrollment")
            .expires_at_epoch_seconds,
    );

    // Reusing the code is gone.
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host, OWNER_SESSION),
        Some(serde_json::json!({"code": code, "decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::GONE, "{json}");
    fixture.close().await;
}

#[tokio::test]
async fn post_validates_body_host_and_signature() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let sign = |label: &str, created: u64, body: serde_json::Value| {
        let headers = signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            created,
            label,
            &body,
        );
        send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            Some(body),
        )
    };

    // Unknown host.
    let mut foreign = signed_headers(
        "POST",
        PERSON_TOKEN_PATH,
        &fixture.public_jwk,
        &fixture.private_pem,
        now,
        "foreign",
    );
    foreign.insert("host", HeaderValue::from_static("other.example.com"));
    let (status, _, _) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        foreign,
        Some(serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"]})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Unsigned.
    let mut bare = HeaderMap::new();
    bare.insert("host", HeaderValue::from_static("ps.example.com"));
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        bare,
        Some(serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"]})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");

    // Missing capabilities and capabilities without interaction.
    for (index, (label, body)) in [
        ("no-caps", serde_json::json!({"resource": RESOURCE})),
        (
            "other-caps",
            serde_json::json!({"resource": RESOURCE, "capabilities": ["token"]}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        // Distinct `created` values: identical signatures would replay.
        let (status, _, json) = sign(label, now + 10 + index as u64, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        assert_eq!(json["error"], "user_unreachable");
    }

    // Invalid resource and malformed bodies.
    for (index, (label, body)) in [
            ("bad-origin", serde_json::json!({"resource": "not-an-origin", "capabilities": ["interaction"]})),
            ("http-origin", serde_json::json!({"resource": "http://api.example.com", "capabilities": ["interaction"]})),
            ("unknown-field", serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"], "extra": 1})),
            ("subagent", serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"], "subagent_token": "x"})),
            ("bad-caps", serde_json::json!({"resource": RESOURCE, "capabilities": "interaction"})),
        ]
        .into_iter()
        .enumerate()
        {
            let (status, _, json) = sign(label, now + 20 + index as u64, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
            assert_eq!(json["error"], "invalid_request");
        }

    // Bad decision shape and unknown code on the decision endpoint.
    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host.clone(), OWNER_SESSION),
        Some(serde_json::json!({"code": "XXXX-XXXX-XXXX-XXXX", "decision": "maybe"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host, OWNER_SESSION),
        Some(serde_json::json!({"code": "XXXX-XXXX-XXXX-XXXX", "decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::GONE, "{json}");
    assert_eq!(json["error"], "invalid_code");
    fixture.close().await;
}

#[tokio::test]
async fn revoke_own_consent_then_agent_gets_new_interaction() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let (_, code) = open_interaction(
        &fixture,
        now,
        "open",
        serde_json::json!({
            "resource": RESOURCE,
            "capabilities": ["interaction"],
        }),
    )
    .await;
    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };
    let (status, _, _) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_INTERACTION_PATH,
        with_session(host.clone(), OWNER_SESSION),
        Some(serde_json::json!({"code": code, "decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let thumbprint = qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("thumbprint");
    let revoke = serde_json::json!({
        "agent_id": AGENT,
        "agent_key_thumbprint": thumbprint,
        "resource": RESOURCE,
    });
    // Unknown grant.
    let (status, _, _) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_CONSENT_REVOKE_PATH,
        with_session(host.clone(), OTHER_SESSION),
        Some(serde_json::json!({
            "agent_id": AGENT,
            "agent_key_thumbprint": thumbprint,
            "resource": RESOURCE,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_CONSENT_REVOKE_PATH,
        with_session(host.clone(), OWNER_SESSION),
        Some(revoke),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["revoked"], true);

    // The revoked grant no longer blocks the agent: a new interaction opens.
    let reopen_body = serde_json::json!({
        "resource": RESOURCE,
        "capabilities": ["interaction"],
    });
    let (status, headers, _) = send(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        signed_post_headers(
            &fixture.public_jwk,
            &fixture.private_pem,
            now + 5,
            "reopen",
            &reopen_body,
        ),
        Some(reopen_body),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert!(headers.get("aauth-requirement").is_some());
    fixture.close().await;
}

#[tokio::test]
async fn digest_header_must_be_present_and_covered() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let body = serde_json::json!({
        "resource": RESOURCE,
        "capabilities": ["interaction"],
    });
    let digest = content_digest_value(&serde_json::to_vec(&body).expect("json body"));
    // A four-component POST signature without a digest header, and a
    // digest header the signature does not cover, both fail before the
    // body is parsed or stored.
    for (label, add_digest, expected) in [
        ("no-digest", false, "invalid_request"),
        ("uncovered-digest", true, "invalid_input"),
    ] {
        let created = if add_digest { now } else { now + 1 };
        let mut headers = signed_headers(
            "POST",
            PERSON_TOKEN_PATH,
            &fixture.public_jwk,
            &fixture.private_pem,
            created,
            label,
        );
        if add_digest {
            headers.insert("content-digest", digest.parse().expect("content-digest"));
        }
        let (status, _, json) = send(
            fixture.app.clone(),
            Method::POST,
            PERSON_TOKEN_PATH,
            headers,
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{label}: {json}");
        assert_eq!(json["error"], expected, "{label}");
    }
    fixture.close().await;
}

#[tokio::test]
async fn duplicate_body_members_stay_rejected() {
    let fixture = fixture().await;
    let now = qid_core::util::now_seconds();
    let raw = format!(
            "{{\"resource\":\"{RESOURCE}\",\"resource\":\"https://evil.example.com\",\"capabilities\":[\"interaction\"]}}"
        )
        .into_bytes();
    let digest = content_digest_value(&raw);
    let key = hwk(&fixture.public_jwk);
    let comps = post_components();
    let signature_input = input("dup", &comps, now, Some("EdDSA"));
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
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("ps.example.com"));
    headers.insert("signature-key", key.parse().expect("signature-key"));
    headers.insert(
        "signature-input",
        signature_input.parse().expect("signature-input"),
    );
    headers.insert(
        "signature",
        sig("dup", &ed_sign(&fixture.private_pem, &base))
            .parse()
            .expect("signature"),
    );
    headers.insert("content-digest", digest.parse().expect("content-digest"));
    let (status, _, json) = send_raw(
        fixture.app.clone(),
        Method::POST,
        PERSON_TOKEN_PATH,
        headers,
        raw,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "invalid_request");
    fixture.close().await;
}

#[tokio::test]
async fn active_grant_issuance_is_bounded_by_enrollment_and_grant_expiry() {
    // Shorten the enrollment below the grant, then extend it past the
    // grant: the token must stop at whichever bound is nearer.
    for (label, shorten) in [("enrollment", true), ("grant", false)] {
        let fixture = fixture().await;
        let now = qid_core::util::now_seconds();
        let grant = approve_fixture_grant(&fixture, now, label).await;
        let bound = if shorten {
            let short = qid_core::util::now_seconds() + 900;
            assert!(
                short < grant.expires_at,
                "fixture must allow the enrollment bound"
            );
            short
        } else {
            let long = qid_core::util::now_seconds() + 7200;
            assert!(
                grant.expires_at < long,
                "fixture must allow the grant bound"
            );
            long
        };
        reenroll_with_expiry(&fixture, bound).await;
        let (status, headers, json) = post_with_grant(&fixture, now + 5, "issue").await;
        assert_eq!(status, StatusCode::OK, "{label}: {json}");
        assert_eq!(
            headers
                .get("cache-control")
                .expect("cache")
                .to_str()
                .expect("ascii"),
            "no-store"
        );
        assert_person_token(&fixture, &json, &grant, bound);
        fixture.close().await;
    }
}

#[tokio::test]
async fn issuance_without_subject_secret_is_unsupported_and_hidden() {
    let fixture = fixture_without_secret().await;
    let now = qid_core::util::now_seconds();
    let grant = approve_fixture_grant(&fixture, now, "no-secret").await;
    assert!(grant.is_active_at(now + 1));
    // Discovery omits the endpoint when no subject secret is configured.
    let host = {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("ps.example.com"));
        headers
    };
    let (status, _, json) = send(
        fixture.app.clone(),
        Method::GET,
        PERSON_SERVER_METADATA_PATH,
        host.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["issuer"], ISSUER);
    assert_eq!(
        json["jwks_uri"],
        format!("{ISSUER}{PERSON_SERVER_JWKS_PATH}")
    );
    assert!(
        json.get("person_token_endpoint").is_none(),
        "endpoint must stay hidden without a subject secret, got {json}"
    );
    // The active grant then fails closed instead of issuing.
    let (status, _, json) = post_with_grant(&fixture, now + 5, "issue").await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{json}");
    assert_eq!(json["error"], "unsupported");
    assert!(json.get("person_token").is_none());
    fixture.close().await;
}

#[tokio::test]
async fn end_to_end_token_verifies_externally_against_advertised_jwks() {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation};

    // ES256 issuing fixture: the resource side sees only the advertised
    // JWKS, never the signer itself.
    let fixture = es256_issuing_fixture().await;
    let now = qid_core::util::now_seconds();
    // Open and approve a consent interaction, then issue through the
    // active grant.
    approve_fixture_grant(&fixture, now, "open").await;
    let mut host = HeaderMap::new();
    host.insert("host", HeaderValue::from_static("ps.example.com"));
    let (status, _, metadata) = send(
        fixture.app.clone(),
        Method::GET,
        PERSON_SERVER_METADATA_PATH,
        host.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{metadata}");
    assert_eq!(
        metadata["person_token_endpoint"],
        format!("{ISSUER}{PERSON_TOKEN_PATH}")
    );
    let (status, headers, json) = post_with_grant(&fixture, now + 4, "again").await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(
        headers
            .get("cache-control")
            .expect("cache")
            .to_str()
            .expect("ascii"),
        "no-store"
    );
    let token = json["person_token"].as_str().expect("person_token");
    let expires_in = json["expires_in"].as_u64().expect("expires_in");

    // External resource-side verification uses only the advertised JWKS
    // fetched through the router on the Person Server host.
    let (status, _, advertised_jwks) = send(
        fixture.app.clone(),
        Method::GET,
        PERSON_SERVER_JWKS_PATH,
        host,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{advertised_jwks}");
    let keys = advertised_jwks["keys"].as_array().expect("jwks keys");
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "compact JWT");
    let header = qid_core::jwt::decode_jwt_json_part(parts[0]).expect("header JSON");
    assert_eq!(header["typ"].as_str(), Some("aa-person+jwt"));
    assert_eq!(header["alg"].as_str(), Some("ES256"));
    let kid = header["kid"].as_str().expect("kid");
    let signing_key = keys
        .iter()
        .find(|key| key["kid"].as_str() == Some(kid))
        .expect("advertised signing key");
    let decoding = DecodingKey::from_ec_components(
        signing_key["x"].as_str().expect("x"),
        signing_key["y"].as_str().expect("y"),
    )
    .expect("advertised EC key");
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_audience(&[RESOURCE]);
    validation.set_issuer(&[ISSUER]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    let verified = jsonwebtoken::decode::<serde_json::Value>(token, &decoding, &validation)
        .expect("external signature verification");
    let claims = verified.claims.as_object().expect("claims object");
    assert_eq!(claims["iss"].as_str(), Some(ISSUER));
    assert_eq!(claims["aud"].as_str(), Some(RESOURCE));
    assert_eq!(claims["dwk"].as_str(), Some("aauth-person.json"));
    let expected_sub =
        qid_core::aauth::pairwise_subject_for_issuer(SUBJECT_SECRET, ISSUER, OWNER, RESOURCE)
            .expect("directed sub");
    assert_eq!(claims["sub"].as_str(), Some(expected_sub.as_str()));
    let enrolled_thumbprint =
        qid_core::aauth::jwk_thumbprint(&fixture.public_jwk).expect("enrolled thumbprint");
    assert_eq!(
        qid_core::aauth::jwk_thumbprint(&claims["cnf"]["jwk"]),
        Some(enrolled_thumbprint)
    );
    let iat = claims["iat"].as_u64().expect("iat");
    let exp = claims["exp"].as_u64().expect("exp");
    assert!(exp > now, "token must not already be expired");
    assert!(exp <= iat + 3600, "token lives at most one hour");
    assert_eq!(expires_in, exp - iat);

    // Negatives: a tampered signature fails, and the token does not
    // validate for a different resource audience.
    let mut tampered = token.to_owned();
    let last = tampered.pop().expect("signature");
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    assert!(
        jsonwebtoken::decode::<serde_json::Value>(&tampered, &decoding, &validation).is_err(),
        "tampered signature must not verify"
    );
    let mut wrong_audience = Validation::new(Algorithm::ES256);
    wrong_audience.set_audience(&["https://other.example.com"]);
    wrong_audience.set_issuer(&[ISSUER]);
    assert!(
        jsonwebtoken::decode::<serde_json::Value>(token, &decoding, &wrong_audience).is_err(),
        "wrong audience must not validate"
    );
    fixture.close().await;
}
