//! `direct_post` verifier-response tests: success, envelope shape,
//! session single-use, selective claims without leakage, and
//! signature/status failures.

#![cfg(test)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{
    jwt::{Audience, JwtClaims, Signer},
    models::{User, VcCredentialStatusRecord},
    state::SharedState,
    test_helpers, util,
};
use qid_crypto::{Jwk, LocalSigner, jwk::generate_es256};
use qid_oauth::endpoints::{TokenIssueClaims, issue_access_token};
use qid_storage::{SqlRepository, prelude::*};
use qid_vc::peek_oid4vp_session;
use rand::RngCore;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::OnceCell;
use tower::ServiceExt;

const REQUEST_AUDIENCE: &str = "api://qid/vc-verifier-request";
const REQUEST_URI_BASE: &str = "https://id.example.com/vc/v1/verifier/request";
const CLIENT_ID: &str = "x509_san_dns:verifier.example.com";
const RESPONSE_URI: &str = "https://verifier.example.com/direct_post";
const VCT: &str = "https://id.example.com/vc/v1/types/qid_identity/v1";
const ISSUER: &str = "https://id.example.com/realms/issuer";
const FORM: &str = "application/x-www-form-urlencoded";
const QUERY_ID: &str = "qid_identity";

struct TestDb {
    repo: SqlRepository,
    dir: tempfile::TempDir,
}

impl TestDb {
    async fn new() -> Self {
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
        self.repo.close().await;
        self.dir.close().unwrap();
    }
}

fn test_x5c() -> Vec<String> {
    vec![
        "MIIBszCCAVqgAwIBAgIUIm/owUhxriBTeLA3+V8nLArFH+wwCgYIKoZIzj0EAwIwHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wHhcNMjYxMjExMTczMTAwWhcNMzYxMjA4MTczMTAwWjAfMR0wGwYDVQQDDBR2ZXJpZmllci5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDC+R69CwsSeYyysG+AZx9WZsLUlOHirGt5Rn+sLk/Wfl5NH4AT9eA7inc0g8pcT1qEfIhCgFSNi5TDwWK5kp16jdDByMB0GA1UdDgQWBBTCJzMzmDyquUtIEZ/vPZACBEq+uTAfBgNVHSMEGDAWgBTCJzMzmDyquUtIEZ/vPZACBEq+uTAPBgNVHRMBAf8EBTADAQH/MB8GA1UdEQQYMBaCFHZlcmlmaWVyLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0cAMEQCIFrKqV+HCsl6A5RG4fLGQT8OmwW893AXBceg0+aySPpyAiAGO9R92XXLi+dBa07lRMQ0XaS7mlMsFe8FEoMeG0TIwA==".to_string(),
        "MIIBdDCCASagAwIBAgIUSvX7Tf61YFx62hN25n+6nd2jN5YwBQYDK2VwMB8xHTAbBgNVBAMMFHZlcmlmaWVyLmV4YW1wbGUuY29tMB4XDTI2MTIxMTE3MzEwMVoXDTM2MTIwODE3MzEwMVowHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wKjAFBgMrZXADIQD/+eSOmxZBfSzmrqpyCcqxtaBCV5Rz0svui5nBmxzTAKN0MHIwHQYDVR0OBBYEFO2JGWY8H2k6neYYK7y6FiuHw2gqMB8GA1UdIwQYMBaAFO2JGWY8H2k6neYYK7y6FiuHw2gqMA8GA1UdEwEB/wQFMAMBAf8wHwYDVR0RBBgwFoIUdmVyaWZpZXIuZXhhbXBsZS5jb20wBQYDK2VwA0EAxtwOfKAEF8yyeIMpkJBhbO7eRBF4/0fIPa+TYtAiGhe1nO3JJ6JwKcCdFO0axuKviSnWZuNEvr4wHgjYHm+yBA==".to_string(),
    ]
}

fn test_client_metadata() -> serde_json::Value {
    serde_json::json!({
        "vp_formats_supported": {
            "dc+sd-jwt": {
                "sd-jwt_alg_values": ["ES256"],
                "kb-jwt_alg_values": ["ES256"],
            }
        }
    })
}

fn verifier_config(max_presentation_bytes: usize) -> qid_core::config::QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0].id = "verifier".to_string();
    config.realms[0].issuer = "https://id.example.com/realms/verifier".to_string();
    let mut issuer_realm = config.realms[0].clone();
    issuer_realm.id = "issuer".to_string();
    issuer_realm.issuer = ISSUER.to_string();
    issuer_realm.protocols.vc.verifier = qid_core::config::VcVerifierConfig::default();
    issuer_realm.protocols.vc.issuer_key_ref = Some("vc-issuer".to_string());
    config.realms.push(issuer_realm);
    config.realms[0].protocols.vc.verifier = qid_core::config::VcVerifierConfig {
        enabled: true,
        client_id: Some(CLIENT_ID.to_string()),
        verifier_key_ref: Some("vc-verifier".to_string()),
        x5c: test_x5c(),
        issuer_realm_id: Some("issuer".to_string()),
        vct: Some(VCT.to_string()),
        requested_claims: vec!["email".to_string()],
        client_metadata: Some(test_client_metadata()),
        request_uri_base: Some(REQUEST_URI_BASE.to_string()),
        response_uri: Some(RESPONSE_URI.to_string()),
        session_ttl_seconds: Some(600),
        request_audience: Some(REQUEST_AUDIENCE.to_string()),
        max_presentation_bytes: Some(max_presentation_bytes),
        key_binding_max_age_seconds: Some(300),
        clock_skew_seconds: Some(60),
    };
    config.crypto.keyrings = vec![
        qid_core::config::KeyringConfig {
            name: "oidc-primary".into(),
            realm_id: None,
            purposes: vec!["oidc_token".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
        qid_core::config::KeyringConfig {
            name: "vc-verifier".into(),
            realm_id: Some("verifier".into()),
            purposes: vec!["other:vc_verifier".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
        qid_core::config::KeyringConfig {
            name: "vc-issuer".into(),
            realm_id: Some("issuer".into()),
            purposes: vec!["other:vc_issuer".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
    ];
    config
}

struct Fixture {
    issuer_signer: Arc<LocalSigner>,
    holder_signer: LocalSigner,
    holder_jwk: Jwk,
    credential_id: String,
    status_endpoint: String,
    subject: String,
    issued_at: u64,
    expires_at: u64,
}

async fn setup(
    max_presentation_bytes: usize,
) -> (
    Router,
    Arc<SharedState<SqlRepository>>,
    User,
    Fixture,
    TestDb,
) {
    let db = TestDb::new().await;
    let repo = Arc::new(db.repo.clone());
    let tenant: qid_core::tenant::TenantId = "tenant-1".into();
    for realm in ["verifier", "issuer"] {
        let realm_id: qid_core::tenant::RealmId = realm.into();
        repo.create_realm(
            &tenant,
            &realm_id,
            &format!("https://id.example.com/realms/{realm}"),
            Some(&format!("{realm} realm")),
        )
        .await
        .unwrap();
    }
    let verifier_user = User {
        id: "verifier-user".to_string(),
        realm_id: "verifier".to_string(),
        email: Some("verifier@example.com".to_string()),
        email_verified: true,
        display_name: Some("Verifier User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&verifier_user).await.unwrap();

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-vc"));
    let config = verifier_config(max_presentation_bytes);
    let mut state = SharedState::new(config, repo, signer, serde_json::json!({})).unwrap();
    let verifier_key = generate_es256("vc-verifier").unwrap();
    state.vc_verifier_signers.insert(
        "verifier".into(),
        Arc::new(
            LocalSigner::from_ec_pem("vc-verifier", verifier_key.private_pem.as_bytes()).unwrap(),
        ),
    );
    let issuer_key = generate_es256("vc-issuer").unwrap();
    let issuer_signer =
        Arc::new(LocalSigner::from_ec_pem("vc-issuer", issuer_key.private_pem.as_bytes()).unwrap());
    state
        .vc_issuer_signers
        .insert("issuer".into(), issuer_signer.clone());
    let holder = generate_es256("test-holder").unwrap();
    let holder_signer =
        LocalSigner::from_ec_pem("test-holder", holder.private_pem.as_bytes()).unwrap();
    let now = util::now_seconds();
    let credential_id = format!("cred-{}", ulid::Ulid::new());
    let fixture = Fixture {
        issuer_signer,
        holder_signer,
        holder_jwk: holder.public_jwk,
        credential_id: credential_id.clone(),
        status_endpoint: format!("https://id.example.com/vc/v1/status/{credential_id}"),
        subject: "holder-user".to_string(),
        issued_at: now,
        expires_at: now + 3600,
    };
    let state = Arc::new(state);
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());
    (app, state, verifier_user, fixture, db)
}

async fn issue_request_token(state: &SharedState<SqlRepository>, user: &User) -> String {
    let (access_token, _) = issue_access_token(
        state,
        "https://id.example.com",
        user,
        "verifier-client",
        &user.realm_id,
        &["openid".to_string()],
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(&[REQUEST_AUDIENCE.to_string()]),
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

fn holder_cnf(holder: &Jwk) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "kty".to_string(),
        serde_json::Value::String(holder.kty.clone()),
    );
    if let Some(crv) = holder.crv.clone() {
        map.insert("crv".to_string(), serde_json::Value::String(crv));
    }
    if let Some(x) = holder.x.clone() {
        map.insert("x".to_string(), serde_json::Value::String(x));
    }
    if let Some(y) = holder.y.clone() {
        map.insert("y".to_string(), serde_json::Value::String(y));
    }
    serde_json::Value::Object(map)
}

fn salt_for(label: &str) -> String {
    let hash = util::sha256(format!("response-test-salt-{label}").as_bytes());
    util::base64_url_encode(&hash[..16])
}

fn claim_value(name: &str, subject: &str) -> serde_json::Value {
    match name {
        "sub" => serde_json::Value::String(subject.to_string()),
        "email" => serde_json::Value::String("holder@example.com".to_string()),
        "name" => serde_json::Value::String("Holder User".to_string()),
        _ => unreachable!("unsupported test claim"),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_presentation(
    fixture: &Fixture,
    disclosed: &[&str],
    audience: &str,
    nonce: &str,
    kb_iat: u64,
    holder_signer: Option<&LocalSigner>,
    issued_at: u64,
    expires_at: u64,
) -> String {
    let mut disclosures = Vec::new();
    let mut digests = Vec::new();
    for name in disclosed {
        let value = claim_value(name, &fixture.subject);
        let salt = salt_for(name);
        let disclosure_json = format!(
            "[{}, {}, {}]",
            serde_json::to_string(&salt).unwrap(),
            serde_json::to_string(name).unwrap(),
            serde_json::to_string(&value).unwrap()
        );
        let disclosure = util::base64_url_encode(disclosure_json.as_bytes());
        digests.push(util::sha256_base64url(disclosure.as_bytes()));
        disclosures.push(disclosure);
    }
    disclosures.sort();
    digests.sort();
    let mut extra = HashMap::new();
    extra.insert(
        "vct".to_string(),
        serde_json::Value::String(VCT.to_string()),
    );
    extra.insert(
        "cnf".to_string(),
        serde_json::json!({ "jwk": holder_cnf(&fixture.holder_jwk) }),
    );
    extra.insert(
        "qid_status".to_string(),
        serde_json::json!({
            "credential_id": fixture.credential_id,
            "status_endpoint": fixture.status_endpoint,
        }),
    );
    extra.insert(
        "_sd_alg".to_string(),
        serde_json::Value::String("sha-256".to_string()),
    );
    extra.insert(
        "_sd".to_string(),
        serde_json::Value::Array(
            digests
                .iter()
                .map(|d| serde_json::Value::String(d.clone()))
                .collect(),
        ),
    );
    let issuer_claims = JwtClaims {
        iss: Some(ISSUER.to_string()),
        sub: None,
        aud: None,
        exp: Some(expires_at as usize),
        nbf: Some(issued_at as usize),
        iat: Some(issued_at as usize),
        jti: None,
        extra,
    };
    let issuer_jwt = fixture
        .issuer_signer
        .sign_with_typ(&issuer_claims, "dc+sd-jwt")
        .unwrap();
    let mut sd_part = format!("{issuer_jwt}~");
    for disclosure in &disclosures {
        sd_part.push_str(disclosure);
        sd_part.push('~');
    }
    let sd_hash = util::sha256_base64url(sd_part.as_bytes());
    let mut kb_extra = HashMap::new();
    kb_extra.insert(
        "nonce".to_string(),
        serde_json::Value::String(nonce.to_string()),
    );
    kb_extra.insert("sd_hash".to_string(), serde_json::Value::String(sd_hash));
    let kb_claims = JwtClaims {
        iss: None,
        sub: None,
        aud: Some(Audience::Single(audience.to_string())),
        exp: None,
        nbf: None,
        iat: Some(kb_iat as usize),
        jti: None,
        extra: kb_extra,
    };
    let signer = holder_signer.unwrap_or(&fixture.holder_signer);
    let kb_jwt = signer.sign_with_typ(&kb_claims, "kb+jwt").unwrap();
    format!("{sd_part}{kb_jwt}")
}

fn live_status(fixture: &Fixture) -> VcCredentialStatusRecord {
    VcCredentialStatusRecord {
        credential_id: fixture.credential_id.clone(),
        realm_id: "issuer".to_string(),
        subject: fixture.subject.clone(),
        issuer: ISSUER.to_string(),
        status_list_uri: fixture.status_endpoint.clone(),
        issued_at: fixture.issued_at,
        expires_at: fixture.expires_at,
        revoked: false,
        revocation_reason: None,
        revoked_at: None,
        status_list_index: None,
    }
}

async fn mint_session(
    app: Router,
    state: &Arc<SharedState<SqlRepository>>,
    user: &User,
) -> qid_vc::Oid4VpSessionTokens {
    // Park both the session and its pending result through the real
    // initiation endpoint, exactly as a wallet flow would.
    let token = issue_request_token(state, user).await;
    let initiation = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/verifier/request")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(initiation.status(), StatusCode::OK);
    let body = initiation.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let state_token = json["state"].as_str().unwrap().to_string();
    let session = peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap();
    qid_vc::Oid4VpSessionTokens {
        state: state_token,
        nonce: session.nonce,
    }
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in pairs {
        serializer.append_pair(name, value);
    }
    serializer.finish()
}

fn vp_token(presentation: &str) -> String {
    serde_json::json!({ QUERY_ID: [presentation] }).to_string()
}

async fn post_response(app: Router, body: String, content_type: &str) -> axum::response::Response {
    app.oneshot(
        Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/verifier/response")
            .header("content-type", content_type)
            .body(Body::from(body))
            .unwrap(),
    )
    .await
    .unwrap()
}

async fn post_form(app: Router, pairs: &[(&str, &str)]) -> axum::response::Response {
    post_response(app, form_body(pairs), FORM).await
}

async fn response_json(
    response: axum::response::Response,
) -> (StatusCode, serde_json::Value, String) {
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    (status, json, text)
}

fn valid_presentation(fixture: &Fixture, disclosed: &[&str], nonce: &str, kb_iat: u64) -> String {
    build_presentation(
        fixture,
        disclosed,
        CLIENT_ID,
        nonce,
        kb_iat,
        None,
        fixture.issued_at,
        fixture.expires_at,
    )
}

#[tokio::test]
async fn direct_post_accepts_valid_response_with_only_requested_claims() {
    let (app, state, verifier_user, fixture, db) = setup(65_536).await;
    // Initiate through the configured request endpoint so the session is
    // bound exactly as a wallet flow would bind it.
    let token = issue_request_token(&state, &verifier_user).await;
    let initiation = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/verifier/request")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(initiation.status(), StatusCode::OK);
    let body = initiation.into_body().collect().await.unwrap().to_bytes();
    let request_uri = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["request_uri"]
        .as_str()
        .unwrap()
        .to_string();
    let state_token = request_uri.rsplit('/').next().unwrap().to_string();
    let session = peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap();

    state
        .repo
        .store_vc_credential_status(&live_status(&fixture))
        .await
        .unwrap();
    let now = util::now_seconds();
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &session.nonce, now);
    let response = post_form(
        app.clone(),
        &[
            ("state", &state_token),
            ("vp_token", &vp_token(&presentation)),
            ("presentation_submission", "{\"descriptor_map\":[]}"),
            ("deployment_extension", "ignored"),
        ],
    )
    .await;
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "application/json"
    );
    let (status, json, text) = response_json(response).await;
    assert_eq!(status, StatusCode::OK);
    // The wallet receives only a small success status, never claims.
    assert_eq!(json, serde_json::json!({ "status": "ok" }));
    assert!(!text.contains(&presentation));
    assert!(!text.contains("Holder User"));
    assert!(!text.contains(&fixture.subject));
    assert!(!text.contains("holder@example.com"));
    assert!(!text.contains("disclosure"));
    assert!(!text.contains("sd_hash"));
    assert!(!text.contains("subject"));
    // Single use: the session is gone after the accepted response.
    assert!(peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).is_err());
    db.close().await;
}

#[tokio::test]
async fn direct_post_rejects_malformed_and_extra_results_without_burning_session() {
    let (app, state, _user, fixture, db) = setup(65_536).await;
    state
        .repo
        .store_vc_credential_status(&live_status(&fixture))
        .await
        .unwrap();
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let now = util::now_seconds();
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let valid = vp_token(&presentation);
    let extra_entry = serde_json::json!({
        QUERY_ID: [presentation],
        "other_result": [presentation],
    })
    .to_string();
    let wrong_id = serde_json::json!({ "other_result": [presentation] }).to_string();
    let non_string = serde_json::json!({ QUERY_ID: [42] }).to_string();
    let empty_entry = serde_json::json!({ QUERY_ID: [""] }).to_string();
    let zero_results = serde_json::json!({ QUERY_ID: [] }).to_string();
    let multiple_results =
        serde_json::json!({ QUERY_ID: [presentation, presentation] }).to_string();
    let duplicate_query_id = format!(r#"{{"{QUERY_ID}":["one"],"{QUERY_ID}":["two"]}}"#);
    let shape_cases: Vec<Vec<(String, String)>> = vec![
        vec![],
        vec![("state".into(), tokens.state.clone())],
        vec![("vp_token".into(), valid.clone())],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), String::new()),
        ],
        vec![
            ("state".into(), String::new()),
            ("vp_token".into(), valid.clone()),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), valid.clone()),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), "presentation".into()),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), "[\"presentation\"]".into()),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), "{}".into()),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), wrong_id),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), extra_entry),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), non_string),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), empty_entry),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), zero_results),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), multiple_results),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), duplicate_query_id),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), valid.clone()),
            ("error".into(), "access_denied".into()),
        ],
    ];
    for (index, case) in shape_cases.iter().enumerate() {
        let pairs: Vec<(&str, &str)> = case
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let response = post_form(app.clone(), &pairs).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "case {index}");
        let (_, json, _) = response_json(response).await;
        assert_eq!(json["error"], "invalid_request", "case {index}");
    }
    // Malformed envelopes never burned the session: it still completes.
    let response = post_form(
        app.clone(),
        &[("state", &tokens.state), ("vp_token", &valid)],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // Wrong framing fails closed too.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let response = post_response(
        app.clone(),
        form_body(&[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ]),
        "application/json",
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = post_response(app.clone(), String::new(), FORM).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    db.close().await;
}

#[tokio::test]
async fn direct_post_state_is_single_use() {
    let (app, state, _user, fixture, db) = setup(65_536).await;
    state
        .repo
        .store_vc_credential_status(&live_status(&fixture))
        .await
        .unwrap();
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let now = util::now_seconds();
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let body = form_body(&[
        ("state", &tokens.state),
        ("vp_token", &vp_token(&presentation)),
    ]);
    let response = post_response(app.clone(), body.clone(), FORM).await;
    assert_eq!(response.status(), StatusCode::OK);
    // Replay of the same body reads as missing or already used.
    let response = post_response(app.clone(), body, FORM).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let (_, json, _) = response_json(response).await;
    assert_eq!(json["error"], "invalid_request");
    assert!(
        json["error_description"]
            .as_str()
            .unwrap()
            .contains("missing, expired, or already used")
    );

    // A canonical but never-stored state fails closed without echo.
    let mut random = [0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut random).unwrap();
    let unknown = util::base64_url_encode(&random);
    let response = post_form(
        app.clone(),
        &[("state", &unknown), ("vp_token", &vp_token(&presentation))],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // A non-canonical state fails closed as malformed.
    let response = post_form(
        app.clone(),
        &[
            ("state", "not-a-state!!"),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let (_, json, text) = response_json(response).await;
    assert_eq!(json["error"], "invalid_request");
    assert!(!text.contains("not-a-state"));
    db.close().await;
}

#[tokio::test]
async fn direct_post_returns_only_requested_claims_without_leakage() {
    let (app, state, _user, fixture, db) = setup(65_536).await;
    state
        .repo
        .store_vc_credential_status(&live_status(&fixture))
        .await
        .unwrap();
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let now = util::now_seconds();
    // The wallet discloses everything; the result keeps only `email`.
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let (_, json, text) = response_json(response).await;
    assert_eq!(json, serde_json::json!({ "status": "ok" }));
    assert!(!text.contains(&presentation));
    assert!(
        !text.contains("Holder User"),
        "unrequested name must not leak"
    );
    assert!(
        !text.contains("holder@example.com"),
        "claim value must not leak"
    );
    assert!(!text.contains(&fixture.subject), "subject must not leak");
    assert!(!text.contains(&fixture.credential_id));
    assert!(!text.contains("disclosure"));
    assert!(!text.contains("sd_hash"));
    assert!(!text.contains("subject"));
    assert!(!text.contains("cnf"));
    db.close().await;
}

#[tokio::test]
async fn direct_post_rejects_signature_and_status_failures() {
    let (app, state, _user, fixture, db) = setup(65_536).await;
    state
        .repo
        .store_vc_credential_status(&live_status(&fixture))
        .await
        .unwrap();
    let now = util::now_seconds();

    // Tampered key-binding signature.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let mut presentation =
        valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let last = presentation.pop().unwrap();
    presentation.push(if last == 'A' { 'B' } else { 'A' });
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Wrong key-binding audience.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = build_presentation(
        &fixture,
        &["sub", "email", "name"],
        "https://attacker.example.com/cb",
        &tokens.nonce,
        now,
        None,
        fixture.issued_at,
        fixture.expires_at,
    );
    let (status, _, text) = response_json(
        post_form(
            app.clone(),
            &[
                ("state", &tokens.state),
                ("vp_token", &vp_token(&presentation)),
            ],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!text.contains(&presentation));

    // Wrong key-binding nonce (replayed from another flow).
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = build_presentation(
        &fixture,
        &["sub", "email", "name"],
        CLIENT_ID,
        "some-other-nonce-value-00000000000001",
        now,
        None,
        fixture.issued_at,
        fixture.expires_at,
    );
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Holder key the credential was never bound to.
    let foreign = generate_es256("foreign-holder").unwrap();
    let foreign_signer =
        LocalSigner::from_ec_pem("foreign-holder", foreign.private_pem.as_bytes()).unwrap();
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = build_presentation(
        &fixture,
        &["sub", "email", "name"],
        CLIENT_ID,
        &tokens.nonce,
        now,
        Some(&foreign_signer),
        fixture.issued_at,
        fixture.expires_at,
    );
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Stale key binding.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = valid_presentation(
        &fixture,
        &["sub", "email", "name"],
        &tokens.nonce,
        now - 400,
    );
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Missing requested claim.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = valid_presentation(&fixture, &["name"], &tokens.nonce, now);
    let (status, json, text) = response_json(
        post_form(
            app.clone(),
            &[
                ("state", &tokens.state),
                ("vp_token", &vp_token(&presentation)),
            ],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_request");
    assert!(text.contains("Required claim is missing: email"));
    assert!(!text.contains("holder@example.com"));

    // Expired credential.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = build_presentation(
        &fixture,
        &["sub", "email", "name"],
        CLIENT_ID,
        &tokens.nonce,
        now,
        None,
        now - 7200,
        now - 3600,
    );
    // The stored record still carries the live window, so the expired JWT
    // mismatches it fail-closed.
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Revoked credential.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    state
        .repo
        .revoke_vc_credential(&fixture.credential_id, "key-compromise", now)
        .await
        .unwrap();
    let (status, json, text) = response_json(
        post_form(
            app.clone(),
            &[
                ("state", &tokens.state),
                ("vp_token", &vp_token(&presentation)),
            ],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_request");
    assert!(
        !text.contains("key-compromise"),
        "revocation details must not leak"
    );

    db.close().await;
}

#[tokio::test]
async fn direct_post_rejects_unknown_or_foreign_status() {
    let (app, state, _user, fixture, db) = setup(65_536).await;
    let now = util::now_seconds();

    // No status record stored for this credential id.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let (status, json, text) = response_json(
        post_form(
            app.clone(),
            &[
                ("state", &tokens.state),
                ("vp_token", &vp_token(&presentation)),
            ],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_request");
    assert!(!text.contains(&fixture.credential_id));

    // A record from another realm never authorizes this issuer realm.
    let mut foreign = live_status(&fixture);
    foreign.realm_id = "verifier".to_string();
    state
        .repo
        .store_vc_credential_status(&foreign)
        .await
        .unwrap();
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    db.close().await;
}

#[tokio::test]
async fn direct_post_enforces_configured_body_size() {
    let (app, state, _user, fixture, db) = setup(64).await;
    state
        .repo
        .store_vc_credential_status(&live_status(&fixture))
        .await
        .unwrap();
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let now = util::now_seconds();
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let (_, json, _) = response_json(response).await;
    assert_eq!(json["error"], "invalid_request");
    assert!(peek_oid4vp_session(state.shared_cache.as_ref(), &tokens.state).is_ok());
    db.close().await;
}
