#![cfg(test)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{models::User, state::SharedState, test_helpers, util};
use qid_crypto::{LocalSigner, jwk::generate_es256};
use qid_oauth::endpoints::{TokenIssueClaims, issue_access_token};
use qid_storage::{SqlRepository, prelude::*};
use qid_vc::{create_oid4vp_session, peek_oid4vp_session, take_oid4vp_session};
use std::sync::Arc;
use tokio::sync::OnceCell;
use tower::ServiceExt;

const REQUEST_AUDIENCE: &str = "api://qid/vc-verifier-request";
const OTHER_AUDIENCE: &str = "api://qid/other";
const REQUEST_URI_BASE: &str = "https://id.example.com/vc/v1/verifier/request";
const CLIENT_ID: &str = "x509_san_dns:verifier.example.com";
const RESPONSE_URI: &str = "https://verifier.example.com/direct_post";
const VCT: &str = "https://id.example.com/vc/v1/types/qid_identity/v1";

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

fn verifier_config_with_ttl(ttl: u64) -> qid_core::config::QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0].id = "verifier".to_string();
    config.realms[0].issuer = "https://id.example.com/realms/verifier".to_string();
    let mut issuer_realm = config.realms[0].clone();
    issuer_realm.id = "issuer".to_string();
    issuer_realm.issuer = "https://id.example.com/realms/issuer".to_string();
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
        session_ttl_seconds: Some(ttl),
        request_audience: Some(REQUEST_AUDIENCE.to_string()),
        max_presentation_bytes: Some(65_536),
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

async fn setup_with_ttl(ttl: u64) -> (Router, Arc<SharedState<SqlRepository>>, User, User, TestDb) {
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
    let issuer_user = User {
        id: "issuer-user".to_string(),
        realm_id: "issuer".to_string(),
        email: Some("issuer@example.com".to_string()),
        email_verified: true,
        display_name: Some("Issuer User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&verifier_user).await.unwrap();
    repo.create_user(&issuer_user).await.unwrap();

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-vc"));
    let config = verifier_config_with_ttl(ttl);
    let mut state = SharedState::new(config, repo, signer, serde_json::json!({})).unwrap();
    let holder = generate_es256("vc-verifier").unwrap();
    state.vc_verifier_signers.insert(
        "verifier".into(),
        Arc::new(LocalSigner::from_ec_pem("vc-verifier", holder.private_pem.as_bytes()).unwrap()),
    );
    // Issuer signers stay untouched by verifier loading.
    assert!(!state.vc_issuer_signers.contains_key("verifier"));
    let state = Arc::new(state);
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());
    (app, state, verifier_user, issuer_user, db)
}

async fn setup() -> (Router, Arc<SharedState<SqlRepository>>, User, User, TestDb) {
    setup_with_ttl(600).await
}

async fn issue_request_token(
    state: &SharedState<SqlRepository>,
    user: &User,
    audiences: &[String],
    cnf: Option<&serde_json::Value>,
) -> String {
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
            audience: Some(audiences),
            resource: None,
            authorization_details: None,
            cnf,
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

async fn post_request(app: Router, token: Option<&str>) -> axum::response::Response {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/verifier/request");
    if let Some(token) = token {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    app.oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

fn state_from_request_uri(request_uri: &str) -> String {
    assert!(
        request_uri.starts_with(REQUEST_URI_BASE),
        "request_uri must use the configured HTTPS base: {request_uri}"
    );
    let state = request_uri
        .rsplit('/')
        .next()
        .expect("request_uri carries a state segment");
    assert_eq!(request_uri, format!("{REQUEST_URI_BASE}/{state}"));
    state.to_string()
}

fn decode_parts(token: &str) -> (serde_json::Value, serde_json::Value) {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "request object must be compact JWS");
    let header = qid_core::jwt::decode_jwt_json_part(parts[0]).expect("header decodes");
    let payload = qid_core::jwt::decode_jwt_json_part(parts[1]).expect("payload decodes");
    (header, payload)
}

#[tokio::test]
async fn request_init_requires_bearer_and_configured_audience() {
    let (app, state, verifier_user, issuer_user, db) = setup().await;

    // Missing bearer fails closed.
    let response = post_request(app.clone(), None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A token with another audience is not enough: only the configured
    // request audience authorizes initiation.
    let other =
        issue_request_token(&state, &verifier_user, &[OTHER_AUDIENCE.to_string()], None).await;
    let response = post_request(app.clone(), Some(&other)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A token bound to a realm without an enabled verifier fails closed.
    let issuer_token =
        issue_request_token(&state, &issuer_user, &[REQUEST_AUDIENCE.to_string()], None).await;
    let response = post_request(app.clone(), Some(&issuer_token)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    db.close().await;
}

#[tokio::test]
async fn sender_constrained_tokens_still_require_proof() {
    let (app, state, verifier_user, _issuer_user, db) = setup().await;
    let cnf = serde_json::json!({ "jkt": "MncI0uw8fSQQJ5JpJdIfkyIa2Yew4j3lH5T-K0L4" });
    let constrained = issue_request_token(
        &state,
        &verifier_user,
        &[REQUEST_AUDIENCE.to_string()],
        Some(&cnf),
    )
    .await;
    // No DPoP proof is presented, so the sender-constrained check fails.
    let response = post_request(app.clone(), Some(&constrained)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    db.close().await;
}

#[tokio::test]
async fn request_init_issues_signed_request_and_binds_session() {
    let (app, state, verifier_user, _issuer_user, db) = setup().await;
    let token = issue_request_token(
        &state,
        &verifier_user,
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let response = post_request(app.clone(), Some(&token)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let request_uri = json["request_uri"].as_str().unwrap();
    let state_token = state_from_request_uri(request_uri);
    // The initiation response exposes the wallet-facing client id and the
    // state alongside the request URI; the client id matches configuration.
    assert_eq!(json["client_id"].as_str().unwrap(), CLIENT_ID);
    assert_eq!(json["state"].as_str().unwrap(), state_token);

    // The session is bound to the token realm with the configured trust.
    let session = peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap();
    assert_eq!(session.realm_id, "verifier");
    assert_eq!(session.issuer, "https://id.example.com/realms/issuer");
    assert_eq!(session.vct, VCT);
    assert_eq!(session.client_id, CLIENT_ID);
    assert_eq!(session.requester_client_id, "verifier-client");
    assert_eq!(session.requester_user_id, verifier_user.id);
    assert!(session.exp > qid_core::util::now_seconds());
    assert_eq!(session.requested_claims, vec!["email".to_string()]);

    // The stored request object carries the fixed config and fresh tokens.
    let (header, payload) = decode_parts(&session.request_object);
    assert_eq!(header["typ"], "oauth-authz-req+jwt");
    assert_eq!(header["x5c"], serde_json::to_value(test_x5c()).unwrap());
    assert_eq!(payload["iss"], CLIENT_ID);
    assert_eq!(payload["client_id"], CLIENT_ID);
    assert_eq!(payload["aud"], "https://self-issued.me/v2");
    assert_eq!(payload["response_type"], "vp_token");
    assert_eq!(payload["response_mode"], "direct_post");
    assert_eq!(payload["response_uri"], RESPONSE_URI);
    assert_eq!(payload["state"], state_token);
    assert_eq!(payload["nonce"], session.nonce);
    assert_eq!(
        payload["dcql_query"]["credentials"][0]["meta"]["vct_values"],
        serde_json::json!([VCT])
    );
    let claims = payload["dcql_query"]["credentials"][0]["claims"]
        .as_array()
        .unwrap();
    assert_eq!(claims.len(), 1, "email-only must ask only for email");
    assert_eq!(claims[0]["id"], "email");
    assert_eq!(payload["client_metadata"], test_client_metadata());
    let iat = payload["iat"].as_u64().unwrap();
    let exp = payload["exp"].as_u64().unwrap();
    assert_eq!(exp - iat, 600);
    assert_eq!(session.exp, exp);

    db.close().await;
}

#[tokio::test]
async fn request_uri_serves_stored_object_without_consuming() {
    let (app, state, verifier_user, _issuer_user, db) = setup().await;
    let token = issue_request_token(
        &state,
        &verifier_user,
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let response = post_request(app.clone(), Some(&token)).await;
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let request_uri = json["request_uri"].as_str().unwrap().to_string();
    let state_token = state_from_request_uri(&request_uri);
    let expected = peek_oid4vp_session(state.shared_cache.as_ref(), &state_token)
        .unwrap()
        .request_object;

    for _ in 0..2 {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/vc/v1/verifier/request/{state_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "application/oauth-authz-req+jwt"
        );
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, expected.as_bytes());
    }
    // Non-consuming retrieval leaves the session parked.
    assert!(peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).is_ok());

    db.close().await;
}

#[tokio::test]
async fn request_uri_expiry_and_malformed_state_fail_closed() {
    // A comfortably long TTL keeps initiation deterministic; expiry is injected
    // below through test cache controls instead of sleeping through a 1s TTL.
    let (app, state, verifier_user, _issuer_user, db) = setup().await;
    let token = issue_request_token(
        &state,
        &verifier_user,
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let response = post_request(app.clone(), Some(&token)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let request_uri = json["request_uri"].as_str().unwrap().to_string();
    let state_token = state_from_request_uri(&request_uri);

    // Malformed and unknown states fail closed with the same status.
    for bad in ["not-a-state", "!!!"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/vc/v1/verifier/request/{bad}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    // Flip the final token character to a different URL-safe value.
    let mut tampered = state_token.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/vc/v1/verifier/request/{tampered}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // The freshly initiated session is live before eviction.
    assert!(peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).is_ok());

    // Deterministically expire the parked session through test cache controls:
    // `SharedCache` defines TTL 0 as immediately expired, so the next read
    // observes the entry as absent without any sleep or timing assumption.
    // The key shape mirrors `oid4vp_session_key` (`oid4vp:session:<len>:<state>`).
    let session_key = format!("oid4vp:session:{}:{state_token}", state_token.len());
    state
        .shared_cache
        .set(&session_key, b"expired".to_vec(), 0)
        .unwrap();
    // Expired entries behave as absent for both non-consuming and consuming reads.
    let peek_err = peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap_err();
    assert_eq!(peek_err.status_code(), 400);
    let take_err = take_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap_err();
    assert_eq!(take_err.status_code(), 400);

    // The expired session no longer serves its request object.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/vc/v1/verifier/request/{state_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    db.close().await;
}

#[tokio::test]
async fn session_realm_binding_is_enforced() {
    let (app, state, _verifier_user, _issuer_user, db) = setup().await;
    // A session parked under a realm without an enabled verifier never serves.
    let tokens = create_oid4vp_session(
        state.shared_cache.as_ref(),
        &qid_vc::NewOid4VpSession {
            realm_id: "issuer",
            issuer: "https://id.example.com/realms/issuer",
            vct: VCT,
            client_id: CLIENT_ID,
            requester_client_id: "verifier-client",
            requester_user_id: "verifier-user",
            exp: 9_999_999_999,
            requested_claims: &["email".to_string()],
        },
        600,
        |fresh_state, fresh_nonce| Ok(format!("request.{fresh_state}.{fresh_nonce}")),
    )
    .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/vc/v1/verifier/request/{}", tokens.state))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    db.close().await;
}
