use super::signing_material::{
    initialize_signing_material, validate_vc_verifier_signing_material,
    verifier_leaf_key_matches_jwk,
};
use super::*;
use axum::response::Response;
use qid_core::config::{
    AdminConfig, AuthenticationConfig, CorsConfig, CryptoConfig,
    DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS, DEFAULT_MAX_DCR_REQUEST_BYTES,
    DeploymentProfile, KeyringConfig, ObservabilityConfig, OpsConfig, PepRegistrationsConfig,
    ProtocolConfig, RealmConfig, RotationConfig, ServerConfig, ServerPaths, SignerConfig,
    StaticClientConfig, StorageConfig,
};
use qid_core::jwt::Signer;
use qid_core::models::{AccessToken, ClientType, TokenFormat, User};
use qid_core::tenant::{RealmId, TenantId};
use qid_network::server::RadiusAccessRequestContext;
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tempfile::TempDir;

async fn response_json(response: Response) -> serde_json::Value {
    serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap()
}

fn jwt_payload(token: &serde_json::Value) -> serde_json::Value {
    qid_core::jwt::decode_jwt_json_part(token.as_str().unwrap().split('.').nth(1).unwrap()).unwrap()
}

pub(super) fn minimal_config() -> QidConfig {
    QidConfig {
        include: Vec::new(),
        profile: DeploymentProfile::Oidc,
        server: ServerConfig {
            listen: "127.0.0.1:0".to_string(),
            public_base_url: "https://id.example.com".to_string(),
            tls: None,
            http_message_signatures: Default::default(),
            cors: CorsConfig::default(),
            paths: ServerPaths::default(),
            hsts: Default::default(),
            notification: None,
            quic: Default::default(),
            max_dcr_request_bytes: DEFAULT_MAX_DCR_REQUEST_BYTES,
            dcr_registration_access_token_ttl_seconds:
                DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS,
            trust_chain_max_depth: qid_core::config::DEFAULT_FEDERATION_TRUST_CHAIN_MAX_DEPTH,
        },
        admin: AdminConfig::default(),
        storage: StorageConfig::default(),
        crypto: CryptoConfig::default(),
        realms: vec![RealmConfig {
            client_callback_destinations: Default::default(),
            pairwise_subject_secret: None,
            pairwise_sector_memberships: Default::default(),

            id: "corp".to_string(),
            issuer: "https://id.example.com/realms/corp".to_string(),
            display_name: None,
            tenant_id: None,
            clients: Vec::new(),
            protocols: ProtocolConfig::default(),
            authentication: AuthenticationConfig::default(),
            sessions: Default::default(),
            pep_registrations: PepRegistrationsConfig::default(),
            policy: Default::default(),
        }],
        observability: ObservabilityConfig::default(),
        iga: Default::default(),
        ops: OpsConfig::default(),
    }
}

// Declared first in every test so repositories, state and listeners drop
// before the directory, including on panic or early return.
fn test_state_dir(name: &str) -> TempDir {
    tempfile::Builder::new()
        .prefix(&format!("qid-qidd-{name}-"))
        .tempdir()
        .expect("temporary state directory")
}

#[test]
fn scim_search_post_uses_read_scope_while_create_post_uses_write_scope() {
    let read = HashSet::from(["scim.read"]);
    let write = HashSet::from(["scim.write"]);
    let general = HashSet::from(["scim"]);

    for path in [
        "/scim/v2/.search",
        "/scim/v2/Users/.search",
        "/scim/v2/Groups/.search",
        "/scim/v2/Devices/.search",
        "/scim/v2/EventSubscriptions/.search",
    ] {
        assert_eq!(
            scim_scope_denial(&axum::http::Method::POST, path, &read),
            None
        );
        assert_eq!(
            scim_scope_denial(&axum::http::Method::POST, path, &write),
            Some(ScimScopeDenial::Read)
        );
    }
    assert_eq!(
        scim_scope_denial(&axum::http::Method::POST, "/scim/v2/Users", &read),
        Some(ScimScopeDenial::Write)
    );
    assert_eq!(
        scim_scope_denial(&axum::http::Method::POST, "/scim/v2/Users", &write),
        None
    );
    assert_eq!(
        scim_scope_denial(
            &axum::http::Method::POST,
            "/scim/v2/Users/.search",
            &general,
        ),
        None
    );
}

#[tokio::test]
async fn scim_auth_rejections_use_scim_errors_before_accept_or_body_validation() {
    use axum::{
        body::{Body, to_bytes},
        http::{Method, Request, StatusCode, header},
    };
    use qid_oauth::endpoints::encode_opaque_access_token;
    use tower::ServiceExt;

    let config = scim_auth_test_config();
    let realm = &config.realms[0];

    let (_state_dir, repo) = test_repo("scim-auth-error").await;
    let now = qid_core::util::now_seconds();
    for (jti, scope, audience) in [
        ("read-only", "scim.read", "scim-api"),
        ("write-only", "scim.write", "scim-api"),
        ("non-scim", "openid", "scim-api"),
        ("unbound", "scim.read", "another-api"),
        ("unbound-openid", "openid", "another-api"),
    ] {
        let token = scim_test_access_token(jti, &realm.id, &[scope], audience, now, 60);
        repo.create_access_token(&token).await.unwrap();
    }
    let signer = Arc::new(qid_crypto::LocalSigner::from_secret("test", b"test-secret"));
    let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
    let app = merge_optional_protocol_routes(Router::new(), &config, &state).with_state(state);

    let bearer = |jti| format!("Bearer {}", encode_opaque_access_token(jti));
    let read_bearer = bearer("read-only");
    for (method, credential, accept, media_type, status, challenge) in [
        (
            Method::POST,
            None,
            Some("text/html"),
            "application/scim+json",
            StatusCode::UNAUTHORIZED,
            Some(r#"Bearer realm="qid""#),
        ),
        (
            Method::POST,
            Some("Basic dGVzdDp0ZXN0".into()),
            None,
            "application/scim+json",
            StatusCode::UNAUTHORIZED,
            Some(r#"Bearer realm="qid""#),
        ),
        (
            Method::POST,
            Some(bearer("unknown")),
            None,
            "application/scim+json",
            StatusCode::UNAUTHORIZED,
            Some(
                r#"Bearer realm="qid", error="invalid_token", error_description="unauthorized: token not found""#,
            ),
        ),
        (
            Method::POST,
            Some("Bearer malformed".into()),
            Some("application/scim+json"),
            "application/scim+json",
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            Method::POST,
            Some(read_bearer.clone()),
            Some("application/scim+json;q=0.5, application/json"),
            "application/json",
            StatusCode::FORBIDDEN,
            Some(r#"Bearer realm="qid", error="insufficient_scope", scope="scim.write""#),
        ),
        (
            Method::GET,
            Some(bearer("write-only")),
            None,
            "application/scim+json",
            StatusCode::FORBIDDEN,
            Some(r#"Bearer realm="qid", error="insufficient_scope", scope="scim.read""#),
        ),
        (
            Method::GET,
            Some(bearer("non-scim")),
            Some("text/html"),
            "application/scim+json",
            StatusCode::FORBIDDEN,
            Some(r#"Bearer realm="qid", error="insufficient_scope""#),
        ),
        (
            Method::GET,
            Some(bearer("unbound")),
            None,
            "application/scim+json",
            StatusCode::UNAUTHORIZED,
            Some(
                r#"Bearer realm="qid", error="invalid_token", error_description="unauthorized: SCIM token is not bound to a configured SCIM resource server""#,
            ),
        ),
        (
            Method::POST,
            Some(bearer("unbound")),
            None,
            "application/scim+json",
            StatusCode::UNAUTHORIZED,
            Some(
                r#"Bearer realm="qid", error="invalid_token", error_description="unauthorized: SCIM token is not bound to a configured SCIM resource server""#,
            ),
        ),
        (
            Method::GET,
            Some(bearer("unbound-openid")),
            None,
            "application/scim+json",
            StatusCode::UNAUTHORIZED,
            Some(
                r#"Bearer realm="qid", error="invalid_token", error_description="unauthorized: SCIM token is not bound to a configured SCIM resource server""#,
            ),
        ),
    ] {
        let mut request = Request::builder().method(method).uri("/scim/v2/Users");
        if let Some(credential) = credential {
            request = request.header(header::AUTHORIZATION, credential);
        }
        if let Some(accept) = accept {
            request = request.header(header::ACCEPT, accept);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[header::CONTENT_TYPE], media_type);
        assert_eq!(response.headers()[header::VARY], "Accept");
        assert_eq!(
            response
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .map(|value| value.to_str().unwrap()),
            challenge
        );
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 1024).await.unwrap()).unwrap();
        assert_eq!(
            body,
            json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
                "status": status.as_str(),
                "detail": "SCIM authorization failed",
            })
        );
    }

    let authorized_read = Request::get("/scim/v2/Users")
        .header(header::AUTHORIZATION, read_bearer)
        .header(header::ACCEPT, "text/html")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(authorized_read).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE);
}

#[tokio::test]
async fn scim_valid_bearer_requests_are_bound_to_token_realm() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode, header},
    };
    use qid_oauth::endpoints::encode_opaque_access_token;
    use tower::ServiceExt;

    let mut config = scim_auth_test_config();
    let mut partner = config.realms[0].clone();
    partner.id = "partner".to_string();
    partner.issuer = "https://id.example.com/realms/partner".to_string();
    config.realms.push(partner);

    let (_state_dir, repo) = test_repo("scim-auth-realm").await;
    let tenant_id = TenantId::from("default");
    for realm in &config.realms {
        let realm_id = RealmId::from(realm.id.clone());
        repo.create_realm(&tenant_id, &realm_id, &realm.issuer, None)
            .await
            .unwrap();
    }

    let now = qid_core::util::now_seconds();
    for (jti, realm_id) in [("scim-corp", "corp"), ("scim-partner", "partner")] {
        let token = scim_test_access_token(
            jti,
            realm_id,
            &["scim.read", "scim.write"],
            "scim-api",
            now,
            3600,
        );
        repo.create_access_token(&token).await.unwrap();
    }

    let signer = Arc::new(qid_crypto::LocalSigner::from_secret("test", b"test-secret"));
    let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
    let app = merge_optional_protocol_routes(Router::new(), &config, &state).with_state(state);
    let bearer = |jti| format!("Bearer {}", encode_opaque_access_token(jti));
    let create = Request::post("/scim/v2/Users")
        .header(header::AUTHORIZATION, bearer("scim-corp"))
        .header(header::CONTENT_TYPE, "application/scim+json")
        .header(header::ACCEPT, "application/scim+json")
        .body(Body::from(
            json!({"userName": "realm-bound@example.test"}).to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(create).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(created["userName"], "realm-bound@example.test");
    let user_id = created["id"].as_str().expect("created user id");

    for (jti, expected_status) in [
        ("scim-corp", StatusCode::OK),
        ("scim-partner", StatusCode::NOT_FOUND),
    ] {
        let request = Request::get(format!("/scim/v2/Users/{user_id}"))
            .header(header::AUTHORIZATION, bearer(jti))
            .header(header::ACCEPT, "application/scim+json")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected_status, "token realm: {jti}");
        if expected_status == StatusCode::OK {
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap())
                    .unwrap();
            assert_eq!(body["id"], user_id);
            assert_eq!(body["userName"], "realm-bound@example.test");
        }
    }
}

#[tokio::test]
async fn scim_root_search_uses_bearer_read_scope_and_token_realm() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode, header},
    };
    use qid_oauth::endpoints::encode_opaque_access_token;
    use tower::ServiceExt;

    let mut config = scim_auth_test_config();
    let mut partner = config.realms[0].clone();
    partner.id = "partner".to_string();
    partner.issuer = "https://id.example.com/realms/partner".to_string();
    config.realms.push(partner);

    let (_state_dir, repo) = test_repo("scim-root-search-auth").await;
    let tenant_id = TenantId::from("default");
    for realm in &config.realms {
        let realm_id = RealmId::from(realm.id.clone());
        repo.create_realm(&tenant_id, &realm_id, &realm.issuer, None)
            .await
            .unwrap();
    }

    let now = qid_core::util::now_seconds();
    for (jti, realm_id, scope) in [
        ("corp-write", "corp", "scim.write"),
        ("corp-read", "corp", "scim.read"),
        ("partner-write", "partner", "scim.write"),
        ("partner-read", "partner", "scim.read"),
    ] {
        let token = scim_test_access_token(jti, realm_id, &[scope], "scim-api", now, 3600);
        repo.create_access_token(&token).await.unwrap();
    }

    let signer = Arc::new(qid_crypto::LocalSigner::from_secret("test", b"test-secret"));
    let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
    let app = merge_optional_protocol_routes(Router::new(), &config, &state).with_state(state);
    let bearer = |jti| format!("Bearer {}", encode_opaque_access_token(jti));

    for (jti, path, body) in [
        (
            "corp-write",
            "/scim/v2/Users",
            json!({"userName": "corp-root-search@example.test"}),
        ),
        (
            "corp-write",
            "/scim/v2/Groups",
            json!({"displayName": "corp-search-group"}),
        ),
        (
            "partner-write",
            "/scim/v2/Users",
            json!({"userName": "partner-root-search@example.test"}),
        ),
    ] {
        let request = Request::post(path)
            .header(header::AUTHORIZATION, bearer(jti))
            .header(header::CONTENT_TYPE, "application/scim+json")
            .header(header::ACCEPT, "application/scim+json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED, "create via {jti}");
    }

    let search_body = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
        "count": 100
    })
    .to_string();
    for (jti, requested_realm, expected_total, expected_user, expected_group) in [
        (
            "corp-read",
            "partner",
            2,
            "corp-root-search@example.test",
            Some("corp-search-group"),
        ),
        (
            "partner-read",
            "corp",
            1,
            "partner-root-search@example.test",
            None,
        ),
    ] {
        let request = Request::post(format!("/scim/v2/.search?realm={requested_realm}"))
            .header(header::AUTHORIZATION, bearer(jti))
            .header(header::CONTENT_TYPE, "application/scim+json")
            .header(header::ACCEPT, "application/scim+json")
            .body(Body::from(search_body.clone()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "search via {jti}");
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(body["totalResults"], expected_total);
        let resources = body["Resources"].as_array().expect("SCIM resources");
        let users = resources
            .iter()
            .filter_map(|resource| resource["userName"].as_str())
            .collect::<HashSet<_>>();
        let groups = resources
            .iter()
            .filter_map(|resource| resource["displayName"].as_str())
            .collect::<HashSet<_>>();
        assert_eq!(users, HashSet::from([expected_user]));
        assert_eq!(groups, expected_group.into_iter().collect());
    }

    for credential in [None, Some(bearer("unknown"))] {
        let mut request = Request::post("/scim/v2/.search");
        if let Some(credential) = credential {
            request = request.header(header::AUTHORIZATION, credential);
        }
        let request = request
            .header(header::CONTENT_TYPE, "application/scim+json")
            .header(header::ACCEPT, "application/scim+json")
            .body(Body::from(search_body.clone()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    let filtered_body = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
        "filter": "meta.resourceType eq \"Group\"",
    })
    .to_string();
    let request = Request::post("/scim/v2/.search?realm=partner")
        .header(header::AUTHORIZATION, bearer("corp-read"))
        .header(header::CONTENT_TYPE, "application/scim+json")
        .header(header::ACCEPT, "application/scim+json")
        .body(Body::from(filtered_body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(body["totalResults"], 1);
    let resources = body["Resources"].as_array().expect("SCIM resources");
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0]["displayName"], "corp-search-group");

    let denied_search = Request::post("/scim/v2/.search")
        .header(header::AUTHORIZATION, bearer("corp-write"))
        .header(header::CONTENT_TYPE, "application/scim+json")
        .header(header::ACCEPT, "application/scim+json")
        .body(Body::from(search_body))
        .unwrap();
    let response = app.oneshot(denied_search).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.headers()[header::WWW_AUTHENTICATE],
        r#"Bearer realm="qid", error="insufficient_scope", scope="scim.read""#
    );
}

fn configure_policy_bundle(config: &mut QidConfig, state_dir: &Path, mode: &str) {
    std::fs::create_dir_all(state_dir.join("policies")).expect("policy directory");
    std::fs::write(
        state_dir.join("policies/authenticated-read.json"),
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "allow-qpx-e2e",
                "type": "allow",
                "action": "forward.direct",
                "resource_host": "*"
            }]
        })
        .to_string(),
    )
    .expect("policy file");
    config.realms[0].policy.bundles = vec![qid_core::config::PolicyBundleConfig {
        name: "authenticated-read".to_string(),
        source: "file://policies/authenticated-read.json".to_string(),
        mode: mode.to_string(),
    }];
}

#[cfg(feature = "otel-otlp")]
#[tokio::test]
async fn https_tracing_uses_the_daemon_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut config = ObservabilityConfig::default();
    config.tracing.endpoint = Some("https://localhost:4317".into());
    let logging = qid_observability::init_logging(&config).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), logging.shutdown())
        .await
        .unwrap()
        .unwrap();
}

fn network_aaa_config(auth_bind: String) -> QidConfig {
    let mut config = minimal_config();
    config.profile = DeploymentProfile::NetworkAaa;
    let network_aaa = &mut config.realms[0].protocols.network_aaa;
    network_aaa.radius = true;
    network_aaa.radius_authentication_bind = Some(auth_bind);
    network_aaa.shared_secret = Some("0123456789abcdef".to_string());
    config
}

async fn test_repo(name: &str) -> (TempDir, Arc<AnyRepository>) {
    let state_dir = test_state_dir(name);
    let store_path = state_dir.path().join("store.json");
    let repo = Arc::new(
        AnyRepository::connect(store_path.to_str().expect("valid store path"))
            .await
            .expect("repository should initialize"),
    );
    (state_dir, repo)
}

fn scim_auth_test_config() -> QidConfig {
    let mut config = minimal_config();
    let realm = &mut config.realms[0];
    realm.protocols.scim.enabled = true;
    realm.protocols.scim.cursor_secret = Some("0123456789abcdef0123456789abcdef".into());
    realm.protocols.oauth.resource_servers = vec![
        serde_json::from_value(json!({
            "audience": "scim-api",
            "scopes": ["scim.read", "scim.write"],
        }))
        .unwrap(),
    ];
    config
}

fn scim_test_access_token(
    jti: &str,
    realm_id: &str,
    scopes: &[&str],
    audience: &str,
    now: u64,
    lifetime_seconds: u64,
) -> AccessToken {
    AccessToken {
        jti: jti.into(),
        family_id: None,
        user_id: "test-user".into(),
        client_id: "test-client".into(),
        client_registration_id: None,
        realm_id: realm_id.into(),
        pairwise_subject: None,
        scopes: scopes.iter().map(|scope| (*scope).into()).collect(),
        audience: vec![audience.into()],
        resource: Vec::new(),
        authorization_details: None,
        cnf: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        nonce: None,
        sender_constraint: None,
        token_format: TokenFormat::Opaque,
        expires_at: now + lifetime_seconds,
        revoked: false,
        issued_at: now,
    }
}

#[tokio::test]
async fn request_id_is_echoed_on_early_rejection() {
    use qid_crypto::LocalSigner;
    use tower::ServiceExt;

    let config = minimal_config();
    let (_state_dir, repo) = test_repo("request-id-early-rejection").await;
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state: AppState = Arc::new(
        SharedState::new(config.clone(), repo, signer, json!({})).expect("state should initialize"),
    );
    let app = with_http_middleware(
        Router::<AppState>::new().route("/health", get(|| async { "ok" })),
        &config,
        state,
    );

    let request = axum::http::Request::builder()
        .method("GET")
        .uri("/health")
        .header("early-data", "1")
        .header("x-request-id", "req+daemon/reject")
        .body(axum::body::Body::empty())
        .expect("request");
    let response = app.oneshot(request).await.expect("response");

    assert_eq!(response.status(), axum::http::StatusCode::TOO_EARLY);
    assert_eq!(
        response
            .headers()
            .get("early-data")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        response
            .headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok()),
        Some("req+daemon/reject")
    );
}

fn free_udp_bind() -> Option<String> {
    let socket = match std::net::UdpSocket::bind("127.0.0.1:0") {
        Ok(socket) => socket,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return None,
        Err(error) => panic!("free UDP port: {error}"),
    };
    Some(socket.local_addr().expect("local UDP address").to_string())
}

fn rcgen_self_signed_cert_b64(key_pair: &rcgen::KeyPair, domain: &str) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut params = rcgen::CertificateParams::new(vec![domain.to_string()]).expect("cert params");
    params.distinguished_name = rcgen::DistinguishedName::new();
    let cert = params.self_signed(key_pair).expect("self-signed cert");
    STANDARD.encode(cert.der())
}

fn es256_cert_and_jwk(domain: &str, kid: &str) -> (String, String, qid_crypto::jwk::Jwk) {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("es256 key");
    let private_pem = key_pair.serialize_pem();
    let cert_b64 = rcgen_self_signed_cert_b64(&key_pair, domain);
    let jwk = qid_crypto::jwk::es256_jwk_from_pem(kid, &private_pem).expect("es256 jwk");
    (cert_b64, private_pem, jwk)
}

fn eddsa_cert_and_jwk(domain: &str, kid: &str) -> (String, String, qid_crypto::jwk::Jwk) {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("eddsa key");
    let private_pem = key_pair.serialize_pem();
    let cert_b64 = rcgen_self_signed_cert_b64(&key_pair, domain);
    let jwk = qid_crypto::jwk::eddsa_jwk_from_pem(kid, &private_pem).expect("eddsa jwk");
    (cert_b64, private_pem, jwk)
}

fn oid4vp_test_config_with_x5c(x5c: Vec<String>) -> QidConfig {
    let mut config = minimal_config();
    let mut issuer = config.realms[0].clone();
    issuer.id = "issuer".to_string();
    issuer.issuer = "https://id.example.com/realms/issuer".to_string();
    config.realms[0].protocols.vc.verifier.enabled = true;
    config.realms[0].protocols.vc.verifier.client_id =
        Some("x509_san_dns:verifier.example.com".to_string());
    config.realms[0].protocols.vc.verifier.verifier_key_ref = Some("vc-verifier".to_string());
    config.realms[0].protocols.vc.verifier.x5c = x5c;
    config.realms[0].protocols.vc.verifier.issuer_realm_id = Some("issuer".to_string());
    config.realms[0].protocols.vc.verifier.vct =
        Some("https://id.example.com/vc/v1/types/qid_identity/v1".to_string());
    config.realms[0].protocols.vc.verifier.requested_claims = vec!["email".to_string()];
    config.realms[0].protocols.vc.verifier.request_uri_base =
        Some("https://id.example.com/vc/v1/verifier/request".to_string());
    config.realms[0].protocols.vc.verifier.response_uri =
        Some("https://verifier.example.com/direct_post".to_string());
    config.realms[0].protocols.vc.verifier.session_ttl_seconds = Some(600);
    config.realms[0].protocols.vc.verifier.request_audience =
        Some("api://qid/vc-verifier-request".to_string());
    config.realms[0]
        .protocols
        .vc
        .verifier
        .max_presentation_bytes = Some(65_536);
    config.realms[0]
        .protocols
        .vc
        .verifier
        .key_binding_max_age_seconds = Some(300);
    config.realms[0].protocols.vc.verifier.clock_skew_seconds = Some(60);
    config.realms[0].protocols.vc.verifier.client_metadata = Some(json!({
        "vp_formats_supported": {"dc+sd-jwt": {
            "sd-jwt_alg_values": ["ES256", "EdDSA", "RS256"],
            "kb-jwt_alg_values": ["ES256", "EdDSA", "RS256"]
        }}
    }));
    config.realms.push(issuer);
    config
}

mod keys;
mod runtime;
mod startup;
