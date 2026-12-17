use super::signing_material::{
    initialize_signing_material, validate_vc_verifier_signing_material,
    verifier_leaf_key_matches_jwk,
};
use super::*;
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

#[test]
fn file_storage_distributed_cache_warning_detection() {
    let mut config = minimal_config();
    config.ops.cache.kind = "redis".to_string();
    config.ops.cache.endpoints = vec!["redis://127.0.0.1:6379".to_string()];
    config.storage.primary.r#type = "file".to_string();

    assert!(file_storage_uses_distributed_cache(
        &config,
        "/var/lib/qid/store.json"
    ));

    config.storage.primary.r#type = "sqlite".to_string();
    assert!(!file_storage_uses_distributed_cache(
        &config,
        "sqlite:/var/lib/qid/qid.db"
    ));

    config.ops.cache.kind = "disabled".to_string();
    assert!(!file_storage_uses_distributed_cache(
        &config,
        "/var/lib/qid/store.json"
    ));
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

#[test]
fn oid4vp_signing_material_requires_supported_request_and_issuer_algorithms() {
    let (cert_b64, request_pem, request_jwk) =
        es256_cert_and_jwk("verifier.example.com", "request");
    let config = oid4vp_test_config_with_x5c(vec![cert_b64]);

    let issuer_key = qid_crypto::jwk::generate_es256("issuer").unwrap();
    let request_signer: Arc<dyn Signer> =
        Arc::new(qid_crypto::LocalSigner::from_ec_pem("request", request_pem.as_bytes()).unwrap());
    let issuer_signer: Arc<dyn Signer> = Arc::new(
        qid_crypto::LocalSigner::from_ec_pem("issuer", issuer_key.private_pem.as_bytes()).unwrap(),
    );
    let issuer_signers = BTreeMap::from([("issuer".to_string(), issuer_signer.clone())]);
    let verifier_signers = BTreeMap::from([("corp".to_string(), request_signer.clone())]);
    let verifier_jwks = BTreeMap::from([("corp".to_string(), request_jwk.clone())]);
    validate_vc_verifier_signing_material(
        &config,
        &issuer_signers,
        &verifier_signers,
        &verifier_jwks,
    )
    .unwrap();

    let unsupported: Arc<dyn Signer> = Arc::new(qid_crypto::LocalSigner::from_secret(
        "request",
        b"test secret",
    ));
    let invalid_verifier = BTreeMap::from([("corp".to_string(), unsupported.clone())]);
    // Unsupported signer fails even when the JWK map still matches the leaf.
    assert!(
        validate_vc_verifier_signing_material(
            &config,
            &issuer_signers,
            &invalid_verifier,
            &verifier_jwks,
        )
        .is_err()
    );
    let invalid_issuer = BTreeMap::from([("issuer".to_string(), unsupported)]);
    assert!(
        validate_vc_verifier_signing_material(
            &config,
            &invalid_issuer,
            &verifier_signers,
            &verifier_jwks,
        )
        .is_err()
    );

    let mut bad_metadata = config.clone();
    bad_metadata.realms[0].protocols.vc.verifier.client_metadata = Some(json!({
        "vp_formats_supported": {"dc+sd-jwt": {
            "sd-jwt_alg_values": ["EdDSA"],
            "kb-jwt_alg_values": ["ES256"]
        }}
    }));
    assert!(
        validate_vc_verifier_signing_material(
            &bad_metadata,
            &issuer_signers,
            &verifier_signers,
            &verifier_jwks,
        )
        .is_err()
    );
}

#[test]
fn oid4vp_verifier_leaf_binding_matches_active_key() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    // ES256: matching leaf passes, mismatched key fails.
    let (cert_b64, request_pem, request_jwk) =
        es256_cert_and_jwk("verifier.example.com", "request");
    let config = oid4vp_test_config_with_x5c(vec![cert_b64.clone()]);
    let request_signer: Arc<dyn Signer> =
        Arc::new(qid_crypto::LocalSigner::from_ec_pem("request", request_pem.as_bytes()).unwrap());
    let issuer_key = qid_crypto::jwk::generate_es256("issuer").unwrap();
    let issuer_signer: Arc<dyn Signer> = Arc::new(
        qid_crypto::LocalSigner::from_ec_pem("issuer", issuer_key.private_pem.as_bytes()).unwrap(),
    );
    let issuer_signers = BTreeMap::from([("issuer".to_string(), issuer_signer)]);
    let verifier_signers = BTreeMap::from([("corp".to_string(), request_signer)]);
    let verifier_jwks = BTreeMap::from([("corp".to_string(), request_jwk.clone())]);
    validate_vc_verifier_signing_material(
        &config,
        &issuer_signers,
        &verifier_signers,
        &verifier_jwks,
    )
    .unwrap();

    // Signer mismatch: same cert, different active JWK fails closed.
    let (_, _, other_jwk) = es256_cert_and_jwk("verifier.example.com", "other");
    let mismatched_jwks = BTreeMap::from([("corp".to_string(), other_jwk)]);
    let err = validate_vc_verifier_signing_material(
        &config,
        &issuer_signers,
        &verifier_signers,
        &mismatched_jwks,
    )
    .expect_err("signer mismatch must fail");
    assert!(
        err.to_string().contains("does not match"),
        "mismatch must be actionable, got: {err}"
    );

    // Malformed DER fails closed without exposing key material.
    let mut malformed = config.clone();
    malformed.realms[0].protocols.vc.verifier.x5c = vec![STANDARD.encode(b"not a DER certificate")];
    assert!(
        validate_vc_verifier_signing_material(
            &malformed,
            &issuer_signers,
            &verifier_signers,
            &verifier_jwks,
        )
        .is_err()
    );

    // EdDSA: matching leaf passes, mismatched key fails.
    let (eddsa_b64, eddsa_pem, eddsa_jwk) =
        eddsa_cert_and_jwk("verifier.example.com", "eddsa-request");
    let eddsa_config = oid4vp_test_config_with_x5c(vec![eddsa_b64]);
    let eddsa_signer: Arc<dyn Signer> = Arc::new(
        qid_crypto::LocalSigner::from_eddsa_pem("eddsa-request", eddsa_pem.as_bytes()).unwrap(),
    );
    let eddsa_signers = BTreeMap::from([("corp".to_string(), eddsa_signer.clone())]);
    let eddsa_jwks = BTreeMap::from([("corp".to_string(), eddsa_jwk)]);
    validate_vc_verifier_signing_material(
        &eddsa_config,
        &issuer_signers,
        &eddsa_signers,
        &eddsa_jwks,
    )
    .unwrap();
    let (_, _, other_eddsa_jwk) = eddsa_cert_and_jwk("verifier.example.com", "other-eddsa");
    let mismatched_eddsa = BTreeMap::from([("corp".to_string(), other_eddsa_jwk)]);
    assert!(
        validate_vc_verifier_signing_material(
            &eddsa_config,
            &issuer_signers,
            &eddsa_signers,
            &mismatched_eddsa,
        )
        .is_err()
    );

    // RS256 (KMS-style public JWK): matching leaf passes, mismatched key fails.
    struct Rs256StubSigner;
    impl Signer for Rs256StubSigner {
        fn sign(&self, _claims: &qid_core::jwt::JwtClaims) -> anyhow::Result<String> {
            anyhow::bail!("stub signer does not sign")
        }
        fn sign_with_typ(
            &self,
            _claims: &qid_core::jwt::JwtClaims,
            _typ: &str,
        ) -> anyhow::Result<String> {
            anyhow::bail!("stub signer does not sign")
        }
        fn decode_signature_only(
            &self,
            _token: &str,
        ) -> anyhow::Result<qid_core::jwt::TokenData<qid_core::jwt::JwtClaims>> {
            anyhow::bail!("stub signer does not verify")
        }
        fn decode_with_aud(
            &self,
            _token: &str,
            _expected_audience: &str,
        ) -> anyhow::Result<qid_core::jwt::TokenData<qid_core::jwt::JwtClaims>> {
            anyhow::bail!("stub signer does not verify")
        }
        fn algorithm(&self) -> &'static str {
            "RS256"
        }
    }
    let rsa_cert_b64 = "MIIDQDCCAiigAwIBAgIUeQBE02ifYcLJl5nIFHWorLTB9RwwDQYJKoZIhvcNAQELBQAwHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wHhcNMjYxMjExMTczMTAxWhcNMzYxMjA4MTczMTAxWjAfMR0wGwYDVQQDDBR2ZXJpZmllci5leGFtcGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJEQPC0IV1rUL/L0us0Pomn4RgqjCVRkILn2KkpzVWHa7l2erd7QSfNY0+o5lLWVWYJQmBTGGyl/AFiGPNuZ5N4nIOuCBMungiGNWZmKYknLxqbR19BVv+u4U8TLTHJ0LAh0MJetvRqsKEkRWN/3UmygkHuQGsnbpzIaH8r125kg4G/pmXNzwcW58ysKLv3Ndc6xJR3j/Tli7iu0QoSPNrGSgyY1ZAovArtozHU15D35yTTQS21vSzVQSv8IgIZdNX3lNGxlhKj6F1O0gK4SheR1S0yHNdgLeyi3Ps88LBoqmDGpuM8n7gUkZFuBgMLg8O5YC2A3dFKmSgSRIn/4AI8CAwEAAaN0MHIwHQYDVR0OBBYEFArG1dMMOkdGinOU+UiEI0S87WfGMB8GA1UdIwQYMBaAFArG1dMMOkdGinOU+UiEI0S87WfGMA8GA1UdEwEB/wQFMAMBAf8wHwYDVR0RBBgwFoIUdmVyaWZpZXIuZXhhbXBsZS5jb20wDQYJKoZIhvcNAQELBQADggEBAE1uGFDZNwfEuIlDkC7ZxuH42m8R4xnDSzgpBHFkKAGvgCIEuP+gZ2JtCxS31KJKpW7qE7m+H4YN9/hu/Ie/Ni4sixVUKtXeA9oMmSFNVGQiXk0RNm9GyjUCQRcyLs16mQkv6FQm58LFBHyTGiLQDJgM+/85UEo5iSxi/at/lXD1Lp1LHIgXpx3HIkQasoE7bokIxREZ8n9IaqZGtMppEU2lcLKAC/u15uE7ydmeYkfh4fIwuJeuZz+cPenKH5BPe0bes/2IIQXqWApJgp2VeQT3P0rGlVHLqqV/bOS7SNhTwAuqJN8hHfPVhd2LDt3/CTggBQbJcsT7y+lUU/ZCJhg=";
    let rsa_n = "kRA8LQhXWtQv8vS6zQ-iafhGCqMJVGQgufYqSnNVYdruXZ6t3tBJ81jT6jmUtZVZglCYFMYbKX8AWIY825nk3icg64IEy6eCIY1ZmYpiScvGptHX0FW_67hTxMtMcnQsCHQwl629GqwoSRFY3_dSbKCQe5AaydunMhofyvXbmSDgb-mZc3PBxbnzKwou_c11zrElHeP9OWLuK7RChI82sZKDJjVkCi8Cu2jMdTXkPfnJNNBLbW9LNVBK_wiAhl01feU0bGWEqPoXU7SArhKF5HVLTIc12At7KLc-zzwsGiqYMam4zyfuBSRkW4GAwuDw7lgLYDd0UqZKBJEif_gAjw";
    let rsa_jwk = qid_crypto::jwk::Jwk {
        kty: "RSA".to_string(),
        crv: None,
        x: None,
        y: None,
        n: Some(rsa_n.to_string()),
        e: Some("AQAB".to_string()),
        kid: "rsa-request".to_string(),
        use_: Some("sig".to_string()),
        alg: Some("RS256".to_string()),
    };
    let rsa_config = oid4vp_test_config_with_x5c(vec![rsa_cert_b64.to_string()]);
    // KMS-style: the request signer is the configured public JWK's algorithm
    // view; key match is enforced through the JWK map.
    let rsa_signer: Arc<dyn Signer> = Arc::new(Rs256StubSigner);
    let rsa_signers = BTreeMap::from([("corp".to_string(), rsa_signer.clone())]);
    let rsa_jwks = BTreeMap::from([("corp".to_string(), rsa_jwk.clone())]);
    validate_vc_verifier_signing_material(&rsa_config, &issuer_signers, &rsa_signers, &rsa_jwks)
        .unwrap();
    assert!(verifier_leaf_key_matches_jwk(
        &STANDARD.decode(rsa_cert_b64).expect("rsa der"),
        &rsa_jwk
    ));
    let mut wrong_rsa_jwk = rsa_jwk.clone();
    wrong_rsa_jwk.n = Some("AQAB".to_string());
    assert!(!verifier_leaf_key_matches_jwk(
        &STANDARD.decode(rsa_cert_b64).expect("rsa der"),
        &wrong_rsa_jwk
    ));
    let wrong_rsa_jwks = BTreeMap::from([("corp".to_string(), wrong_rsa_jwk)]);
    assert!(
        validate_vc_verifier_signing_material(
            &rsa_config,
            &issuer_signers,
            &rsa_signers,
            &wrong_rsa_jwks,
        )
        .is_err()
    );
    // Key-type mismatch (RSA leaf with ES256 JWK) must also fail.
    let rsa_mismatch_jwks = BTreeMap::from([("corp".to_string(), request_jwk)]);
    assert!(
        validate_vc_verifier_signing_material(
            &rsa_config,
            &issuer_signers,
            &rsa_signers,
            &rsa_mismatch_jwks,
        )
        .is_err()
    );
}

#[test]
fn oid4vp_verifier_leaf_binding_accepts_compressed_p256_point() {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };

    // Self-signed P-256 x5c fixture with a compressed SPKI point and DNS SAN.
    const CERT: &str = "MIIBlTCCATygAwIBAgIUdcRSlmPandPGv7aIlBjTUj22l38wCgYIKoZIzj0EAwIwHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wIBcNMjYxMjExMTkzODMwWhgPMjEyNjExMTcxOTM4MzBaMB8xHTAbBgNVBAMMFHZlcmlmaWVyLmV4YW1wbGUuY29tMDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgADz/tFsyCO0CiRmAZGnNp6d7lh6b36iMROIp0QfK5Un3WjdDByMB0GA1UdDgQWBBRmULJTzPA6M3Guo8JZGfi+8jqE9TAfBgNVHSMEGDAWgBRmULJTzPA6M3Guo8JZGfi+8jqE9TAPBgNVHRMBAf8EBTADAQH/MB8GA1UdEQQYMBaCFHZlcmlmaWVyLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0cAMEQCIEQDV/dsfptuPjpQZCNribyYY3S/OT8BJnfe0AnhBjovAiAOO8mvoxI/N/BoMq3V2zbOhMP4SbpGOiX64uHG8/psMA==";
    let certificate = STANDARD
        .decode(CERT)
        .expect("compressed certificate fixture");
    let (remaining, parsed) =
        x509_parser::parse_x509_certificate(&certificate).expect("certificate parses");
    assert!(remaining.is_empty());
    let x509_parser::public_key::PublicKey::EC(point) = parsed.public_key().parsed().unwrap()
    else {
        panic!("fixture must have an EC public key");
    };
    let point = point.data().to_vec();
    assert_eq!(point.len(), 33);
    assert!(point[0] == 0x02 || point[0] == 0x03);
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).expect("valid P-256 point");
    let normalized = key.to_sec1_point(false);
    let (Some(x), Some(y)) = (normalized.x(), normalized.y()) else {
        panic!("P-256 coordinates must be present");
    };
    let jwk = qid_crypto::jwk::Jwk {
        kty: "EC".to_string(),
        crv: Some("P-256".to_string()),
        x: Some(URL_SAFE_NO_PAD.encode(x)),
        y: Some(URL_SAFE_NO_PAD.encode(y)),
        n: None,
        e: None,
        kid: "compressed-test".to_string(),
        use_: None,
        alg: Some("ES256".to_string()),
    };
    assert!(verifier_leaf_key_matches_jwk(&certificate, &jwk));

    // Test altered points in place: this helper checks only SPKI key
    // binding, not certificate signatures or trust paths.
    fn with_replaced_point(certificate: &[u8], previous: &[u8], next: &[u8]) -> Vec<u8> {
        assert_eq!(previous.len(), next.len());
        let mut matches = certificate
            .windows(previous.len())
            .enumerate()
            .filter(|(_, bytes)| *bytes == previous);
        let (offset, _) = matches.next().expect("SPKI point occurs in certificate");
        assert!(matches.next().is_none(), "SPKI point must be unique");
        let mut changed = certificate.to_vec();
        changed[offset..offset + next.len()].copy_from_slice(next);
        changed
    }

    let (_, _, other_jwk) = es256_cert_and_jwk("verifier.example.com", "other");
    assert!(!verifier_leaf_key_matches_jwk(&certificate, &other_jwk));

    for prefix in [0x04, 0x05, 0x06] {
        let mut malformed = point.clone();
        malformed[0] = prefix;
        let changed = with_replaced_point(&certificate, &point, &malformed);
        assert!(!verifier_leaf_key_matches_jwk(&changed, &jwk));
    }

    let mut off_curve = None;
    for delta in 1u16..=255 {
        let mut candidate = point.clone();
        candidate[0] = 0x02;
        candidate[32] = candidate[32].wrapping_add(delta as u8);
        if p256::ecdsa::VerifyingKey::from_sec1_bytes(&candidate).is_err() {
            off_curve = Some(candidate);
            break;
        }
    }
    let off_curve = off_curve.expect("compressed off-curve test point");
    let changed = with_replaced_point(&certificate, &point, &off_curve);
    assert!(!verifier_leaf_key_matches_jwk(&changed, &jwk));

    let p384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("P-384 key");
    let wrong_curve = STANDARD
        .decode(rcgen_self_signed_cert_b64(&p384, "verifier.example.com"))
        .expect("P-384 certificate");
    assert!(!verifier_leaf_key_matches_jwk(&wrong_curve, &jwk));
}

#[test]
fn default_local_signer_writes_es256_key_path() {
    let config = minimal_config();
    let state_dir = test_state_dir("default");

    let material =
        initialize_signing_material(&config, state_dir.path()).expect("signing material failed");

    assert!(state_dir.path().join("signing-key.pem").exists());
    assert_eq!(material.signer.algorithm(), "ES256");
    assert_eq!(material.jwks["keys"][0]["kid"], "default");
}

#[test]
fn audit_keyrings_never_supply_primary_tokens_or_jwks() {
    let mut config = minimal_config();
    let audit_jwk = generate_es256("ha-audit").unwrap().public_jwk;
    config.crypto.keyrings.push(KeyringConfig {
        name: "ha-audit".into(),
        realm_id: Some("corp".into()),
        purposes: vec!["audit_log".into()],
        signer: SignerConfig {
            r#type: "kms".into(),
            // Cannot reach AWS even if a regression attempts to connect to this ring.
            uri: Some("aws-kms://invalid-test-key-id".into()),
            public_jwk: Some(serde_json::to_value(audit_jwk).unwrap()),
            ..Default::default()
        },
        rotation: Default::default(),
    });
    let token_ring = KeyringConfig {
        name: "ha-oidc".into(),
        realm_id: Some("corp".into()),
        purposes: Vec::new(), // Exercise the first eligible ring fallback.
        signer: Default::default(),
        rotation: Default::default(),
    };
    for token_ring in [None, Some(token_ring)] {
        let kid = match token_ring {
            Some(ring) => {
                config.crypto.keyrings.push(ring);
                "ha-oidc"
            }
            None => "default",
        };
        let state_dir = test_state_dir(kid);
        let material = initialize_signing_material(&config, state_dir.path()).unwrap();
        let keys = material.jwks["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0]["kid"], kid);
        let claims =
            serde_json::from_value(json!({"exp": qid_core::util::now_seconds() + 600})).unwrap();
        let token = material.signer.sign(&claims).unwrap();
        let token_data = material.signer.decode_signature_only(&token).unwrap();
        assert_eq!(token_data.header.kid.as_deref(), Some(kid));
    }
}

#[test]
fn dedicated_audit_rings_stay_out_while_mixed_rings_remain_available() {
    // A dedicated single-purpose audit ring never supplies tokens or JWKS,
    // while a mixed-purpose ring keeps its pre-existing token use. The
    // worker rejects the mixed ring for audit signing because audit
    // requires a dedicated key.
    let audit_jwk = generate_es256("ha-audit").unwrap().public_jwk;
    let dedicated = KeyringConfig {
        name: "ha-audit".into(),
        realm_id: Some("corp".into()),
        purposes: vec!["audit_log".into()],
        signer: SignerConfig {
            r#type: "kms".into(),
            // Cannot reach AWS even if a regression attempts to connect to this ring.
            uri: Some("aws-kms://invalid-test-key-id".into()),
            public_jwk: Some(serde_json::to_value(audit_jwk).unwrap()),
            ..Default::default()
        },
        rotation: Default::default(),
    };
    let mixed = KeyringConfig {
        name: "ha-mixed".into(),
        realm_id: Some("corp".into()),
        purposes: vec!["audit_log".into(), "oidc_token".into()],
        signer: Default::default(),
        rotation: Default::default(),
    };
    for order in ["dedicated-first", "mixed-first"] {
        let mut config = minimal_config();
        // Exercise both orderings, including an audit ring preceding the token ring.
        if order == "dedicated-first" {
            config.crypto.keyrings.push(dedicated.clone());
            config.crypto.keyrings.push(mixed.clone());
        } else {
            config.crypto.keyrings.push(mixed.clone());
            config.crypto.keyrings.push(dedicated.clone());
        }
        let state_dir = test_state_dir(order);
        let material = initialize_signing_material(&config, state_dir.path()).unwrap();
        let kids: Vec<&str> = material.jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key["kid"].as_str().unwrap())
            .collect();
        assert_eq!(kids, vec!["ha-mixed"], "order {order}");
        let claims =
            serde_json::from_value(json!({"exp": qid_core::util::now_seconds() + 600})).unwrap();
        let token = material.signer.sign(&claims).unwrap();
        let token_data = material.signer.decode_signature_only(&token).unwrap();
        assert_eq!(token_data.header.kid.as_deref(), Some("ha-mixed"));
    }
}

#[test]
fn configured_local_eddsa_keyring_is_used() {
    let mut config = minimal_config();
    config.crypto.default_alg = "EdDSA".to_string();
    config.crypto.keyrings = vec![KeyringConfig {
        name: "corp-main".to_string(),
        realm_id: Some("corp".to_string()),
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig::default(),
        rotation: RotationConfig::default(),
    }];
    let state_dir = test_state_dir("eddsa");

    let material =
        initialize_signing_material(&config, state_dir.path()).expect("signing material failed");

    assert!(
        state_dir
            .path()
            .join("signing-key-corp-main-EdDSA.pem")
            .exists()
    );
    assert_eq!(material.signer.algorithm(), "EdDSA");
    assert_eq!(material.jwks["keys"][0]["kid"], "corp-main");
    assert_eq!(material.jwks["keys"][0]["alg"], "EdDSA");
    assert!(material.pep_assertion_signers.is_empty());
}

#[test]
fn vc_keys_are_realm_isolated_and_published_without_changing_primary() {
    let mut config = minimal_config();
    config.crypto.default_alg = "EdDSA".into();
    let mut second = config.realms[0].clone();
    second.id = "wallet".into();
    second.issuer = "https://id.example.com/realms/wallet".into();
    config.realms.push(second);
    for realm in &mut config.realms {
        let name = format!("{}-vc", realm.id);
        realm.protocols.vc.issuer_key_ref = Some(name.clone());
        config.crypto.keyrings.push(KeyringConfig {
            name,
            realm_id: Some(realm.id.clone()),
            purposes: vec!["other:vc_issuer".into()],
            signer: Default::default(),
            rotation: Default::default(),
        });
    }
    config.crypto.keyrings.push(KeyringConfig {
        name: "oidc-primary".into(),
        realm_id: None,
        purposes: vec!["oidc_token".into()],
        signer: Default::default(),
        rotation: Default::default(),
    });
    let state_dir = test_state_dir("vc-realms");
    let material = initialize_signing_material(&config, state_dir.path()).unwrap();
    let claims: qid_core::jwt::JwtClaims =
        serde_json::from_value(json!({"iss": "test", "exp": qid_core::util::now_seconds() + 600}))
            .unwrap();
    let primary_token = material.signer.sign(&claims).unwrap();
    assert_eq!(
        material
            .signer
            .decode_signature_only(&primary_token)
            .unwrap()
            .header
            .kid
            .as_deref(),
        Some("oidc-primary")
    );
    for realm in &config.realms {
        let signer = &material.vc_issuer_signers[&realm.id];
        assert!(signer.decode_signature_only(&primary_token).is_err());
        let token = signer.sign(&claims).unwrap();
        assert!(material.signer.decode_signature_only(&token).is_err());
        let key = material.jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["kid"] == format!("{}-vc", realm.id))
            .unwrap();
        let jwk = serde_json::from_value(key.clone()).unwrap();
        qid_crypto::jwt::verify_jwt_signature_with_jwk(&token, &jwk, "EdDSA").unwrap();
        for (other, signer) in &material.vc_issuer_signers {
            if other != &realm.id {
                assert!(signer.decode_signature_only(&token).is_err());
            }
        }
    }
    // Missing/ambiguous references fail before creating or loading any keys.
    config.realms[0].protocols.vc.issuer_key_ref = Some("missing".into());
    assert!(initialize_signing_material(&config, state_dir.path()).is_err());
    config.realms[0].protocols.vc.issuer_key_ref = Some("corp-vc".into());
    config.crypto.keyrings[1].name = "corp/vc".into();
    config.crypto.keyrings[0].name = "corp_vc".into();
    config.realms[0].protocols.vc.issuer_key_ref = Some("corp_vc".into());
    config.realms[1].protocols.vc.issuer_key_ref = Some("corp/vc".into());
    assert!(
        initialize_signing_material(&config, state_dir.path())
            .err()
            .unwrap()
            .to_string()
            .contains("same local key path")
    );
    config.crypto.keyrings[0].name = "Corp-vc".into();
    config.crypto.keyrings[1].name = "corp-vc".into();
    config.realms[0].protocols.vc.issuer_key_ref = Some("Corp-vc".into());
    config.realms[1].protocols.vc.issuer_key_ref = Some("corp-vc".into());
    assert!(
        initialize_signing_material(&config, state_dir.path())
            .err()
            .unwrap()
            .to_string()
            .contains("same local key path")
    );
}

#[test]
fn configured_pep_assertion_keyring_is_loaded_as_realm_signer_and_published() {
    let mut config = minimal_config();
    config.crypto.default_alg = "EdDSA".to_string();
    config.crypto.keyrings = vec![
        KeyringConfig {
            name: "corp-main".to_string(),
            realm_id: Some("corp".to_string()),
            purposes: vec!["oidc_token".to_string()],
            signer: SignerConfig::default(),
            rotation: RotationConfig::default(),
        },
        KeyringConfig {
            name: "corp-pep-assertion".to_string(),
            realm_id: Some("corp".to_string()),
            purposes: vec!["pep_assertion".to_string()],
            signer: SignerConfig::default(),
            rotation: RotationConfig::default(),
        },
    ];
    let state_dir = test_state_dir("pep-assertion");

    let material =
        initialize_signing_material(&config, state_dir.path()).expect("signing material failed");

    assert_eq!(material.signer.algorithm(), "EdDSA");
    assert!(material.pep_assertion_signers.contains_key("corp"));
    assert_eq!(
        material
            .pep_assertion_signers
            .get("corp")
            .expect("PEP signer")
            .algorithm(),
        "EdDSA"
    );
    let kids = material.jwks["keys"]
        .as_array()
        .expect("jwks keys")
        .iter()
        .filter_map(|key| key.get("kid").and_then(serde_json::Value::as_str))
        .collect::<Vec<_>>();
    assert!(kids.contains(&"corp-main"));
    assert!(kids.contains(&"corp-pep-assertion"));
}

#[test]
fn passphrase_config_writes_encrypted_local_signing_key() {
    let mut config = minimal_config();
    let state_dir = test_state_dir("encrypted-generate");
    let passphrase_path = state_dir.path().join("passphrase.txt");
    std::fs::write(&passphrase_path, "test-passphrase\n").expect("passphrase");
    config.crypto.key_passphrase_file = Some(passphrase_path.display().to_string());

    let material =
        initialize_signing_material(&config, state_dir.path()).expect("signing material failed");

    assert_eq!(material.signer.algorithm(), "ES256");
    assert!(state_dir.path().join("signing-key.pem.enc").exists());
    assert!(!state_dir.path().join("signing-key.pem").exists());
    assert!(state_dir.path().join("signing-key.pub.pem").exists());
    let encrypted = std::fs::read_to_string(state_dir.path().join("signing-key.pem.enc"))
        .expect("encrypted key");
    assert!(!encrypted.contains("PRIVATE KEY"));
}

#[test]
fn encrypted_successor_key_is_published_for_jwks_overlap() {
    let mut config = minimal_config();
    config.crypto.keyrings = vec![KeyringConfig {
        name: "corp-main".to_string(),
        realm_id: Some("corp".to_string()),
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig::default(),
        rotation: RotationConfig::default(),
    }];
    let state_dir = test_state_dir("encrypted-successor");
    let passphrase_path = state_dir.path().join("passphrase.txt");
    std::fs::write(&passphrase_path, "test-passphrase\n").expect("passphrase");
    config.crypto.key_passphrase_file = Some(passphrase_path.display().to_string());

    let protector = PassphraseProtector::new(b"test-passphrase".to_vec()).expect("protector");
    let successor = generate_es256("corp-main-next").expect("successor key");
    let encrypted = protector
        .seal(&successor.private_pem, &successor.kid, "ES256")
        .expect("encrypted successor");
    std::fs::write(
        state_dir
            .path()
            .join("signing-key-corp-main-ES256-corp-main-next.pem.enc"),
        serialize_encrypted_key(&encrypted).expect("successor serialization"),
    )
    .expect("successor key file");

    let material =
        initialize_signing_material(&config, state_dir.path()).expect("signing material failed");
    let kids = material.jwks["keys"]
        .as_array()
        .expect("jwks keys")
        .iter()
        .filter_map(|key| key.get("kid").and_then(serde_json::Value::as_str))
        .collect::<Vec<_>>();

    assert_eq!(material.signer.algorithm(), "ES256");
    assert!(kids.contains(&"corp-main"));
    assert!(kids.contains(&"corp-main-next"));
}

#[test]
fn passphrase_config_migrates_plaintext_local_signing_key() {
    let mut config = minimal_config();
    let state_dir = test_state_dir("encrypted-migrate");
    let passphrase_path = state_dir.path().join("passphrase.txt");
    std::fs::write(&passphrase_path, "test-passphrase\n").expect("passphrase");
    let generated = generate_es256("default").expect("generated key");
    std::fs::write(
        state_dir.path().join("signing-key.pem"),
        &generated.private_pem,
    )
    .expect("plaintext key");
    std::fs::write(
        state_dir.path().join("signing-key.pub.pem"),
        &generated.public_pem,
    )
    .expect("public key");
    config.crypto.key_passphrase_file = Some(passphrase_path.display().to_string());

    let material =
        initialize_signing_material(&config, state_dir.path()).expect("signing material failed");

    assert_eq!(material.signer.algorithm(), "ES256");
    assert!(state_dir.path().join("signing-key.pem.enc").exists());
    assert!(state_dir.path().join("signing-key.pem.bak").exists());
    assert!(!state_dir.path().join("signing-key.pem").exists());
}

#[test]
fn notification_transport_is_absent_without_configuration() {
    let config = minimal_config();
    assert!(
        compose_notification_transport(&config)
            .expect("absent notification composes")
            .is_none()
    );
}

#[test]
fn notification_transport_composes_https_and_rejects_bad_provider() {
    let mut config = minimal_config();
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://hooks.example.com/notify".to_string(),
        timeout_seconds: 5,
        max_concurrent_deliveries: 16,
    });
    assert!(
        compose_notification_transport(&config)
            .expect("https notification composes")
            .is_some()
    );

    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://hooks.example.com/notify".to_string(),
        timeout_seconds: 0,
        max_concurrent_deliveries: 16,
    });
    assert!(compose_notification_transport(&config).is_err());

    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "http://hooks.example.com/notify".to_string(),
        timeout_seconds: 5,
        max_concurrent_deliveries: 16,
    });
    let err = match compose_notification_transport(&config) {
        Ok(_) => panic!("http must fail"),
        Err(err) => err,
    };
    assert!(!err.to_string().contains("secret"));

    for provider in [
        "https://hooks.example.com/notify?access_token=secret",
        "https://hooks.example.com/notify#fragment",
        " https://hooks.example.com/notify",
    ] {
        config.server.notification = Some(qid_core::config::ServerNotificationConfig {
            provider: provider.to_string(),
            timeout_seconds: 5,
            max_concurrent_deliveries: 16,
        });
        assert!(compose_notification_transport(&config).is_err());
    }
}

#[cfg(not(feature = "aws-kms-signer"))]
#[test]
fn remote_signer_configuration_requires_kms_feature_at_startup() {
    let mut config = minimal_config();
    config.crypto.keyrings = vec![KeyringConfig {
        name: "corp-main".to_string(),
        realm_id: Some("corp".to_string()),
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig {
            r#type: "kms".to_string(),
            uri: Some("kms://alias/qid-corp".to_string()),
            public_jwk: Some(serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "y": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "kid": "corp-main",
                "use": "sig",
                "alg": "ES256"
            })),
            timeout_ms: None,
        },
        rotation: RotationConfig::default(),
    }];
    let state_dir = test_state_dir("remote");

    let err = match initialize_signing_material(&config, state_dir.path()) {
        Ok(_) => panic!("remote signer configuration should fail closed"),
        Err(err) => err,
    };

    assert!(err.to_string().contains("aws-kms-signer feature"));
}

#[cfg(feature = "aws-kms-signer")]
#[test]
fn aws_kms_signer_rejects_non_aws_uri_before_sdk_initialization() {
    let mut config = minimal_config();
    config.crypto.keyrings = vec![KeyringConfig {
        name: "corp-main".to_string(),
        realm_id: Some("corp".to_string()),
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig {
            r#type: "kms".to_string(),
            uri: Some("kms://alias/qid-corp".to_string()),
            public_jwk: Some(serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "y": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "kid": "corp-main",
                "use": "sig",
                "alg": "ES256"
            })),
            timeout_ms: None,
        },
        rotation: RotationConfig::default(),
    }];
    let state_dir = test_state_dir("aws-kms-invalid-uri");

    let err = match initialize_signing_material(&config, state_dir.path()) {
        Ok(_) => panic!("non-AWS KMS URI must fail before SDK initialization"),
        Err(err) => err,
    };

    assert!(format!("{err:#}").contains("aws-kms://"));
    assert!(!format!("{err:#}").contains("AWS KMS region is not configured"));
}

#[test]
fn optional_protocol_route_surfaces_follow_realm_capabilities() {
    let mut config = minimal_config();

    assert_eq!(
        optional_protocol_route_surfaces(&config),
        OptionalProtocolRouteSurfaces::default()
    );

    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].protocols.saml.enabled = true;
    config.realms[0].protocols.scim.enabled = true;
    config.realms[0].protocols.scim.cursor_secret =
        Some("0123456789abcdef0123456789abcdef".to_string());
    config.realms[0].protocols.fedcm.enabled = true;
    config.realms[0].protocols.federation.enabled = true;
    config.realms[0].protocols.oauth.par.enabled = true;

    assert_eq!(
        optional_protocol_route_surfaces(&config),
        OptionalProtocolRouteSurfaces {
            proxy: true,
            saml: true,
            scim: true,
            fedcm: true,
            federation: true,
            par: true,
            ssf: true,
        }
    );
}

#[tokio::test]
async fn shared_signal_shutdown_releases_repository_before_close() {
    use qid_crypto::LocalSigner;

    let (_state_dir, repo) = test_repo("shared-signal-shutdown").await;
    let mut config = minimal_config();
    config.profile = DeploymentProfile::EdgePep;
    assert!(optional_protocol_route_surfaces(&config).ssf);
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret"));
    let state: AppState = Arc::new(
        SharedState::new(config.clone(), repo.clone(), signer, json!({}))
            .expect("state should initialize"),
    );
    let publishers = install_shared_signal_publishers(&config, &state);
    assert_eq!(publishers.len(), 2);
    drop(state);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(RUNTIME_SHUTDOWN_TIMEOUT_SECS);
    for publisher in publishers {
        publisher.shutdown_until(deadline).await;
    }

    assert_eq!(
        Arc::strong_count(&repo),
        1,
        "publishers must release AppState"
    );
    let repo = Arc::try_unwrap(repo).unwrap_or_else(|_| panic!("repository is still referenced"));
    repo.close().await.expect("storage should close cleanly");
}

#[tokio::test]
async fn discovered_par_endpoint_preserves_authorize_parameters() {
    use axum::{
        Form,
        body::{Body, to_bytes},
        http::{Request, StatusCode, Uri, header},
    };
    use qid_core::{
        jwt::decode_jwt_json_part,
        models::{PasswordCredential, Session},
        util::{now_seconds, sha256_base64url},
    };
    use tower::ServiceExt;

    const SECRET: &str = "par-client-fixture";
    const VERIFIER: &str = "par-test-pkce-verifier-123456789012345678901";
    const NONCE: &str = "café + tea";
    const RESOURCE: &str = "https://api.example.com/orders";
    const PASSWORD_ACR: &str = "urn:qid:acr:password";
    const OTHER_ACR: &str = "urn:qid:acr:phishing-resistant";
    const FORM: &str = "application/x-www-form-urlencoded";

    async fn response_json(response: Response) -> serde_json::Value {
        serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap()
    }

    fn jwt_payload(token: &serde_json::Value) -> serde_json::Value {
        decode_jwt_json_part(token.as_str().unwrap().split('.').nth(1).unwrap()).unwrap()
    }

    let mut config = minimal_config();
    config.server.paths.par = "/test/pushed-request".into();
    config.realms[0].protocols.oauth.par.enabled = true;
    config.realms[0].protocols.oauth.resource_servers.push(
        qid_core::config::OAuthResourceServerConfig {
            audience: "orders-api".into(),
            resources: vec![RESOURCE.into()],
            scopes: Vec::new(),
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
    );
    config.realms[0].clients.push(StaticClientConfig {
        client_id: "web".into(),
        id: None,
        client_type: ClientType::Confidential,
        token_endpoint_auth_method: "client_secret_post".into(),
        client_secret: Some(SECRET.into()),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".into()],
        grant_types: vec!["authorization_code".into()],
    });
    let (state_dir, repo) = test_repo("par-authorize").await;
    seed_configured_realms_and_clients(&repo, &config, &state_dir.path().join("qid.yaml"))
        .await
        .unwrap();
    repo.create_user(&User {
        id: "par-user".into(),
        realm_id: "corp".into(),
        email: Some("par@example.com".into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.store_password_credential(&PasswordCredential {
        user_id: "par-user".into(),
        hash: qid_crypto::hash_password_with_params(
            "par-test-password",
            &qid_crypto::Argon2idParams::new(8, 1, 1),
        )
        .unwrap(),
        algorithm: "argon2id".into(),
    })
    .await
    .unwrap();
    let now = now_seconds();
    repo.create_session(&Session {
        id: "par-browser-session".into(),
        realm_id: "corp".into(),
        user_id: "par-user".into(),
        auth_time: now - 60,
        acr: Some(PASSWORD_ACR.into()),
        amr: vec!["pwd".into()],
        idle_expires_at: now + 3600,
        absolute_expires_at: now + 3600,
        revoked: false,
        created_at: now - 60,
        cnf: None,
    })
    .await
    .unwrap();
    let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-tests",
    ));
    let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
    let paths = &state.paths;
    let routes =
        qid_oidc::routes(paths).merge(oauth_routes(paths, config.server.max_dcr_request_bytes));
    let app = merge_optional_protocol_routes(routes, &config, &state).with_state(state.clone());
    let metadata = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server/realms/corp")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metadata.status(), StatusCode::OK);
    let metadata = response_json(metadata).await;
    let par_endpoint = metadata["pushed_authorization_request_endpoint"]
        .as_str()
        .unwrap();
    let authorize_endpoint = metadata["authorization_endpoint"].as_str().unwrap();
    let cookie = format!(
        "{}=par-browser-session",
        state.realm("corp").unwrap().browser_session.cookie_name,
    );
    let essential_acr =
        |acr| json!({"id_token":{"acr":{"essential":true,"value":acr}}}).to_string();
    let push = async |form: bool, overrides: serde_json::Value| {
        let mut params = json!({
            "client_id":"web", "client_secret":SECRET, "response_type":"code",
            "redirect_uri":"https://app.example.com/callback", "scope":"openid profile",
            "nonce":NONCE, "state":NONCE, "code_challenge":sha256_base64url(VERIFIER),
            "code_challenge_method":"S256", "resource":RESOURCE,
            "max_age":u64::MAX, "acr_values":OTHER_ACR, "claims":essential_acr(PASSWORD_ACR)
        });
        params
            .as_object_mut()
            .unwrap()
            .extend(overrides.as_object().unwrap().clone());
        let (content_type, body) = if form {
            let fields: BTreeMap<_, _> = params
                .as_object()
                .unwrap()
                .iter()
                .map(|(name, value)| {
                    (
                        name,
                        value
                            .as_str()
                            .map_or_else(|| value.to_string(), str::to_owned),
                    )
                })
                .collect();
            (
                "application/x-www-form-urlencoded; charset=UTF-8",
                Form(fields).into_response().into_body(),
            )
        } else {
            ("application/json", Body::from(params.to_string()))
        };
        let pushed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(par_endpoint)
                    .header(header::CONTENT_TYPE, content_type)
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = pushed.status();
        let pushed = response_json(pushed).await;
        assert_eq!(status, StatusCode::CREATED, "{pushed}");
        assert!(pushed["expires_in"].as_u64().is_some_and(|ttl| ttl > 0));
        let reference = pushed["request_uri"].as_str().unwrap();
        let stored = state
            .repo
            .get_par_request(reference)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.params_json.get("client_secret").is_none());
        assert!(stored.params_json.get("request_uri").is_none());
        format!("{authorize_endpoint}?client_id=web&request_uri={reference}")
    };
    let authorize = async |uri: String, login: bool| {
        let mut request = Request::builder().uri(uri).header(header::COOKIE, &cookie);
        let body = if login {
            request = request.method("POST").header(header::CONTENT_TYPE, FORM);
            Body::from("email=par%40example.com&password=par-test-password")
        } else {
            Body::empty()
        };
        app.clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    };

    for form in [false, true] {
        // The essential claim matches the session. Voluntary acr_values do not block reuse.
        let authorized = authorize(push(form, json!({})).await, false).await;
        assert_eq!(authorized.status(), StatusCode::TEMPORARY_REDIRECT);
        let location: Uri = authorized.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let code = location
            .query()
            .unwrap()
            .split('&')
            .find_map(|field| field.strip_prefix("code="))
            .unwrap();
        let tokens = app.clone().oneshot(Request::builder().method("POST").uri(&paths.token)
                .header(header::CONTENT_TYPE, FORM).body(Body::from(format!(
                    "grant_type=authorization_code&client_id=web&client_secret={SECRET}&code={code}&code_verifier={VERIFIER}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback"
                ))).unwrap()).await.unwrap();
        let status = tokens.status();
        let tokens = response_json(tokens).await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        assert_eq!(jwt_payload(&tokens["id_token"])["nonce"], NONCE);
        assert_eq!(jwt_payload(&tokens["access_token"])["aud"], "orders-api");

        // Each parameter independently prevents reuse of the same active session.
        for overrides in [
            json!({"prompt":"login"}),
            json!({"max_age":0}),
            json!({"claims":essential_acr(OTHER_ACR)}),
        ] {
            let challenged = authorize(push(form, overrides.clone()).await, false).await;
            assert_eq!(challenged.status(), StatusCode::OK, "{overrides}");
            let login = response_json(challenged).await;
            assert_eq!(login["challenge"], "login_required");
            assert_eq!(login["state"], NONCE);
        }

        // Unlike session reuse, the password flow rejects a mismatched acr_values list.
        let denied = authorize(push(form, json!({})).await, true).await;
        assert_eq!(denied.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = denied.headers()[header::LOCATION].to_str().unwrap();
        assert!(
            location.contains("error=unmet_authentication_requirements"),
            "{location}"
        );
    }
}

/// The `oid4vci-jwt-vc-json` sample's public `wallet-app` completes a
/// PAR-pushed signed request object through authorize to an
/// authorization-code outcome.
///
/// The sample keeps `require_signed_request_object` and
/// `require_pushed_authorization_requests` on, and `wallet-app` stays a
/// public client with no secret: the test provisions an ephemeral ES256
/// wallet key in memory (only its public JWK reaches the seeded client
/// record, mirroring the inline-`jwks` provisioning documented in the
/// sample). The wallet's private key never leaves this test. This covers
/// the PAR/authorize/code path for the sample's flow only; it claims no
/// broader OIDC or OID4VCI conformance.
#[tokio::test]
async fn oid4vci_wallet_app_par_signed_request_object_issues_code() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode, Uri, header},
    };
    use qid_core::{
        jwt::decode_jwt_json_part,
        models::{Session, User},
        tenant::RealmId,
        util::{now_seconds, sha256_base64url},
    };
    use qid_crypto::jwt::sign_es256_jwt_with_jwk_header;
    use tower::ServiceExt;

    const VERIFIER: &str = "wallet-test-pkce-verifier-1234567890123456789";
    const STATE: &str = "wallet-state-123";
    const NONCE: &str = "wallet-nonce-456";
    const FORM: &str = "application/x-www-form-urlencoded";
    const ISSUER: &str = "https://id.example.com/realms/wallet";
    const REDIRECT_URI: &str = "https://wallet.example.com/callback";

    async fn response_json(response: Response) -> serde_json::Value {
        serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap()
    }

    fn jwt_payload(token: &serde_json::Value) -> serde_json::Value {
        decode_jwt_json_part(token.as_str().unwrap().split('.').nth(1).unwrap()).unwrap()
    }

    // Load the shipped sample unchanged: the regression must follow the
    // realm policies the sample declares, not a weakened copy.
    let sample_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../config/usecases/08-verifiable-credentials/oid4vci-jwt-vc-json.yaml");
    let mut config =
        QidConfig::from_files([&sample_path]).expect("OID4VCI sample config must load");
    let realm_index = config
        .realms
        .iter()
        .position(|realm| realm.id == "wallet")
        .expect("sample must declare the wallet realm");
    let realm = &config.realms[realm_index];
    assert!(
        realm
            .protocols
            .oidc
            .authorization_code
            .require_signed_request_object,
        "sample must keep signed request objects required"
    );
    assert!(
        realm.protocols.oauth.require_pushed_authorization_requests,
        "sample must keep pushed authorization requests required"
    );
    assert!(
        realm.protocols.oauth.par.enabled,
        "sample must keep the PAR endpoint enabled"
    );
    let wallet_index = realm
        .clients
        .iter()
        .position(|client| client.client_id == "wallet-app")
        .expect("sample must declare wallet-app");
    let wallet = &realm.clients[wallet_index];
    assert_eq!(wallet.client_type, ClientType::Public);
    assert_eq!(wallet.token_endpoint_auth_method, "none");
    let sample_keys = wallet.jwks["keys"]
        .as_array()
        .expect("sample wallet must declare its public JWK set");
    assert!(
        !sample_keys.is_empty(),
        "sample wallet JWKS placeholder must be replaced with the wallet's public key"
    );
    assert!(
        sample_keys.iter().all(|key| key.get("d").is_none()),
        "sample wallet JWKS must not contain private key material"
    );

    // Provision the ephemeral wallet key in an in-memory sample config
    // before seeding, matching the documented replacement of the public
    // JWK placeholder. Only the public key is configured; the private key
    // stays in this function's memory.
    let wallet_key = generate_es256("wallet-app-test-key").expect("wallet key");
    config.realms[realm_index].clients[wallet_index].jwks = serde_json::json!({
        "keys": [serde_json::to_value(&wallet_key.public_jwk).unwrap()]
    });

    let (_state_dir, repo) = test_repo("oid4vci-wallet-par").await;
    seed_configured_realms_and_clients(&repo, &config, &sample_path)
        .await
        .expect("sample realms and clients must seed");

    let stored = repo
        .get_client_by_client_id(&RealmId::from("wallet"), "wallet-app")
        .await
        .expect("seeded wallet-app lookup")
        .expect("seeded wallet-app must exist");
    assert_eq!(
        stored.jwks["keys"][0]["kid"], "wallet-app-test-key",
        "seeded record must carry the provisioned wallet key"
    );

    repo.create_user(&User {
        id: "wallet-user".into(),
        realm_id: "wallet".into(),
        email: Some("wallet@example.com".into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("wallet user must create");
    let now = now_seconds();
    repo.create_session(&Session {
        id: "wallet-browser-session".into(),
        realm_id: "wallet".into(),
        user_id: "wallet-user".into(),
        auth_time: now - 60,
        acr: Some("urn:qid:acr:password".into()),
        amr: vec!["pwd".into()],
        idle_expires_at: now + 3600,
        absolute_expires_at: now + 3600,
        revoked: false,
        created_at: now - 60,
        cnf: None,
    })
    .await
    .expect("wallet session must create");

    let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-tests",
    ));
    let state = Arc::new(SharedState::new(config.clone(), repo, signer, json!({})).unwrap());
    let paths = &state.paths;
    let routes =
        qid_oidc::routes(paths).merge(oauth_routes(paths, config.server.max_dcr_request_bytes));
    let app = merge_optional_protocol_routes(routes, &config, &state).with_state(state.clone());
    let cookie = format!(
        "{}=wallet-browser-session",
        state.realm("wallet").unwrap().browser_session.cookie_name,
    );

    // A public client pushes with `client_id` alone: any confidential
    // credential must fail.
    let secret_push = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&state.paths.par)
                .header(header::CONTENT_TYPE, FORM)
                .body(Body::from(
                    "client_id=wallet-app&client_secret=not-a-secret&response_type=code",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        secret_push.status(),
        StatusCode::UNAUTHORIZED,
        "{}",
        String::from_utf8_lossy(&to_bytes(secret_push.into_body(), 64 * 1024).await.unwrap())
    );

    // Without the signed request object the realm policy must refuse to
    // push, even for the known public client.
    let bare_push = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&state.paths.par)
                .header(header::CONTENT_TYPE, FORM)
                .body(Body::from(concat!(
                    "client_id=wallet-app&response_type=code",
                    "&redirect_uri=https%3A%2F%2Fwallet.example.com%2Fcallback",
                    "&scope=openid",
                    "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                    "&code_challenge_method=S256",
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bare_push.status(), StatusCode::BAD_REQUEST);
    assert!(
        String::from_utf8_lossy(&to_bytes(bare_push.into_body(), 64 * 1024).await.unwrap())
            .contains("signed request object is required for PAR")
    );

    // The wallet signs its authorization request with the ephemeral key.
    let request_object = sign_es256_jwt_with_jwk_header(
        wallet_key.private_pem.as_bytes(),
        &wallet_key.public_jwk,
        "oauth-authz-req+jwt",
        &serde_json::json!({
            "iss": "wallet-app",
            "sub": "wallet-app",
            "client_id": "wallet-app",
            "aud": ISSUER,
            "exp": now_seconds() + 300,
            "nbf": now_seconds(),
            "iat": now_seconds(),
            "jti": "wallet-request-1",
            "response_type": "code",
            "response_mode": "jwt",
            "redirect_uri": REDIRECT_URI,
            "scope": "openid",
            "resource": "https://id.example.com/vc/v1",
            "state": STATE,
            "nonce": NONCE,
            "code_challenge": sha256_base64url(VERIFIER),
            "code_challenge_method": "S256",
        }),
    )
    .expect("wallet request object must sign");
    let pushed = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&state.paths.par)
                .header(header::CONTENT_TYPE, FORM)
                .body(Body::from(format!(
                    "client_id=wallet-app&request={request_object}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = pushed.status();
    let pushed = response_json(pushed).await;
    assert_eq!(status, StatusCode::CREATED, "{pushed}");
    assert!(pushed["expires_in"].as_u64().is_some_and(|ttl| ttl > 0));
    let request_uri = pushed["request_uri"].as_str().unwrap();
    let stored = state
        .repo
        .get_par_request(request_uri)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.client_id, "wallet-app");
    assert!(stored.params_json.get("client_secret").is_none());
    assert!(
        stored.params_json["request"]
            .as_str()
            .is_some_and(|request| !request.is_empty())
    );

    // Authorize the pushed request with the wallet's session: the flow
    // must complete with an authorization code.
    let authorized = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "{}?client_id=wallet-app&request_uri={request_uri}",
                    state.paths.authorize
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorized.status(), StatusCode::TEMPORARY_REDIRECT);
    let location: Uri = authorized.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    // The sample enables JARM, so the authorization response (including
    // the code) arrives as a signed `response` JWT, not a plain query
    // `code` parameter. The JWT uses unreserved characters only, so the
    // raw query field decodes without URL-unescaping.
    let response = location
        .query()
        .unwrap()
        .split('&')
        .find_map(|field| field.strip_prefix("response="))
        .expect("authorize must issue a JARM response");
    let response_payload = jwt_payload(&serde_json::Value::String(response.to_string()));
    let code = response_payload["code"]
        .as_str()
        .expect("JARM response must carry a code");
    assert!(!code.is_empty());
    assert_eq!(response_payload["state"], STATE);
    assert_eq!(response_payload["iss"], ISSUER);

    // Redeem the code with PKCE as the public client (no secret). The
    // sample's VC resource servers are sender-constrained, so the token
    // request carries a DPoP proof from an ephemeral wallet key; the
    // private key stays in this test.
    let dpop_key = generate_es256("wallet-dpop-key").expect("DPoP key");
    let token_htu = format!(
        "{}{}",
        state.plan.public_base_url.trim_end_matches('/'),
        state.paths.token
    );
    let dpop_proof = |jti: &str, nonce: Option<&str>| {
        let mut claims = serde_json::json!({
            "jti": jti,
            "htm": "POST",
            "htu": token_htu,
            "iat": now_seconds(),
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = serde_json::Value::String(nonce.to_string());
        }
        sign_es256_jwt_with_jwk_header(
            dpop_key.private_pem.as_bytes(),
            &dpop_key.public_jwk,
            "dpop+jwt",
            &claims,
        )
        .expect("DPoP proof must sign")
    };
    let token_body = format!(
        "grant_type=authorization_code&client_id=wallet-app&code={code}&redirect_uri=https%3A%2F%2Fwallet.example.com%2Fcallback&code_verifier={VERIFIER}"
    );
    let redeem = |proof: String| {
        let app = app.clone();
        let token_body = token_body.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&paths.token)
                    .header(header::CONTENT_TYPE, FORM)
                    .header("DPoP", proof)
                    .body(Body::from(token_body))
                    .unwrap(),
            )
            .await
            .unwrap()
        }
    };
    // The sample requires DPoP nonces, so the first proof draws the
    // `use_dpop_nonce` challenge and the retry answers it. Neither
    // attempt may consume the authorization code before proof succeeds.
    let challenged = redeem(dpop_proof("wallet-dpop-1", None)).await;
    assert_eq!(challenged.status(), StatusCode::BAD_REQUEST);
    let nonce = challenged
        .headers()
        .get("DPoP-Nonce")
        .and_then(|value| value.to_str().ok())
        .expect("DPoP nonce challenge header should be present")
        .to_string();
    let tokens = redeem(dpop_proof("wallet-dpop-2", Some(&nonce))).await;
    let status = tokens.status();
    let tokens = response_json(tokens).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert!(
        tokens["access_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );
    assert_eq!(tokens["token_type"], "DPoP");
    assert_eq!(jwt_payload(&tokens["id_token"])["nonce"], NONCE);
    assert_eq!(jwt_payload(&tokens["id_token"])["iss"], ISSUER);
}

#[tokio::test]
async fn configured_realms_and_static_clients_are_seeded() {
    let mut config = minimal_config();
    config.realms[0].clients = vec![StaticClientConfig {
        client_id: "web".to_string(),
        id: Some("client-web".to_string()),
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".to_string(),
        client_secret: None,
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
    }];
    let state_dir = test_state_dir("seed");
    let store_path = state_dir.path().join("store.json");
    let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
        .await
        .expect("repository should initialize");

    let config_path = state_dir.path().join("qid.yaml");
    seed_configured_realms_and_clients(&repo, &config, &config_path)
        .await
        .expect("configured seed should succeed");
    seed_configured_realms_and_clients(&repo, &config, &config_path)
        .await
        .expect("configured seed should be idempotent");

    let issuer = repo
        .get_realm_issuer(&RealmId::from("corp"))
        .await
        .expect("realm lookup should succeed");
    assert_eq!(
        issuer.as_deref(),
        Some("https://id.example.com/realms/corp")
    );
    let client = repo
        .get_client_by_client_id(&RealmId::from("corp"), "web")
        .await
        .expect("client lookup should succeed")
        .expect("client should be seeded");
    assert_eq!(client.id, "client-web");
    assert_eq!(
        client.redirect_uris,
        vec!["https://app.example.com/callback"]
    );
}

#[tokio::test]
async fn a_client_id_two_configured_realms_share_is_refused() {
    let mut config = minimal_config();
    let mut other = config.realms[0].clone();
    other.id = "other".to_string();
    other.issuer = "https://id.example.com/realms/other".to_string();
    config.realms.push(other);
    for realm in &mut config.realms {
        realm.clients = vec![StaticClientConfig {
            client_id: "web".to_string(),
            id: Some(format!("client-{}", realm.id)),
            client_type: ClientType::Public,
            token_endpoint_auth_method: "none".to_string(),
            client_secret: None,
            client_secret_hash: None,
            mtls_certificate_thumbprints: Vec::new(),
            jwks: qid_core::models::default_client_jwks(),
            redirect_uris: vec!["https://app.example.com/callback".to_string()],
            grant_types: vec!["authorization_code".to_string()],
        }];
    }
    let state_dir = test_state_dir("seed-ambiguous-client");
    let store_path = state_dir.path().join("store.json");
    let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
        .await
        .expect("repository should initialize");
    let config_path = state_dir.path().join("qid.yaml");

    // The client id names a client of two realms the deployment
    // serves, so the daemon refuses to seed it and names the realm
    // that holds it.
    let error = seed_configured_realms_and_clients(&repo, &config, &config_path)
        .await
        .expect_err("a shared client id must be refused");
    let message = format!("{error:#}");
    assert!(
        message.contains("web"),
        "the refusal must name the client id, got: {message}"
    );
    assert!(
        message.contains("corp") || message.contains("other"),
        "the refusal must name the realm that holds the id, got: {message}"
    );
}

#[tokio::test]
async fn configured_policy_bundles_are_seeded_from_config_sources() {
    let mut config = minimal_config();
    let state_dir = test_state_dir("policy-seed");
    configure_policy_bundle(&mut config, state_dir.path(), "enforce");

    let store_path = state_dir.path().join("store.json");
    let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
        .await
        .expect("repository should initialize");
    let config_path = state_dir.path().join("qid.yaml");

    seed_configured_realms_and_clients(&repo, &config, &config_path)
        .await
        .expect("configured seed should succeed");
    seed_configured_realms_and_clients(&repo, &config, &config_path)
        .await
        .expect("configured seed should be idempotent");

    let bundle = repo
        .get_active_policy_bundle(&RealmId::from("corp"))
        .await
        .expect("policy lookup should succeed")
        .expect("policy bundle should be seeded");
    assert_eq!(bundle.name, "authenticated-read");
    assert_eq!(bundle.compiled_json["rules"][0]["name"], "allow-qpx-e2e");
    assert_eq!(bundle.version, 1);
    assert!(bundle.active);
}

#[tokio::test]
async fn configured_policy_bundle_mode_drift_is_rejected_without_mutation() {
    for (stored_mode, configured_mode) in [("enforce", "monitor"), ("monitor", "enforce")] {
        let mut config = minimal_config();
        let state_dir = test_state_dir(&format!("policy-mode-{stored_mode}"));
        configure_policy_bundle(&mut config, state_dir.path(), stored_mode);

        let store_path = state_dir.path().join("store.json");
        let repo = AnyRepository::connect(store_path.to_str().expect("valid store path"))
            .await
            .expect("repository should initialize");
        let config_path = state_dir.path().join("qid.yaml");
        seed_configured_realms_and_clients(&repo, &config, &config_path)
            .await
            .expect("initial configured seed should succeed");
        seed_configured_realms_and_clients(&repo, &config, &config_path)
            .await
            .expect("same-mode seed should be idempotent");
        let before = repo
            .list_policy_bundles(&RealmId::from("corp"))
            .await
            .expect("list incumbent policy bundle");
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].active, stored_mode == "enforce");

        config.realms[0].policy.bundles[0].mode = configured_mode.to_string();
        let err = seed_configured_realms_and_clients(&repo, &config, &config_path)
            .await
            .expect_err("mode drift must fail startup seeding");
        assert!(err.to_string().contains("enforcement-mode drift"), "{err}");

        let after = repo
            .list_policy_bundles(&RealmId::from("corp"))
            .await
            .expect("list policy bundle after drift refusal");
        assert_eq!(
            serde_json::to_value(after).expect("serialize after state"),
            serde_json::to_value(before).expect("serialize incumbent state"),
            "mode drift refusal must leave the incumbent record unchanged"
        );
    }
}

#[tokio::test]
async fn network_aaa_listener_bind_failure_fails_startup() {
    let config = network_aaa_config("192.0.2.1:1812".to_string());
    let (_state_dir, repo) = test_repo("network-aaa-bind-failure").await;

    let err = start_network_aaa_listeners(&config, repo)
        .await
        .expect_err("bind conflict must fail startup");
    assert!(
        err.to_string()
            .contains("failed to bind RADIUS authentication listener"),
        "{err}"
    );
}

#[tokio::test]
async fn network_aaa_listener_shutdown_releases_udp_bind() {
    let Some(bind) = free_udp_bind() else {
        return;
    };
    let config = network_aaa_config(bind.clone());
    let (_state_dir, repo) = test_repo("network-aaa-shutdown").await;

    let handles = start_network_aaa_listeners(&config, repo)
        .await
        .expect("network-aaa listener should start");
    assert_eq!(handles.len(), 1);
    stop_network_aaa_listeners(handles).await;

    let mut released = false;
    for _ in 0..20 {
        if tokio::net::UdpSocket::bind(&bind).await.is_ok() {
            released = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(released, "network-aaa shutdown did not release {bind}");
}

#[tokio::test]
async fn network_aaa_shutdown_helper_awaits_listener_tasks() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (_state_dir, repo) = test_repo("network-aaa-shutdown-awaits").await;
    let finished = Arc::new(AtomicBool::new(false));
    let flag = finished.clone();
    let (shutdown, receiver) = oneshot::channel();
    let task_repo = repo.clone();
    let task = tokio::spawn(async move {
        let _ = receiver.await;
        drop(task_repo);
        flag.store(true, Ordering::SeqCst);
    });
    stop_network_aaa_listeners(vec![NetworkAaaListenerHandle { shutdown, task }]).await;
    assert!(
        finished.load(Ordering::SeqCst),
        "shutdown helper must await the listener task"
    );
    assert_eq!(
        Arc::strong_count(&repo),
        1,
        "listener task must release its repository clone before close"
    );
    let repo = match Arc::try_unwrap(repo) {
        Ok(repo) => repo,
        Err(_) => panic!("repository must be uniquely owned after shutdown"),
    };
    repo.close().await.expect("repository should close");
}

#[tokio::test]
async fn network_aaa_listener_missing_config_fails_startup() {
    let bind = "127.0.0.1:1812".to_string();
    let mut config = network_aaa_config(bind);
    config.realms[0].protocols.network_aaa.shared_secret = None;
    let (_state_dir, repo) = test_repo("network-aaa-missing-config").await;

    let err = start_network_aaa_listeners(&config, repo)
        .await
        .expect_err("missing shared secret must fail startup");
    assert!(err.to_string().contains("shared_secret"), "{err}");
}

#[tokio::test]
async fn network_aaa_listener_requires_eap_tls_material_when_enabled() {
    let mut config = network_aaa_config("127.0.0.1:0".into());
    config.realms[0].protocols.network_aaa.eap_tls = true;
    let (_state_dir, repo) = test_repo("network-aaa-eap-tls-material").await;
    let err = start_network_aaa_listeners(&config, repo)
        .await
        .expect_err("missing EAP-TLS material must fail startup");
    assert!(
        format!("{err:#}").contains("eap_tls_certificate_path"),
        "{err:#}"
    );
}

const RADIUS_TEST_CONTEXT: RadiusAccessRequestContext =
    RadiusAccessRequestContext::Udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41812));

#[tokio::test]
async fn network_aaa_authorizer_requires_message_authenticator_for_nas_assertions() {
    let (_state_dir, repo) = test_repo("network-aaa-authorizer").await;
    let mut user = User {
        id: "user-alice".to_string(),
        realm_id: "corp".to_string(),
        email: Some("alice@example.com".to_string()),
        email_verified: true,
        display_name: Some("Alice".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("user should be stored");

    let authorizer = build_radius_authorizer(repo.clone(), "corp", false);
    let unauthenticated = qid_network::RadiusPacket {
        code: qid_network::RadiusCode::AccessRequest,
        identifier: 1,
        authenticator: [0u8; 16],
        attributes: Vec::new(),
    };
    assert!(matches!(
        authorizer(
            RADIUS_TEST_CONTEXT,
            "alice@example.com",
            qid_network::server::RadiusAccessRequest::Legacy(&unauthenticated)
        )
        .await,
        qid_network::server::RadiusAccessDecision::Reject { .. }
    ));

    let message_authenticator = [0u8; 16];
    let request_with_message_authenticator = qid_network::RadiusPacket {
        attributes: vec![qid_network::RadiusAttribute {
            kind: qid_network::server::attrs::MESSAGE_AUTHENTICATOR,
            value: &message_authenticator,
        }],
        ..unauthenticated
    };
    let accepted = async |name: &str| {
        matches!(
            authorizer(
                RADIUS_TEST_CONTEXT,
                name,
                qid_network::server::RadiusAccessRequest::Legacy(
                    &request_with_message_authenticator
                )
            )
            .await,
            qid_network::server::RadiusAccessDecision::Accept { .. }
        )
    };
    assert!(accepted("alice@example.com").await);
    assert!(!accepted("Alice@example.com").await);
    user.email = Some("renamed@example.com".into());
    repo.update_user(&user, Some("corp")).await.unwrap();
    assert!(!accepted("alice@example.com").await);
    assert!(accepted("renamed@example.com").await);
}

#[tokio::test]
async fn network_aaa_legacy_authorizer_rejects_eap() {
    let (_state_dir, repo) = test_repo("network-aaa-eap-not-implemented").await;
    repo.create_user(&User {
        id: "user-alice".to_string(),
        realm_id: "corp".to_string(),
        email: Some("alice@example.com".to_string()),
        email_verified: true,
        display_name: Some("Alice".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("user should be stored");
    let authorizer = build_radius_authorizer(repo, "corp", false);
    let message_authenticator = [0u8; 16];
    let eap_identity = [2u8, 1, 0, 5, b'a'];
    let request = qid_network::RadiusPacket {
        code: qid_network::RadiusCode::AccessRequest,
        identifier: 1,
        authenticator: [0u8; 16],
        attributes: vec![
            qid_network::RadiusAttribute {
                kind: qid_network::server::attrs::MESSAGE_AUTHENTICATOR,
                value: &message_authenticator,
            },
            qid_network::RadiusAttribute {
                kind: qid_network::server::attrs::EAP_MESSAGE,
                value: &eap_identity,
            },
        ],
    };
    assert!(matches!(
        authorizer(
            RADIUS_TEST_CONTEXT,
            "alice@example.com",
            qid_network::server::RadiusAccessRequest::Legacy(&request)
        )
        .await,
        qid_network::server::RadiusAccessDecision::Reject { .. }
    ));
}

#[test]
fn capport_routes_stay_off_without_opt_in() {
    let config = minimal_config();
    assert!(!capport_routes_enabled(&config));

    let mut enabled = minimal_config();
    enabled.realms[0].protocols.network_aaa.capport = true;
    assert!(capport_routes_enabled(&enabled));
}

#[tokio::test]
async fn quic_listener_stays_disabled_by_default() {
    let config = minimal_config();
    assert!(!config.server.quic.enabled);
    assert!(start_quic_listener(&config).await.unwrap().is_none());
}

#[cfg(not(feature = "quic"))]
#[tokio::test]
async fn quic_listener_enabled_without_feature_is_startup_error() {
    let mut config = minimal_config();
    config.server.quic.enabled = true;
    let err = start_quic_listener(&config).await.unwrap_err();
    assert!(err.to_string().contains("without the `quic` feature"));
}

#[cfg(feature = "quic")]
#[tokio::test]
async fn quic_listener_enabled_with_missing_material_fails_early() {
    let mut config = minimal_config();
    config.server.quic.enabled = true;
    config.server.quic.certificate_path = Some("/nonexistent/qid-quic-cert.pem".to_string());
    config.server.quic.private_key_path = Some("/nonexistent/qid-quic-key.pem".to_string());
    let err = start_quic_listener(&config).await.unwrap_err();
    assert!(err.to_string().contains("certificate_path"));
}

#[tokio::test]
async fn ingress_key_preflight_fails_before_storage_side_effects() {
    let state_dir = test_state_dir("ingress-preflight");
    let db_path = state_dir.path().join("qid.db");
    let config_path = state_dir.path().join("qid.yaml");
    std::fs::write(&config_path, "server:\n").expect("config path fixture");
    assert!(!db_path.exists());

    let mut config = minimal_config();
    config.server.http_message_signatures.enabled = true;
    config.server.http_message_signatures.keys =
        vec![qid_core::config::HttpMessageSignatureKeyConfig {
            key_id: "bad-ingress".to_string(),
            shared_secret: None,
            public_key_jwk: Some(
                serde_json::json!({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                })
                .to_string(),
            ),
        }];
    config.storage.primary.url = Some(format!("sqlite:{}", db_path.display()));

    let args = Args {
        config: vec![config_path],
    };
    let err = run(&args, config)
        .await
        .expect_err("invalid ingress key must fail");
    let message = format!("{err:#}");
    assert!(
        message.contains("bad-ingress"),
        "sanitized key-id error expected: {message}"
    );
    assert!(
        !message.contains("AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        "key material must not leak: {message}"
    );
    assert!(
        !db_path.exists(),
        "storage side effect must not happen before ingress preflight"
    );
}
