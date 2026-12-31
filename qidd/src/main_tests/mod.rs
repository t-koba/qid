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
            device_verification_user_code_rate_limit: Default::default(),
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

mod https_tracing;
mod request_id;
mod scim;
