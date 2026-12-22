#![cfg(test)]

#[path = "../common/mod.rs"]
mod common;
use common::sql_repo;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{
    config::WorkloadProtocolConfig,
    jwt::{Audience, JwtClaims, Signer},
    models::{WorkloadCertificate, WorkloadIdentity},
    state::SharedState,
    test_helpers,
};
use qid_crypto::LocalSigner;
use qid_storage::{SqlRepository, prelude::*};
use std::sync::Arc;
use tower::ServiceExt;

const WORKLOAD_SPIFFE_ID: &str = "spiffe://prod.example/ns/default/sa/api";

async fn setup() -> (axum::Router, Arc<SharedState<SqlRepository>>, String) {
    let config = test_helpers::test_config();
    let repo = Arc::new(sql_repo("qid_test_resource_workload").await);
    repo.create_realm(
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state =
        Arc::new(SharedState::new(config, repo, signer.clone(), serde_json::json!({})).unwrap());

    let identity = WorkloadIdentity {
        id: "workload-api".to_string(),
        realm_id: "test".to_string(),
        spiffe_id: WORKLOAD_SPIFFE_ID.to_string(),
        trust_domain: "prod.example".to_string(),
        description: Some("API workload".to_string()),
        authorities_json: serde_json::Value::Null,
    };
    state
        .repo
        .create_workload_identity(&identity)
        .await
        .unwrap();
    let now = qid_core::util::now_seconds();
    let token = signer
        .sign(&JwtClaims {
            iss: Some("https://id.example.com".to_string()),
            sub: Some(WORKLOAD_SPIFFE_ID.to_string()),
            aud: Some(Audience::single("qid-workload-api".to_string())),
            exp: Some((now + 3600) as usize),
            nbf: Some((now - 10) as usize),
            iat: Some(now as usize),
            jti: Some("workload-test-svid".to_string()),
            extra: std::collections::HashMap::new(),
        })
        .unwrap();
    let router = qid_resource::workload_routes()
        .merge(qid_resource::spiffe_routes(&state.config.server.paths))
        .with_state(state.clone());
    (router, state, format!("Bearer {token}"))
}

async fn setup_with_workload_ca() -> (axum::Router, Arc<SharedState<SqlRepository>>, String) {
    setup_with_workload_ca_limit(16_384).await
}

async fn setup_with_workload_ca_limit(
    max_csr_bytes: usize,
) -> (axum::Router, Arc<SharedState<SqlRepository>>, String) {
    setup_with_workload_policy(WorkloadProtocolConfig {
        max_csr_bytes,
        ..Default::default()
    })
    .await
}

async fn setup_with_workload_policy(
    policy: WorkloadProtocolConfig,
) -> (axum::Router, Arc<SharedState<SqlRepository>>, String) {
    let mut config = test_helpers::test_config();
    let mut other = config.realms[0].clone();
    other.id = "second".into();
    other.issuer = "https://second.example".into();
    config.realms.push(other);
    config.realms[0].protocols.workload = policy;
    let repo = Arc::new(sql_repo("qid_test_resource_workload").await);
    repo.create_realm(
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    repo.create_realm(
        &"tenant-1".into(),
        &"second".into(),
        "https://second.example",
        None,
    )
    .await
    .unwrap();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "qid test workload CA");
        dn
    };
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_cert = params.clone().self_signed(&ca_key).unwrap();
    let other_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let other_cert = params.self_signed(&other_key).unwrap();
    let state = Arc::new(
        SharedState::new(config, repo, signer.clone(), serde_json::json!({}))
            .unwrap()
            .with_workload_ca(
                "test".into(),
                "test-ca".into(),
                ca_cert.pem(),
                ca_key.serialize_pem(),
            )
            .with_workload_ca(
                "second".into(),
                "second-ca".into(),
                other_cert.pem(),
                other_key.serialize_pem(),
            ),
    );
    let identity = WorkloadIdentity {
        id: "workload-api".to_string(),
        realm_id: "test".to_string(),
        spiffe_id: WORKLOAD_SPIFFE_ID.to_string(),
        trust_domain: "prod.example".to_string(),
        description: Some("API workload".to_string()),
        authorities_json: serde_json::Value::Null,
    };
    state
        .repo
        .create_workload_identity(&identity)
        .await
        .unwrap();
    let mut other_identity = identity.clone();
    other_identity.id = "second-workload".into();
    other_identity.realm_id = "second".into();
    state
        .repo
        .create_workload_identity(&other_identity)
        .await
        .unwrap();
    let now = qid_core::util::now_seconds();
    let token = signer
        .sign(&JwtClaims {
            iss: Some("https://id.example.com".to_string()),
            sub: Some(WORKLOAD_SPIFFE_ID.to_string()),
            aud: Some(Audience::single("qid-workload-api".to_string())),
            exp: Some((now + 3600) as usize),
            nbf: Some((now - 10) as usize),
            iat: Some(now as usize),
            jti: Some("workload-test-svid-with-ca".to_string()),
            extra: std::collections::HashMap::new(),
        })
        .unwrap();
    let router = qid_resource::workload_routes()
        .merge(qid_resource::spiffe_routes(&state.config.server.paths))
        .with_state(state.clone());
    (router, state, format!("Bearer {token}"))
}

async fn json(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

fn json_request(method: Method, uri: &str, body: String, token: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("Content-Type", "application/json")
        .header(axum::http::header::AUTHORIZATION, token)
        .body(Body::from(body))
        .unwrap()
}

fn provisioning_token(
    state: &SharedState<SqlRepository>,
    spiffe_id: &str,
    realm_id: &str,
    tenant_id: &str,
) -> String {
    let now = qid_core::util::now_seconds();
    let mut extra = std::collections::HashMap::new();
    extra.insert(
        "realm_id".to_string(),
        serde_json::Value::String(realm_id.to_string()),
    );
    extra.insert(
        "tenant_id".to_string(),
        serde_json::Value::String(tenant_id.to_string()),
    );
    let token = state
        .signer
        .sign(&JwtClaims {
            iss: Some("https://id.example.com".to_string()),
            sub: Some(spiffe_id.to_string()),
            aud: Some(Audience::single("qid-workload-provisioning".to_string())),
            exp: Some((now + 3600) as usize),
            nbf: Some((now - 10) as usize),
            iat: Some(now as usize),
            jti: Some(format!("provisioning-{realm_id}-{tenant_id}-{spiffe_id}")),
            extra,
        })
        .unwrap();
    format!("Bearer {token}")
}

fn assert_svid_chain(svid: &serde_json::Value, expected_ca: &str, foreign_ca: &str) {
    use x509_parser::prelude::*;
    let chain = svid["certificate_chain"][0].as_str().unwrap();
    let (remaining, leaf_pem) = parse_x509_pem(chain.as_bytes()).unwrap();
    assert_eq!(std::str::from_utf8(remaining).unwrap(), expected_ca);
    let (_, ca_pem) = parse_x509_pem(expected_ca.as_bytes()).unwrap();
    let (_, foreign_pem) = parse_x509_pem(foreign_ca.as_bytes()).unwrap();
    let (_, leaf) = X509Certificate::from_der(&leaf_pem.contents).unwrap();
    let (_, ca) = X509Certificate::from_der(&ca_pem.contents).unwrap();
    let (_, foreign) = X509Certificate::from_der(&foreign_pem.contents).unwrap();
    leaf.verify_signature(Some(ca.public_key())).unwrap();
    assert!(leaf.verify_signature(Some(foreign.public_key())).is_err());
    let client_key = rcgen::KeyPair::from_pem(svid["private_key"].as_str().unwrap()).unwrap();
    assert_eq!(leaf.public_key().raw, client_key.public_key_der());
    assert!(
        leaf.subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names
            .iter()
            .any(|name| matches!(name, GeneralName::URI(uri) if *uri == WORKLOAD_SPIFFE_ID))
    );
}

fn spoofed_csr() -> (rcgen::KeyPair, rcgen::CertificateSigningRequest) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["attacker.example".into()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "spiffe://attacker.example/admin");
    params.subject_alt_names.push(rcgen::SanType::URI(
        "spiffe://attacker.example/admin".try_into().unwrap(),
    ));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let csr = params.serialize_request(&key).unwrap();
    (key, csr)
}

const CSR_ROUTE: &str = "/api/v1/test/workload-certificates/csr";

async fn post_csr(app: &axum::Router, token: &str, pem: &str) -> axum::response::Response {
    app.clone()
        .oneshot(json_request(
            Method::POST,
            CSR_ROUTE,
            serde_json::json!({"csr_pem": pem}).to_string(),
            token,
        ))
        .await
        .unwrap()
}

mod csr;
mod lifecycle;
mod provisioning;
mod svid;

#[path = "est.rs"]
mod est;
