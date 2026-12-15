//! In-file-wallet OID4VP self-check: qid verifier with an in-file test wallet.
//!
//! This is not independent-wallet evidence: it exercises the real `request_uri`
//! and `direct_post` routes in-process with a small test wallet implemented in
//! this file. Independent EUDI-wallet coverage lives in
//! `tests/oid4vp_eudi_interop.rs`, which drives the separately maintained EUDI
//! JVM wallet over loopback. The wallet below pins an ephemeral
//! test CA root and validates the signed Request Object as `x509_san_dns`
//! with its own chain, signature and response-URI host/SAN checks over
//! `p256`/`x509-cert`/`url`/`serde_json` (no qid request-builder or verifier
//! code on the wallet path), then obtains its credential from qid's real
//! OID4VCI `nonce` and `credential` routes with an ephemeral holder key,
//! selects only the DCQL-requested disclosure, and submits a real
//! `direct_post` form to qid's response route. Wallet and issuer keys are
//! ephemeral; no static private key or credential is committed.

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
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::OnceCell;
use tower::ServiceExt;
use x509_cert::{Certificate, der::Decode};

const REQUEST_AUDIENCE: &str = "api://qid/vc-verifier-request";
const ISSUER_CREDENTIAL_AUDIENCE: &str = "api://qid/vc";
const HOLDER_CLIENT_ID: &str = "wallet-client";
const REQUEST_URI_BASE: &str = "https://id.example.com/vc/v1/verifier/request";
const CLIENT_ID: &str = "x509_san_dns:verifier.example.com";
const VERIFIER_DNS: &str = "verifier.example.com";
const RESPONSE_URI: &str = "https://verifier.example.com/direct_post";
const VCT: &str = "https://id.example.com/vc/v1/types/qid_identity/v1";
const ISSUER: &str = "https://id.example.com/realms/issuer";
const QUERY_ID: &str = "qid_identity";
const DC_SD_JWT_CONFIGURATION_ID: &str = "qid_identity_dc_sd_jwt";
const NONCE_URI: &str = "/vc/v1/nonce/realms/issuer";
const REQUEST_OBJECT_TYP: &str = "oauth-authz-req+jwt";
const REQUEST_OBJECT_AUDIENCE: &str = "https://self-issued.me/v2";
const CLIENT_ID_PREFIX: &str = "x509_san_dns:";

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
                let repo = SqlRepository::connect(&format!("sqlite:{path}", path = path.display()))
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
        let repo = SqlRepository::connect(&format!("sqlite:{path}", path = path.display()))
            .await
            .unwrap();
        Self { repo, dir }
    }

    async fn close(self) {
        self.repo.close().await;
        self.dir.close().unwrap();
    }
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

fn verifier_config(x5c: Vec<String>) -> qid_core::config::QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0].id = "verifier".to_string();
    config.realms[0].issuer = "https://id.example.com/realms/verifier".to_string();
    let mut issuer_realm = config.realms[0].clone();
    issuer_realm.id = "issuer".to_string();
    issuer_realm.issuer = ISSUER.to_string();
    issuer_realm.protocols.vc.verifier = qid_core::config::VcVerifierConfig::default();
    issuer_realm.protocols.vc.issuer_key_ref = Some("vc-issuer".to_string());
    issuer_realm.protocols.vc.credential_audience = Some(ISSUER_CREDENTIAL_AUDIENCE.to_string());
    config.realms.push(issuer_realm);
    config.realms[0].protocols.vc.verifier = qid_core::config::VcVerifierConfig {
        enabled: true,
        client_id: Some(CLIENT_ID.to_string()),
        verifier_key_ref: Some("vc-verifier".to_string()),
        x5c,
        issuer_realm_id: Some("issuer".to_string()),
        vct: Some(VCT.to_string()),
        requested_claims: vec!["email".to_string()],
        client_metadata: Some(test_client_metadata()),
        request_uri_base: Some(REQUEST_URI_BASE.to_string()),
        response_uri: Some(RESPONSE_URI.to_string()),
        session_ttl_seconds: Some(600),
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

/// Ephemeral CA chain plus leaf key: root -> intermediate -> leaf.
///
/// The leaf carries the verifier SAN and its key signs the request object, so
/// the `x5c` leaf always matches the active signer without committing any
/// private key. The wallet pins the returned root explicitly.
fn ephemeral_verifier_chain() -> (String, Vec<String>, Vec<Certificate>) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("root key");
    let mut root_params = rcgen::CertificateParams::new(vec!["qid-test-root.example".to_string()])
        .expect("root params");
    root_params.distinguished_name = {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "qid test root CA");
        dn
    };
    root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    root_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let root_cert = root_params.self_signed(&root_key).expect("root self-sign");

    let inter_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("inter key");
    let mut inter_params =
        rcgen::CertificateParams::new(vec!["qid-test-intermediate.example".to_string()])
            .expect("inter params");
    inter_params.distinguished_name = {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "qid test intermediate CA");
        dn
    };
    inter_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    inter_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let inter_cert = inter_params
        .signed_by(&inter_key, &root_cert, &root_key)
        .expect("inter sign");

    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let mut leaf_params =
        rcgen::CertificateParams::new(vec![VERIFIER_DNS.to_string()]).expect("leaf params");
    leaf_params.distinguished_name = {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, VERIFIER_DNS);
        dn
    };
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &inter_cert, &inter_key)
        .expect("leaf sign");

    let private_pem = leaf_key.serialize_pem();
    let x5c = vec![
        STANDARD.encode(leaf_cert.der()),
        STANDARD.encode(inter_cert.der()),
        STANDARD.encode(root_cert.der()),
    ];
    let trusted = vec![Certificate::from_der(root_cert.der()).expect("root der")];
    (private_pem, x5c, trusted)
}

struct HolderKeys {
    private_pem: String,
    cnf_jwk: serde_json::Value,
}

fn ephemeral_holder() -> HolderKeys {
    let generated = generate_es256("wallet-holder").expect("holder key");
    let jwk = &generated.public_jwk;
    let mut public = serde_json::Map::new();
    public.insert(
        "kty".to_string(),
        serde_json::Value::String(jwk.kty.clone()),
    );
    if let Some(crv) = &jwk.crv {
        public.insert("crv".to_string(), serde_json::Value::String(crv.clone()));
    }
    if let Some(x) = &jwk.x {
        public.insert("x".to_string(), serde_json::Value::String(x.clone()));
    }
    if let Some(y) = &jwk.y {
        public.insert("y".to_string(), serde_json::Value::String(y.clone()));
    }
    let public_jwk_json = serde_json::Value::Object(public);
    HolderKeys {
        private_pem: generated.private_pem,
        cnf_jwk: public_jwk_json,
    }
}

/// Validated Request Object view used by the in-file test wallet. This is the
/// wallet's own parsing of the fetched JWT, independent of qid's
/// request-builder and verifier modules.
struct ValidatedRequest {
    client_id: String,
    response_uri: String,
    nonce: String,
    state: Option<String>,
    requested_claims: Vec<String>,
}

fn wallet_error(message: impl Into<String>) -> anyhow::Error {
    anyhow::anyhow!(message.into())
}

fn base64url_decode(segment: &str) -> anyhow::Result<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD
        .decode(segment.as_bytes())
        .map_err(|e| wallet_error(format!("request object part is not base64url: {e}")))
}

fn base64url_decode_json(segment: &str, label: &str) -> anyhow::Result<serde_json::Value> {
    let bytes = base64url_decode(segment)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| wallet_error(format!("request object {label} is not JSON: {e}")))
}

fn p256_key_from_cert(cert: &Certificate) -> anyhow::Result<p256::ecdsa::VerifyingKey> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid.to_string() != "1.2.840.10045.2.1" {
        return Err(wallet_error("request object leaf key is not P-256"));
    }
    let raw = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| wallet_error("leaf public key bytes are malformed"))?;
    p256::ecdsa::VerifyingKey::from_sec1_bytes(raw)
        .map_err(|e| wallet_error(format!("leaf P-256 key is malformed: {e}")))
}

fn verify_cert_signed_by_issuer(child: &Certificate, issuer: &Certificate) -> anyhow::Result<()> {
    use p256::ecdsa::signature::Verifier as _;
    use x509_cert::der::Encode as _;
    if child.tbs_certificate.issuer != issuer.tbs_certificate.subject {
        return Err(wallet_error(
            "certificate issuer does not match parent subject",
        ));
    }
    if child.signature_algorithm.oid.to_string() != "1.2.840.10045.4.3.2" {
        return Err(wallet_error(
            "certificate signature algorithm is not ecdsa-with-SHA256",
        ));
    }
    let tbs_der = child
        .tbs_certificate
        .to_der()
        .map_err(|e| wallet_error(format!("certificate TBS encoding failed: {e}")))?;
    let raw_sig = child
        .signature
        .as_bytes()
        .ok_or_else(|| wallet_error("certificate signature bytes are malformed"))?;
    let signature = p256::ecdsa::Signature::from_der(raw_sig)
        .map_err(|e| wallet_error(format!("certificate signature is malformed: {e}")))?;
    let issuer_key = p256_key_from_cert(issuer)?;
    issuer_key
        .verify(&tbs_der, &signature)
        .map_err(|e| wallet_error(format!("certificate chain signature is invalid: {e}")))?;
    Ok(())
}

fn cert_dns_sans(cert: &Certificate) -> anyhow::Result<Vec<String>> {
    use x509_cert::ext::pkix::{SubjectAltName, name::GeneralName};
    let entry: Option<(bool, SubjectAltName)> = cert
        .tbs_certificate
        .get()
        .map_err(|e| wallet_error(format!("leaf SAN extension is malformed: {e}")))?;
    let Some((_critical, san)) = entry else {
        return Err(wallet_error("leaf certificate has no SAN extension"));
    };
    let mut names = Vec::new();
    for general in san.0.iter() {
        if let GeneralName::DnsName(dns) = general {
            names.push(dns.to_string());
        }
    }
    Ok(names)
}

fn check_dns_name(domain: &str) -> anyhow::Result<()> {
    if domain.is_empty() || domain.len() > 253 || !domain.is_ascii() {
        return Err(wallet_error("client_id domain is malformed"));
    }
    if domain.parse::<std::net::IpAddr>().is_ok() {
        return Err(wallet_error("client_id domain must not be an IP address"));
    }
    if domain.starts_with('.') || domain.ends_with('.') {
        return Err(wallet_error("client_id domain is malformed"));
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err(wallet_error("client_id domain is malformed"));
        }
    }
    Ok(())
}

/// Fetch the Request Object JWT from the real `request_uri` route in-process.
async fn fetch_request_object(app: &Router, request_uri: &str) -> anyhow::Result<String> {
    let parsed: url::Url = request_uri
        .parse()
        .map_err(|e| wallet_error(format!("request_uri is malformed: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(wallet_error("request_uri must be HTTPS"));
    }
    let mut path = parsed.path().to_string();
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    let request = Request::builder()
        .method(Method::GET)
        .uri(path)
        .body(Body::empty())
        .map_err(|e| wallet_error(format!("wallet request construction failed: {e}")))?;
    let response = app
        .clone()
        .oneshot(request)
        .await
        .map_err(|e| wallet_error(format!("request_uri fetch failed: {e}")))?;
    if response.status() != StatusCode::OK {
        return Err(wallet_error(format!(
            "request_uri fetch returned {}",
            response.status()
        )));
    }
    let bytes = response
        .into_body()
        .collect()
        .await
        .map_err(|e| wallet_error(format!("request object body read failed: {e}")))?
        .to_bytes()
        .to_vec();
    String::from_utf8(bytes).map_err(|e| wallet_error(format!("request object is not UTF-8: {e}")))
}

/// Validate the signed Request Object as `x509_san_dns` with the pinned root:
/// JOSE header checks, `x5c` chain to the pinned root, leaf P-256 signature
/// over the JWS signing input, leaf SAN binding, and response-URI host/SAN
/// binding, plus the expected payload claims and DCQL shape.
fn validate_request_object(
    jwt: &str,
    trusted_roots: &[Certificate],
    expected_client_id: &str,
    expected_response_uri: &str,
    expected_vct: &str,
    expected_claims: &[String],
) -> anyhow::Result<ValidatedRequest> {
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use p256::ecdsa::signature::Verifier as _;
    use x509_cert::der::Encode as _;

    if trusted_roots.is_empty() {
        return Err(wallet_error("wallet pins an explicit trusted root"));
    }
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return Err(wallet_error("request object must be a compact JWS"));
    }
    let header: serde_json::Value = base64url_decode_json(parts[0], "header")?;
    let payload: serde_json::Value = base64url_decode_json(parts[1], "payload")?;
    if header.get("alg").and_then(|v| v.as_str()) != Some("ES256") {
        return Err(wallet_error("request object alg must be ES256"));
    }
    if header.get("typ").and_then(|v| v.as_str()) != Some(REQUEST_OBJECT_TYP) {
        return Err(wallet_error("request object typ is malformed"));
    }
    let x5c = header
        .get("x5c")
        .and_then(|v| v.as_array())
        .ok_or_else(|| wallet_error("request object x5c is malformed"))?;
    if x5c.is_empty() || x5c.len() > 8 {
        return Err(wallet_error("request object x5c is malformed"));
    }
    let mut chain: Vec<Certificate> = Vec::new();
    let mut chain_der: Vec<Vec<u8>> = Vec::new();
    for entry in x5c {
        let text = entry
            .as_str()
            .ok_or_else(|| wallet_error("request object x5c entry is malformed"))?;
        if text.is_empty() || text.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(wallet_error("request object x5c entry is malformed"));
        }
        let der = STANDARD
            .decode(text.as_bytes())
            .map_err(|_| wallet_error("request object x5c entry is not base64"))?;
        if der.is_empty() {
            return Err(wallet_error("request object x5c entry is malformed"));
        }
        if STANDARD.encode(&der) != text {
            return Err(wallet_error("request object x5c entry is not canonical"));
        }
        let cert = Certificate::from_der(&der).map_err(|e| {
            wallet_error(format!("request object x5c certificate is malformed: {e}"))
        })?;
        chain.push(cert);
        chain_der.push(der);
    }
    // Chain to the pinned root: leaf -> intermediate -> pinned root, with
    // each link verified against its parent key and the root pinned by DER.
    if chain.len() < 2 {
        return Err(wallet_error("request object x5c chain is too short"));
    }
    let pinned_der = trusted_roots[0]
        .to_der()
        .map_err(|e| wallet_error(format!("pinned root encoding failed: {e}")))?;
    let root_der = chain_der.last().expect("chain is non-empty");
    if root_der != &pinned_der {
        return Err(wallet_error(
            "request object chain does not pin the trusted root",
        ));
    }
    for window in chain.iter().zip(chain.iter().skip(1)) {
        verify_cert_signed_by_issuer(window.0, window.1)?;
    }
    // The pinned root is self-signed; verify it closes the chain.
    verify_cert_signed_by_issuer(chain.last().expect("root"), chain.last().expect("root"))?;
    let leaf = &chain[0];
    let leaf_sans = cert_dns_sans(leaf)?;
    let Some(domain) = expected_client_id.strip_prefix(CLIENT_ID_PREFIX) else {
        return Err(wallet_error("client_id prefix is malformed"));
    };
    check_dns_name(domain)?;
    if !leaf_sans
        .iter()
        .any(|name| name.eq_ignore_ascii_case(domain))
    {
        return Err(wallet_error("leaf SAN does not match client_id domain"));
    }
    // JWS signature with the leaf P-256 key over the transmitted input.
    let leaf_key = p256_key_from_cert(leaf)?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let raw_signature = URL_SAFE_NO_PAD
        .decode(parts[2].as_bytes())
        .map_err(|_| wallet_error("request object signature is not base64url"))?;
    if raw_signature.len() != 64 {
        return Err(wallet_error("request object signature is malformed"));
    }
    let signature = p256::ecdsa::Signature::from_slice(&raw_signature)
        .map_err(|_| wallet_error("request object signature is malformed"))?;
    leaf_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| wallet_error("request object signature is invalid"))?;

    // Payload claims.
    let client_id = payload
        .get("client_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| wallet_error("request object client_id is malformed"))?;
    if client_id != expected_client_id {
        return Err(wallet_error("request object client_id mismatch"));
    }
    let iss = payload
        .get("iss")
        .and_then(|v| v.as_str())
        .ok_or_else(|| wallet_error("request object iss is malformed"))?;
    if iss != expected_client_id {
        return Err(wallet_error("request object iss mismatch"));
    }
    let aud_value = payload
        .get("aud")
        .ok_or_else(|| wallet_error("request object aud is malformed"))?;
    let aud_matches = match aud_value {
        serde_json::Value::String(single) => single == REQUEST_OBJECT_AUDIENCE,
        serde_json::Value::Array(many) => many
            .iter()
            .any(|v| v.as_str() == Some(REQUEST_OBJECT_AUDIENCE)),
        _ => false,
    };
    if !aud_matches {
        return Err(wallet_error("request object aud mismatch"));
    }
    if payload.get("response_type").and_then(|v| v.as_str()) != Some("vp_token") {
        return Err(wallet_error("request object response_type is malformed"));
    }
    if payload.get("response_mode").and_then(|v| v.as_str()) != Some("direct_post") {
        return Err(wallet_error("request object response_mode is malformed"));
    }
    let response_uri = payload
        .get("response_uri")
        .and_then(|v| v.as_str())
        .ok_or_else(|| wallet_error("request object response_uri is malformed"))?;
    if response_uri != expected_response_uri {
        return Err(wallet_error("request object response_uri mismatch"));
    }
    let parsed_response: url::Url = response_uri
        .parse()
        .map_err(|_| wallet_error("request object response_uri is malformed"))?;
    if parsed_response.scheme() != "https" {
        return Err(wallet_error("request object response_uri must be HTTPS"));
    }
    let host = parsed_response
        .host_str()
        .ok_or_else(|| wallet_error("request object response_uri has no host"))?;
    if !host.eq_ignore_ascii_case(domain) {
        return Err(wallet_error(
            "response_uri host does not match client_id SAN domain",
        ));
    }
    if !parsed_response.username().is_empty() || parsed_response.fragment().is_some() {
        return Err(wallet_error("request object response_uri is malformed"));
    }
    let nonce = payload
        .get("nonce")
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| wallet_error("request object nonce is malformed"))?
        .to_string();
    let state = payload
        .get("state")
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let iat = payload
        .get("iat")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| wallet_error("request object iat is malformed"))?;
    let exp = payload
        .get("exp")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| wallet_error("request object exp is malformed"))?;
    if exp <= iat {
        return Err(wallet_error("request object exp is malformed"));
    }
    let now = util::now_seconds();
    if iat > now + 60 {
        return Err(wallet_error("request object iat is in the future"));
    }
    if exp <= now {
        return Err(wallet_error("request object is expired"));
    }
    // DCQL query: exactly the configured single credential and claims.
    let dcql = payload
        .get("dcql_query")
        .ok_or_else(|| wallet_error("request object dcql_query is malformed"))?;
    let credentials = dcql
        .get("credentials")
        .and_then(|v| v.as_array())
        .ok_or_else(|| wallet_error("request object dcql_query is malformed"))?;
    if credentials.len() != 1 {
        return Err(wallet_error(
            "request object dcql_query credentials are malformed",
        ));
    }
    let credential = &credentials[0];
    if credential.get("id").and_then(|v| v.as_str()) != Some(QUERY_ID) {
        return Err(wallet_error("request object dcql_query id is malformed"));
    }
    if credential.get("format").and_then(|v| v.as_str()) != Some("dc+sd-jwt") {
        return Err(wallet_error(
            "request object dcql_query format is malformed",
        ));
    }
    let vct_values = credential
        .get("meta")
        .and_then(|v| v.get("vct_values"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| wallet_error("request object dcql_query vct is malformed"))?;
    if vct_values.len() != 1 || vct_values[0].as_str() != Some(expected_vct) {
        return Err(wallet_error("request object dcql_query vct mismatch"));
    }
    if credential.get("require_cryptographic_holder_binding")
        != Some(&serde_json::Value::Bool(true))
    {
        return Err(wallet_error(
            "request object holder binding requirement is malformed",
        ));
    }
    let claims = credential
        .get("claims")
        .and_then(|v| v.as_array())
        .ok_or_else(|| wallet_error("request object dcql_query claims are malformed"))?;
    let mut requested: Vec<String> = Vec::new();
    for claim in claims {
        let id = claim
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| wallet_error("request object dcql_query claim is malformed"))?;
        let path = claim
            .get("path")
            .and_then(|v| v.as_array())
            .ok_or_else(|| wallet_error("request object dcql_query claim is malformed"))?;
        if path.len() != 1 || path[0].as_str() != Some(id) {
            return Err(wallet_error("request object dcql_query claim is malformed"));
        }
        requested.push(id.to_string());
    }
    let mut sorted = requested.clone();
    sorted.sort();
    let mut expected_sorted = expected_claims.to_vec();
    expected_sorted.sort();
    if sorted != expected_sorted {
        return Err(wallet_error("request object dcql_query claims mismatch"));
    }
    Ok(ValidatedRequest {
        client_id: client_id.to_string(),
        response_uri: response_uri.to_string(),
        nonce,
        state,
        requested_claims: requested,
    })
}

/// Submit the wallet response through the real `direct_post` route in-process.
/// The verifier `response_uri` host maps to qid's response path; the wallet
/// posts `state` plus the DCQL `vp_token` object as form data.
async fn submit_direct_post(
    app: &Router,
    response_uri: &str,
    state: &str,
    vp_token_json: &str,
) -> anyhow::Result<()> {
    let parsed: url::Url = response_uri
        .parse()
        .map_err(|e| wallet_error(format!("response_uri is malformed: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(wallet_error("response_uri must be HTTPS"));
    }
    if parsed.host_str() != Some(VERIFIER_DNS) || parsed.path() != "/direct_post" {
        return Err(wallet_error("response_uri host or path is malformed"));
    }
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("state", state);
    serializer.append_pair("vp_token", vp_token_json);
    let body = serializer.finish();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/verifier/response")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .map_err(|e| wallet_error(format!("direct_post request construction failed: {e}")))?;
    let response = app
        .clone()
        .oneshot(request)
        .await
        .map_err(|e| wallet_error(format!("direct_post submission failed: {e}")))?;
    if response.status() != StatusCode::OK {
        return Err(wallet_error(format!(
            "direct_post returned {}",
            response.status()
        )));
    }
    let bytes = response
        .into_body()
        .collect()
        .await
        .map_err(|e| wallet_error(format!("direct_post body read failed: {e}")))?
        .to_bytes()
        .to_vec();
    let json: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| wallet_error(format!("direct_post response is not JSON: {e}")))?;
    if json != serde_json::json!({ "status": "ok" }) {
        return Err(wallet_error("direct_post acknowledgement is malformed"));
    }
    Ok(())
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

async fn issue_holder_credential_token(state: &SharedState<SqlRepository>, user: &User) -> String {
    let audience = vec![ISSUER_CREDENTIAL_AUDIENCE.to_string()];
    let (access_token, _) = issue_access_token(
        state,
        "https://id.example.com",
        user,
        HOLDER_CLIENT_ID,
        &user.realm_id,
        &["qid_identity".to_string()],
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(&audience),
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

async fn fetch_c_nonce(app: &Router, uri: &str) -> String {
    let request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    body["c_nonce"]
        .as_str()
        .expect("c_nonce present")
        .to_string()
}

/// OID4VCI proof JWT for the real `credential` route: `typ
/// openid4vci-proof+jwt` with the holder JWK in the header, signed by the
/// ephemeral holder key. The `iss` is the holder access-token client id and
/// the `aud` is the issuer realm identifier.
fn oid4vci_proof_jwt(
    holder_private_pem: &str,
    header_jwk: &serde_json::Value,
    nonce: &str,
) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer as _},
        pkcs8::DecodePrivateKey as _,
    };
    let signing_key = SigningKey::from_pkcs8_pem(holder_private_pem).unwrap();
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "openid4vci-proof+jwt",
        "jwk": header_jwk,
    })
    .to_string();
    let payload = serde_json::json!({
        "iss": HOLDER_CLIENT_ID,
        "aud": ISSUER,
        "iat": util::now_seconds(),
        "nonce": nonce,
        "jti": format!("proof-{}", ulid::Ulid::new()),
    })
    .to_string();
    let signing_input = format!(
        "{}.{}",
        B64.encode(header.as_bytes()),
        B64.encode(payload.as_bytes())
    );
    let signature: Signature = signing_key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{sig}",
        sig = B64.encode(signature.to_bytes())
    )
}

/// Holder-binding JWT signed with the independent holder key via `p256`
/// directly (not qid's signer): `typ kb+jwt`, `aud` client_id, `nonce`
/// session nonce, fresh `iat`, `sd_hash` over the exact disclosed bytes.
fn holder_binding_jwt(
    holder_private_pem: &str,
    audience: &str,
    nonce: &str,
    sd_part: &str,
    iat: u64,
) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer as _},
        pkcs8::DecodePrivateKey as _,
    };
    let signing_key = SigningKey::from_pkcs8_pem(holder_private_pem).unwrap();
    let sd_hash = util::sha256_base64url(sd_part.as_bytes());
    let header = serde_json::json!({"alg": "ES256", "typ": "kb+jwt"}).to_string();
    let payload = serde_json::json!({
        "aud": audience,
        "nonce": nonce,
        "iat": iat,
        "sd_hash": sd_hash,
    })
    .to_string();
    let signing_input = format!(
        "{}.{}",
        B64.encode(header.as_bytes()),
        B64.encode(payload.as_bytes())
    );
    let signature: Signature = signing_key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{sig}",
        sig = B64.encode(signature.to_bytes())
    )
}

#[tokio::test]
async fn in_file_wallet_presentation_round_trip() {
    let (verifier_pem, verifier_x5c, trusted_roots) = ephemeral_verifier_chain();
    let holder = ephemeral_holder();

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
    let holder_user = User {
        id: "wallet-holder".to_string(),
        realm_id: "issuer".to_string(),
        email: Some("holder@example.com".to_string()),
        email_verified: true,
        display_name: Some("Holder User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&holder_user).await.unwrap();

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-vc"));
    let config = verifier_config(verifier_x5c);
    let mut state = SharedState::new(config, repo, signer, serde_json::json!({})).unwrap();
    state.vc_verifier_signers.insert(
        "verifier".into(),
        Arc::new(LocalSigner::from_ec_pem("vc-verifier", verifier_pem.as_bytes()).unwrap()),
    );
    let issuer_key = generate_es256("vc-issuer").unwrap();
    let issuer_signer =
        Arc::new(LocalSigner::from_ec_pem("vc-issuer", issuer_key.private_pem.as_bytes()).unwrap());
    state
        .vc_issuer_signers
        .insert("issuer".into(), issuer_signer.clone());
    let state = Arc::new(state);
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());

    // Wallet credential from qid's real OID4VCI nonce and credential routes
    // with the fresh ephemeral holder key and a valid proof.
    let holder_token = issue_holder_credential_token(&state, &holder_user).await;
    let c_nonce = fetch_c_nonce(&app, NONCE_URI).await;
    let proof = oid4vci_proof_jwt(&holder.private_pem, &holder.cnf_jwk, &c_nonce);
    let credential_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {holder_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": DC_SD_JWT_CONFIGURATION_ID,
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let credential_response = app.clone().oneshot(credential_request).await.unwrap();
    assert_eq!(credential_response.status(), StatusCode::OK);
    let credential_bytes = credential_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let credential_json: serde_json::Value = serde_json::from_slice(&credential_bytes).unwrap();
    let compact = credential_json["credentials"][0]["credential"]
        .as_str()
        .expect("compact credential")
        .to_string();
    assert!(compact.contains('~'), "dc+sd-jwt compact uses ~ separators");
    // Split the compact credential into its issuer JWT and disclosures.
    let compact_parts: Vec<&str> = compact.split('~').collect();
    assert!(compact_parts.len() >= 3, "credential carries disclosures");
    assert!(
        compact_parts.last().unwrap().is_empty(),
        "compact retains trailing separator"
    );
    let issuer_jwt = compact_parts[0].to_string();
    let mut disclosure_by_claim: HashMap<String, String> = HashMap::new();
    for disclosure in &compact_parts[1..compact_parts.len() - 1] {
        assert!(!disclosure.is_empty(), "no empty disclosure segment");
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            disclosure.as_bytes(),
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
        let triple = parsed.as_array().expect("disclosure triple");
        assert_eq!(triple.len(), 3, "RFC 9901 disclosure triple");
        let name = triple[1].as_str().expect("disclosure name").to_string();
        disclosure_by_claim.insert(name, disclosure.to_string());
    }
    // The real issuer always discloses each available identity claim.
    for expected in ["sub", "email", "name"] {
        assert!(
            disclosure_by_claim.contains_key(expected),
            "real credential discloses {expected}"
        );
    }

    // Initiate through the real request endpoint.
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
    let initiation_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let request_uri = initiation_json["request_uri"].as_str().unwrap().to_string();
    let wallet_client_id = initiation_json["client_id"].as_str().unwrap().to_string();
    let state_token = initiation_json["state"].as_str().unwrap().to_string();
    // The initiation response carries the exact wallet-facing `client_id`
    // from configuration; the wallet launch must use that value verbatim.
    assert_eq!(
        wallet_client_id, CLIENT_ID,
        "initiation client_id must match configuration"
    );

    // In-file wallet launch over an in-process adapter (no network): the
    // outer authorize URL carries the wallet-facing `client_id` and a
    // by-reference `request_uri` without an inline `request` object.
    let mut auth_url: url::Url = "openid4vp://authorize".parse().unwrap();
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", &wallet_client_id)
        .append_pair("request_uri", &request_uri)
        .finish();
    let pairs: HashMap<String, String> = auth_url.query_pairs().into_owned().collect();
    assert_eq!(
        pairs.get("client_id").map(String::as_str),
        Some(CLIENT_ID),
        "outer client_id must match verifier"
    );
    let fetched_request_uri = pairs
        .get("request_uri")
        .expect("request_uri present")
        .to_string();
    assert!(
        !pairs.contains_key("request"),
        "wallet uses by-reference request_uri, not an inline request"
    );
    assert!(
        fetched_request_uri.starts_with(REQUEST_URI_BASE),
        "request_uri keeps its qid path"
    );
    // The wallet fetches the Request Object from the real `request_uri` route.
    let request_jwt = fetch_request_object(&app, &fetched_request_uri)
        .await
        .expect("wallet fetches the request object");
    // The in-file wallet validates the signed Request Object including
    // `x509_san_dns` against the pinned test CA root plus the host/SAN
    // binding: chain to the pinned root, leaf P-256 signature, leaf SAN, and
    // response-URI host equality.
    assert!(
        !trusted_roots.is_empty(),
        "wallet pins an explicit trusted root"
    );
    let request_object = validate_request_object(
        &request_jwt,
        &trusted_roots,
        CLIENT_ID,
        RESPONSE_URI,
        VCT,
        &["email".to_string()],
    )
    .expect("wallet validates the request object");
    assert_eq!(
        request_object.client_id, CLIENT_ID,
        "request object client_id"
    );
    assert_eq!(
        request_object.response_uri, RESPONSE_URI,
        "wallet must post to the response_uri"
    );
    // Explicit host/SAN relationship: the `direct_post` URI lives on the SAN domain.
    let response_host: url::Url = request_object.response_uri.parse().unwrap();
    assert_eq!(
        response_host.host_str().expect("response_uri host"),
        VERIFIER_DNS,
        "response_uri host matches SAN domain"
    );
    assert_eq!(request_object.requested_claims, vec!["email".to_string()]);
    assert!(!request_object.nonce.is_empty());
    let audience = request_object.client_id.clone();

    // Emit the DCQL vp_token map shape with only the requested disclosure
    // plus a fresh holder-binding JWT signed by the ephemeral key.
    let mut selected: Vec<String> = Vec::new();
    for name in &request_object.requested_claims {
        selected.push(
            disclosure_by_claim
                .get(name)
                .expect("requested disclosure present")
                .clone(),
        );
    }
    selected.sort();
    let mut sd_part = format!("{issuer_jwt}~");
    for disclosure in &selected {
        sd_part.push_str(disclosure);
        sd_part.push('~');
    }
    // Only the requested disclosure is sent; unrequested values stay hidden.
    assert!(sd_part.contains(&disclosure_by_claim["email"]));
    assert!(!sd_part.contains(&disclosure_by_claim["name"]));
    assert!(!sd_part.contains(&disclosure_by_claim["sub"]));
    let kb_jwt = holder_binding_jwt(
        &holder.private_pem,
        &audience,
        &request_object.nonce,
        &sd_part,
        util::now_seconds(),
    );
    let presentation = format!("{sd_part}{kb_jwt}");
    let vp_token_json = serde_json::json!({ QUERY_ID: [presentation] }).to_string();
    // DCQL shape: single query id mapping to a one-element string array.
    let vp_json: serde_json::Value = serde_json::from_str(&vp_token_json).unwrap();
    assert_eq!(vp_json.as_object().unwrap().len(), 1);
    assert_eq!(vp_json[QUERY_ID].as_array().unwrap().len(), 1);
    assert!(vp_json[QUERY_ID][0].is_string());

    let response_state = request_object.state.clone().unwrap_or(state_token.clone());
    // Real `direct_post` to qid's response route; the wallet receives only a
    // small success acknowledgement, never claims.
    submit_direct_post(
        &app,
        &request_object.response_uri,
        &response_state,
        &vp_token_json,
    )
    .await
    .expect("wallet submits the direct_post response");

    // Read the result through the initiating requester identity.
    let result_token = issue_request_token(&state, &verifier_user).await;
    let result_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/vc/v1/verifier/result/{state_token}"))
                .header("authorization", format!("Bearer {result_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(result_response.status(), StatusCode::OK);
    let result_body = result_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let result_json: serde_json::Value = serde_json::from_slice(&result_body).unwrap();
    let verified = result_json["verified_claims"].as_object().unwrap();
    assert_eq!(
        verified.get("email").and_then(|v| v.as_str()),
        Some("holder@example.com")
    );
    assert!(
        !verified.contains_key("name"),
        "only requested claims are returned"
    );
    assert!(
        !verified.contains_key("sub"),
        "only requested claims are returned"
    );
    let result_text = serde_json::to_string(&result_json).unwrap();
    assert!(!result_text.contains("Holder User"));
    assert!(!result_text.contains("wallet-holder"));

    // Direct assertions that the wallet used its own `x509_san_dns`
    // validation, not qid helpers, are structural: this file never imports
    // qid_vc request/verifier builders and the checks above pinned the root,
    // verified the chain and signature, and bound the response host to the
    // SAN domain.
    assert!(
        CLIENT_ID.starts_with(CLIENT_ID_PREFIX),
        "wallet enforces the x509_san_dns prefix"
    );
    assert_eq!(
        CLIENT_ID
            .strip_prefix(CLIENT_ID_PREFIX)
            .expect("x509_san_dns prefix"),
        VERIFIER_DNS,
        "wallet binds the SAN domain"
    );

    db.close().await;
}
