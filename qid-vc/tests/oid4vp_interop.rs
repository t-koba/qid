//! Independent-wallet OID4VP interop: qid verifier with an external SpruceID wallet.
//!
//! Exercises the real `request_uri` and `direct_post` routes in-process with an
//! independently maintained wallet (`spruceid/openid4vp` at the pinned rev).
//! The wallet pins an ephemeral test CA root and validates the signed Request
//! Object as `x509_san_dns` through SpruceID APIs (chain plus signature, with
//! an explicit response-URI host/SAN check), then obtains its credential from
//! qid's real OID4VCI `nonce` and `credential` routes with an ephemeral holder
//! key, selects only the DCQL-requested disclosure, and submits through
//! SpruceID `Wallet::submit_response`. Wallet and issuer keys are ephemeral;
//! no static private key or credential is committed.

#![cfg(test)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use openid4vp::{
    core::{
        authorization_request::{
            AuthorizationRequest, RequestIndirection,
            parameters::{ClientId, ClientIdScheme, State as RequestState},
            verification::{RequestVerifier, verifier::P256Verifier, x509_san},
        },
        credential_format::{ClaimFormatDesignation, ClaimFormatMap, ClaimFormatPayload},
        metadata::{
            WalletMetadata,
            parameters::wallet::{
                AuthorizationEndpoint, ClientIdPrefixesSupported,
                RequestObjectSigningAlgValuesSupported, VpFormatsSupported,
            },
        },
        response::parameters::{VpToken, VpTokenItem},
        response::{AuthorizationResponse, UnencodedAuthorizationResponse},
        util::AsyncHttpClient,
    },
    wallet::Wallet,
};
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

/// In-process HTTP adapter: forwards wallet GET/POST calls to the qid router
/// without any runtime network. `request_uri` keeps its qid path;
/// the verifier `response_uri` maps to qid's `direct_post` response route.
#[derive(Clone)]
struct InProcessHttpClient {
    app: Router,
}

impl InProcessHttpClient {
    fn route_path(uri: &str) -> String {
        let parsed: url::Url = uri.parse().expect("wallet request uri");
        let path = parsed.path().to_string();
        let query = parsed.query().map(|q| format!("?{q}")).unwrap_or_default();
        if parsed.host_str() == Some("verifier.example.com") && path == "/direct_post" {
            return format!("/vc/v1/verifier/response{query}");
        }
        format!("{path}{query}")
    }
}

#[async_trait::async_trait]
impl AsyncHttpClient for InProcessHttpClient {
    async fn execute(
        &self,
        request: axum::http::Request<Vec<u8>>,
    ) -> anyhow::Result<axum::http::Response<Vec<u8>>> {
        let (parts, body) = request.into_parts();
        let path = Self::route_path(&parts.uri.to_string());
        let mut builder = Request::builder().method(parts.method.clone()).uri(path);
        for (name, value) in parts.headers.iter() {
            builder = builder.header(name, value);
        }
        let axum_request = builder.body(Body::from(body)).unwrap();
        let response = self.app.clone().oneshot(axum_request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        let mut http_builder = axum::http::Response::builder().status(status);
        for (name, value) in headers.iter() {
            http_builder = http_builder.header(name, value);
        }
        Ok(http_builder.body(bytes).unwrap())
    }
}

/// Independent wallet: SpruceID validation for `x509_san_dns`, no qid
/// request-builder or verifier code on the wallet path. The wallet pins the
/// ephemeral test CA root explicitly and checks the response-URI host against
/// the SAN domain before delegating signature and chain validation to
/// SpruceID.
struct IndependentWallet {
    metadata: WalletMetadata,
    http_client: InProcessHttpClient,
    trusted_roots: Vec<Certificate>,
}

impl IndependentWallet {
    fn new(http_client: InProcessHttpClient, trusted_roots: Vec<Certificate>) -> Self {
        let mut vp_formats = ClaimFormatMap::new();
        vp_formats.insert(
            ClaimFormatDesignation::DcSdJwt,
            ClaimFormatPayload::Other(serde_json::json!({})),
        );
        let mut metadata = WalletMetadata::new(
            AuthorizationEndpoint("openid4vp://authorize".parse().unwrap()),
            VpFormatsSupported(vp_formats),
            None,
        );
        let _ = metadata.insert(ClientIdPrefixesSupported(vec![ClientIdScheme(
            ClientIdScheme::X509_SAN_DNS.to_string(),
        )]));
        let _ = metadata.insert(RequestObjectSigningAlgValuesSupported(vec![
            "ES256".to_string(),
        ]));
        Self {
            metadata,
            http_client,
            trusted_roots,
        }
    }
}

#[async_trait::async_trait]
impl RequestVerifier for IndependentWallet {
    async fn x509_san_dns(
        &self,
        decoded_request: &openid4vp::core::authorization_request::AuthorizationRequestObject,
        request_jwt: Option<String>,
    ) -> anyhow::Result<()> {
        let jwt = request_jwt.expect("x509_san_dns request must be a signed JWT");
        // Explicit response-URI host/SAN binding: the `direct_post` URI must be
        // https on the SAN domain from the `x509_san_dns` client id.
        let client_id = decoded_request
            .client_id()
            .expect("client_id present")
            .0
            .clone();
        let san_domain = client_id
            .strip_prefix(&format!("{}:", ClientIdScheme::X509_SAN_DNS))
            .expect("x509_san_dns prefix");
        let return_uri = decoded_request.return_uri();
        let host = return_uri.host_str().expect("response_uri has a host");
        if !host.eq_ignore_ascii_case(san_domain) {
            anyhow::bail!("response_uri host does not match client_id SAN domain");
        }
        assert!(
            !self.trusted_roots.is_empty(),
            "wallet pins an explicit trusted root"
        );
        x509_san::validate::<P256Verifier>(
            self.metadata(),
            decoded_request,
            jwt,
            Some(&self.trusted_roots),
            None,
        )
        .map_err(|e| anyhow::anyhow!("{e:#}"))?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl Wallet for IndependentWallet {
    type HttpClient = InProcessHttpClient;

    fn metadata(&self) -> &WalletMetadata {
        &self.metadata
    }

    fn http_client(&self) -> &Self::HttpClient {
        &self.http_client
    }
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
async fn independent_wallet_presentation_round_trip() {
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

    // Independent wallet over an in-process adapter (no network).
    let http_client = InProcessHttpClient { app: app.clone() };
    let wallet = IndependentWallet::new(http_client, trusted_roots);
    let mut auth_url: url::Url = "openid4vp://authorize".parse().unwrap();
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", &wallet_client_id)
        .append_pair("request_uri", &request_uri)
        .finish();
    let authorization_endpoint: url::Url = "openid4vp://authorize".parse().unwrap();
    let auth_request = AuthorizationRequest::from_url(auth_url, &authorization_endpoint).unwrap();
    // Outer `client_id` must match the signed request object.
    assert_eq!(
        auth_request.client_id.as_deref(),
        Some(CLIENT_ID),
        "outer client_id must match verifier"
    );
    assert!(matches!(
        auth_request.request_indirection,
        RequestIndirection::ByReference { .. }
    ));
    // SpruceID validates the signed Request Object including `x509_san_dns`
    // against the pinned test CA root plus the host/SAN binding.
    let request_object = auth_request.validate(&wallet).await.unwrap();
    assert_eq!(
        request_object.client_id().unwrap().0,
        CLIENT_ID,
        "request object client_id"
    );
    assert_eq!(
        request_object.return_uri().as_str(),
        RESPONSE_URI,
        "wallet must post to the response_uri"
    );
    // Explicit host/SAN relationship: the `direct_post` URI lives on the SAN domain.
    let response_host = request_object
        .return_uri()
        .host_str()
        .expect("response_uri host")
        .to_string();
    assert_eq!(
        response_host, VERIFIER_DNS,
        "response_uri host matches SAN domain"
    );
    let dcql = request_object
        .dcql_query()
        .expect("dcql_query present")
        .expect("dcql_query parses");
    assert_eq!(dcql.credentials().len(), 1);
    let credential_query = &dcql.credentials()[0];
    assert_eq!(credential_query.id(), QUERY_ID);
    assert_eq!(
        credential_query.format(),
        &ClaimFormatDesignation::DcSdJwt,
        "wallet expects dc+sd-jwt"
    );
    let mut requested: Vec<String> = credential_query
        .claims()
        .expect("claims present")
        .iter()
        .map(|c| c.claim_name().unwrap().to_string())
        .collect();
    requested.sort();
    assert_eq!(requested, vec!["email".to_string()]);
    let nonce = request_object.nonce().to_string();
    assert!(!nonce.is_empty());
    let audience = request_object.client_id().unwrap().0.clone();

    // Emit the DCQL vp_token map shape with only the SpruceID-selected
    // disclosure plus a fresh holder-binding JWT signed by the ephemeral key.
    let mut selected: Vec<String> = Vec::new();
    for name in &requested {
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
        &nonce,
        &sd_part,
        util::now_seconds(),
    );
    let presentation = format!("{sd_part}{kb_jwt}");
    let mut vp_token = VpToken::new();
    vp_token.insert(
        QUERY_ID.to_string(),
        vec![VpTokenItem::String(presentation.clone())],
    );
    // DCQL shape: single query id mapping to a one-element string array.
    let vp_json = serde_json::to_value(&vp_token).unwrap();
    assert_eq!(vp_json.as_object().unwrap().len(), 1);
    assert_eq!(vp_json[QUERY_ID].as_array().unwrap().len(), 1);
    assert!(vp_json[QUERY_ID][0].is_string());

    let response_state = request_object
        .state()
        .map(|s| s.unwrap())
        .map(|s| RequestState(s.0));
    let unencoded = match response_state {
        Some(st) => UnencodedAuthorizationResponse::with_state(vp_token, st),
        None => UnencodedAuthorizationResponse::new(vp_token),
    };
    let redirect = wallet
        .submit_response(request_object, AuthorizationResponse::Unencoded(unencoded))
        .await
        .unwrap();
    assert!(redirect.is_none(), "direct_post answers JSON, no redirect");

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

    // Direct assertions that the wallet used SpruceID validation, not qid helpers,
    // are structural: this file never imports qid_vc request/verifier builders.
    let wallet_client_check = ClientId(CLIENT_ID.to_string());
    assert_eq!(
        wallet_client_check.resolve_prefix().unwrap().0,
        ClientIdScheme::X509_SAN_DNS
    );

    db.close().await;
}
