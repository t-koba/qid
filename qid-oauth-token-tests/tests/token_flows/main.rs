#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{
    cache::{MemoryCache, SharedCache},
    config::{InboundProviderConfig, QidConfig},
    error::{QidError, QidResult},
    jwt::Audience,
    models::{Client, ClientType},
    state::SharedState,
    test_helpers, util,
};
use qid_crypto::{
    Jwk, JwtClaims, LocalSigner, jwk::generate_es256, jwt::sign_es256_jwt_with_jwk_header,
};
use qid_storage::{SqlRepository, prelude::*};
#[path = "../../../qid-admin/tests/support/sqlite_fixture.rs"]
#[allow(dead_code)]
mod sqlite_fixture;
use sqlite_fixture::{SqliteTestFixture, TestDatabase};
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};
use tower::ServiceExt;

static DATABASES: SqliteTestFixture = SqliteTestFixture::new("oauth_saml");

struct FailingSamlReplayCache {
    inner: MemoryCache,
}

impl FailingSamlReplayCache {
    fn new() -> Self {
        Self {
            inner: MemoryCache::new(),
        }
    }
}

impl SharedCache for FailingSamlReplayCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.get(key)
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()> {
        self.inner.set(key, value, ttl_seconds)
    }

    fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool> {
        if key.starts_with("assertion:jti:oauth-saml:") {
            return Err(QidError::Internal {
                message: "private replay backend diagnostic".to_string(),
            });
        }
        self.inner.set_if_absent(key, value, ttl_seconds)
    }

    fn delete(&self, key: &str) {
        self.inner.delete(key);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.take(key)
    }
}

async fn json_body(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn post_form(
    app: Router,
    uri: &str,
    form_body: impl Into<String>,
) -> axum::response::Response {
    post_form_with_authorization(app, uri, form_body, None).await
}

async fn post_form_with_authorization(
    app: Router,
    uri: &str,
    form_body: impl Into<String>,
    authorization: Option<&str>,
) -> axum::response::Response {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("Content-Type", "application/x-www-form-urlencoded");
    if let Some(authorization) = authorization {
        builder = builder.header("Authorization", authorization);
    }
    let request = builder.body(Body::from(form_body.into())).unwrap();
    app.oneshot(request).await.unwrap()
}

/// Base64 of `basic-client:wrong` for the registered client_secret_basic client.
const WRONG_BASIC_CREDENTIALS: &str = "YmFzaWMtY2xpZW50Ondyb25n";
/// Base64 of `basic-client:secret`.
const VALID_BASIC_CREDENTIALS: &str = "YmFzaWMtY2xpZW50OnNlY3JldA==";
/// Base64 of `unknown-client:wrong`.
const UNKNOWN_BASIC_CREDENTIALS: &str = "dW5rbm93bi1jbGllbnQ6d3Jvbmc=";

fn assert_no_store_headers(response: &axum::response::Response) {
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["pragma"], "no-cache");
}

async fn assert_saml_server_error(response: axum::response::Response) -> serde_json::Value {
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_no_store_headers(&response);
    assert!(!response.headers().contains_key("www-authenticate"));
    let body = json_body(response).await;
    assert_eq!(
        body,
        serde_json::json!({
            "error": "server_error",
            "error_description": "The authorization server encountered an unexpected condition that prevented it from fulfilling the request."
        })
    );
    assert!(body.get("access_token").is_none());
    body
}

async fn assert_saml_invalid_grant(
    response: axum::response::Response,
) -> (axum::http::HeaderMap, Vec<u8>) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_no_store_headers(&response);
    assert!(!response.headers().contains_key("www-authenticate"));
    let (_, headers, body) = response_parts(response).await;
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "error": "invalid_grant",
            "error_description": "The presented grant credential is invalid, expired, revoked, or does not match the request."
        })
    );
    (headers, body)
}

async fn assert_identical_saml_invalid_grant_responses(
    first: axum::response::Response,
    second: axum::response::Response,
) {
    let (first_headers, first_body) = assert_saml_invalid_grant(first).await;
    let (second_headers, second_body) = assert_saml_invalid_grant(second).await;
    assert_eq!(first_headers, second_headers);
    assert_eq!(first_body, second_body);
}

async fn response_parts(
    response: axum::response::Response,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

async fn mint_access_token(app: Router, token_path: &str, form_body: &str) -> String {
    let response = post_form(app, token_path, form_body.to_string()).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await["access_token"]
        .as_str()
        .unwrap()
        .to_string()
}

fn decode_claims(state: &Arc<SharedState<SqlRepository>>, token: &str) -> JwtClaims {
    state.signer.decode_signature_only(token).unwrap().claims
}

async fn post_token_json(app: Router, token_path: &str, form_body: String) -> serde_json::Value {
    let response = post_form(app, token_path, form_body).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

async fn jwt_oauth_subject(
    app: Router,
    token_path: &str,
    state: &Arc<SharedState<SqlRepository>>,
    client_id: &str,
    assertion: &str,
    token_exchange: bool,
) -> String {
    let assertion = urlencoding::encode(assertion);
    let body = if token_exchange {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id={client_id}&client_secret=secret&subject_token_type=urn:ietf:params:oauth:token-type:jwt&subject_token={assertion}&audience=api://jwt-exchange&scope=jwt-exchange"
        )
    } else {
        format!(
            "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&client_id={client_id}&client_secret=secret&assertion={assertion}&audience=api://jwt-bearer&scope=jwt-bearer"
        )
    };
    let json = post_token_json(app, token_path, body).await;
    decode_claims(state, json["access_token"].as_str().unwrap())
        .sub
        .unwrap()
}

fn test_server(
    audience: &str,
    scopes: &[&str],
    introspection_client: &str,
) -> qid_core::config::OAuthResourceServerConfig {
    let name = audience.strip_prefix("api://").unwrap_or(audience);
    qid_core::config::OAuthResourceServerConfig {
        audience: audience.to_string(),
        resources: vec![format!("https://api.example.com/{name}")],
        scopes: scopes.iter().map(|scope| (*scope).to_string()).collect(),
        introspection_client_ids: vec![introspection_client.to_string()],
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: false,
        high_risk: false,
    }
}

fn dpop_private_pem_and_jwk() -> (String, Jwk) {
    static KEY: OnceLock<(String, Jwk)> = OnceLock::new();
    KEY.get_or_init(|| {
        let generated = generate_es256("dpop-flow-key").expect("DPoP key generation failed");
        (generated.private_pem, generated.public_jwk)
    })
    .clone()
}

fn dpop_proof(jti: &str, nonce: Option<&str>, token_path: &str) -> String {
    let (private_pem, jwk) = dpop_private_pem_and_jwk();
    let mut payload = serde_json::json!({
        "jti": jti,
        "htm": "POST",
        "htu": format!("https://id.example.com{token_path}"),
        "iat": util::now_seconds(),
    });
    if let Some(nonce) = nonce {
        payload["nonce"] = serde_json::json!(nonce);
    }
    sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), &jwk, "dpop+jwt", &payload).unwrap()
}

fn private_key_jwt_jwks() -> serde_json::Value {
    let (_, jwk) = dpop_private_pem_and_jwk();
    serde_json::json!({ "keys": [serde_json::to_value(jwk).expect("JWK serialization failed")] })
}

async fn setup() -> (
    Router,
    String,
    Arc<SharedState<SqlRepository>>,
    TestDatabase,
) {
    setup_with_config(test_helpers::test_config()).await
}

async fn setup_with_config(
    config: QidConfig,
) -> (
    Router,
    String,
    Arc<SharedState<SqlRepository>>,
    TestDatabase,
) {
    setup_with_config_and_shared_cache(config, None).await
}

async fn setup_with_config_and_shared_cache(
    config: QidConfig,
    shared_cache: Option<Arc<dyn SharedCache>>,
) -> (
    Router,
    String,
    Arc<SharedState<SqlRepository>>,
    TestDatabase,
) {
    let db = DATABASES.repository().await;
    let repo = Arc::new(db.repo().clone());
    repo.create_realm(
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let jwks = serde_json::json!({ "keys": [] });
    let mut state = SharedState::new(config, repo, signer, jwks).unwrap();
    if let Some(shared_cache) = shared_cache {
        state = state.with_shared_cache(shared_cache);
    }
    let state = Arc::new(state);
    for client in [
        client_credentials_client("service-client", "client_secret_post"),
        client_credentials_client("basic-client", "client_secret_basic"),
        client_credentials_client("introspection-client", "client_secret_post"),
        token_exchange_client("exchange-client"),
        saml_bearer_client("saml-bearer-client"),
    ] {
        state.repo.create_client(&client).await.unwrap();
    }
    let token_path = state.paths.token.clone();
    let app = qid_oauth::routes(&state.paths, state.config.server.max_dcr_request_bytes)
        .with_state(state.clone());
    (app, token_path, state, db)
}

async fn setup_with_invalid_grant_client() -> (
    Router,
    String,
    Arc<SharedState<SqlRepository>>,
    TestDatabase,
) {
    let (app, token_path, state, db) = setup().await;
    let mut client = base_test_client(
        "invalid-grant-client",
        ClientType::Confidential,
        "client_secret_post",
        vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ],
    );
    client.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    state.repo.create_client(&client).await.unwrap();
    (app, token_path, state, db)
}

fn refresh_token_with_unknown_family(
    state: &Arc<SharedState<SqlRepository>>,
    client_id: &str,
) -> String {
    refresh_token_with_claims(state, client_id, |_| {})
}

fn refresh_token_with_claims(
    state: &Arc<SharedState<SqlRepository>>,
    client_id: &str,
    mutate: impl FnOnce(&mut JwtClaims),
) -> String {
    let now = util::now_seconds() as usize;
    let mut claims = JwtClaims {
        iss: Some("https://id.example.com".to_string()),
        sub: Some("user-1".to_string()),
        aud: Some(Audience::single(client_id)),
        exp: Some(now + 300),
        nbf: Some(0),
        iat: Some(now),
        jti: Some("unknown-family-refresh".to_string()),
        extra: HashMap::from([(
            "family_id".to_string(),
            serde_json::Value::String("missing-family".to_string()),
        )]),
    };
    mutate(&mut claims);
    state.signer.sign(&claims).unwrap()
}

fn base_test_client(
    client_id: &str,
    client_type: ClientType,
    auth_method: &str,
    grant_types: Vec<String>,
) -> Client {
    Client {
        id: format!("client-{client_id}"),
        realm_id: "test".to_string(),
        client_id: client_id.to_string(),
        client_type,
        token_endpoint_auth_method: auth_method.to_string(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: Vec::new(),
        grant_types,
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    }
}

fn jwt_identity_client(client_id: &str, jwk: &Jwk) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        "client_secret_post",
        vec![
            "urn:ietf:params:oauth:grant-type:jwt-bearer".to_string(),
            "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
        ],
    );
    client.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    client.jwks = serde_json::json!({ "keys": [serde_json::to_value(jwk).unwrap()] });
    client
}

fn build_jwt_subject_assertion(
    issuer: &str,
    subject: &str,
    audience: &str,
    jti: &str,
    private_pem: &str,
    jwk: &Jwk,
) -> String {
    let now = util::now_seconds();
    let payload = serde_json::json!({
        "iss": issuer,
        "sub": subject,
        "aud": audience,
        "exp": now + 300,
        "jti": jti,
    });
    sign_es256_jwt_with_jwk_header(private_pem.as_bytes(), jwk, "JWT", &payload).unwrap()
}

fn client_credentials_client(client_id: &str, auth_method: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        auth_method,
        vec!["client_credentials".to_string()],
    );
    client.client_secret_hash = matches!(auth_method, "client_secret_basic" | "client_secret_post")
        .then(|| qid_core::util::client_secret_hash("secret"));
    client
}

fn token_exchange_client(client_id: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        "client_secret_post",
        vec![
            "client_credentials".to_string(),
            "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
        ],
    );
    client.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    client.jwks = private_key_jwt_jwks();
    client
}

fn saml_bearer_client(client_id: &str) -> Client {
    let mut client = base_test_client(
        client_id,
        ClientType::Confidential,
        "client_secret_post",
        vec!["urn:ietf:params:oauth:grant-type:saml2-bearer".to_string()],
    );
    client.client_secret_hash = Some(qid_core::util::client_secret_hash("secret"));
    client
}

fn build_saml_bearer_assertion(subject: &str, audience: &str, expires_at: u64) -> String {
    build_saml_bearer_assertion_with(
        subject,
        audience,
        expires_at,
        "https://saml-idp.example.com",
        include_str!("../../../qid-oauth/tests/data/test-sp.crt"),
        include_str!("../../../qid-oauth/tests/data/test-sp.key"),
    )
}

fn build_saml_bearer_assertion_with(
    subject: &str,
    audience: &str,
    expires_at: u64,
    issuer: &str,
    cert_pem: &str,
    key_pem: &str,
) -> String {
    build_saml_bearer_assertion_with_id(
        subject,
        audience,
        expires_at,
        issuer,
        cert_pem,
        key_pem,
        "assert-saml-bearer-1",
    )
}

fn build_saml_bearer_assertion_with_id(
    subject: &str,
    audience: &str,
    expires_at: u64,
    issuer: &str,
    cert_pem: &str,
    key_pem: &str,
    assertion_id: &str,
) -> String {
    build_saml_bearer_assertion_with_name_id_attributes(
        subject,
        audience,
        expires_at,
        issuer,
        (cert_pem, key_pem),
        assertion_id,
        "",
    )
}

fn build_saml_bearer_assertion_with_name_id_attributes(
    subject: &str,
    audience: &str,
    expires_at: u64,
    issuer: &str,
    signer: (&str, &str),
    assertion_id: &str,
    name_id_attributes: &str,
) -> String {
    build_saml_bearer_assertion_with_name_id_attributes_and_recipient(
        subject,
        (audience, audience),
        expires_at,
        issuer,
        signer,
        assertion_id,
        name_id_attributes,
    )
}

fn build_saml_bearer_assertion_with_audience_and_recipient(
    subject: &str,
    audience: &str,
    recipient: &str,
    expires_at: u64,
    issuer: &str,
    signer: (&str, &str),
    assertion_id: &str,
) -> String {
    build_saml_bearer_assertion_with_name_id_attributes_and_recipient(
        subject,
        (audience, recipient),
        expires_at,
        issuer,
        signer,
        assertion_id,
        "",
    )
}

fn build_saml_bearer_assertion_with_name_id_attributes_and_recipient(
    subject: &str,
    target: (&str, &str),
    expires_at: u64,
    issuer: &str,
    signer: (&str, &str),
    assertion_id: &str,
    name_id_attributes: &str,
) -> String {
    let (audience, recipient) = target;
    let (cert_pem, key_pem) = signer;
    let now = util::now_seconds();
    let unsigned = format!(
        r##"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="{assertion_id}" Version="2.0" IssueInstant="{now}">
  <saml:Issuer>{issuer}</saml:Issuer>
  <!--SIGNATURE-->
  <saml:Subject>
    <saml:NameID{name_id_attributes}>{subject}</saml:NameID>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData Recipient="{recipient}" NotOnOrAfter="{expires_at}"/>
    </saml:SubjectConfirmation>
  </saml:Subject>
  <saml:Conditions NotBefore="{now}" NotOnOrAfter="{expires_at}">
    <saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>
  </saml:Conditions>
  <saml:AuthnStatement AuthnInstant="{now}"/>
</saml:Assertion>"##
    );
    let cert_body: String = cert_pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let signature = format!(
        r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#{assertion_id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"##,
        cert_body.trim()
    );
    let template = unsigned.replace("<!--SIGNATURE-->", &signature);
    let mut keys = bergshamra_keys::KeysManager::new();
    keys.add_key(
        bergshamra_keys::loader::load_rsa_private_pem(key_pem.as_bytes())
            .expect("test SAML private key must load"),
    );
    bergshamra_dsig::sign::sign(&bergshamra_dsig::DsigContext::new(keys), &template)
        .expect("SAML bearer assertion must sign in the enforced inbound profile")
}

fn saml_inbound_provider(issuer: &str, certificate: &str) -> InboundProviderConfig {
    InboundProviderConfig {
        id: "synthetic-saml-idp".to_string(),
        kind: "saml".to_string(),
        issuer: issuer.to_string(),
        authorization_response_iss_parameter_supported: false,
        enabled: true,
        domains: Vec::new(),
        social_provider: None,
        client_id: None,
        client_secret: None,
        token_url: None,
        userinfo_url: None,
        jit_provisioning: false,
        account_linking: false,
        claim_mappings: Vec::new(),
        jwks_uri: None,
        jwks: None,
        saml_signing_certificates: vec![certificate.to_string()],
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
    }
}

fn config_with_saml_trust(issuer: &str, certificate: &str) -> QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.federation.enabled = true;
    config.realms[0].protocols.federation.inbound_providers =
        vec![saml_inbound_provider(issuer, certificate)];
    config
}

async fn setup_with_saml_trust(
    issuer: &str,
    certificate: &str,
) -> (
    Router,
    String,
    Arc<SharedState<SqlRepository>>,
    TestDatabase,
) {
    setup_with_config(config_with_saml_trust(issuer, certificate)).await
}

mod errors;
mod exchange;
mod subject;
