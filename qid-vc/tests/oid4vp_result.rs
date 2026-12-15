//! Verifier result polling: pending, wallet acknowledgement without claims,
//! requester-bound reads, replay safety, failure handling and TTL expiry.

#![cfg(test)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use qid_core::{
    cache::{MemoryCache, SharedCache},
    error::QidResult,
    jwt::{Audience, JwtClaims, Signer},
    models::{User, VcCredentialStatusRecord},
    state::SharedState,
    test_helpers, util,
};
use qid_crypto::{Jwk, LocalSigner, jwk::generate_es256};
use qid_oauth::endpoints::{TokenIssueClaims, issue_access_token};
use qid_storage::{SqlRepository, prelude::*};
use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use tokio::sync::OnceCell;
use tower::ServiceExt;

const REQUEST_AUDIENCE: &str = "api://qid/vc-verifier-request";
const OTHER_AUDIENCE: &str = "api://qid/other";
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

/// Test-only [`SharedCache`] wrapper with a deterministic virtual TTL clock.
///
/// `MemoryCache` uses `Instant`, while the result endpoint also validates its
/// wall-clock `exp`; a virtual cache clock exercises the configured TTL
/// boundary without sleeps or short request lifetimes.
struct ExpiringCache {
    inner: MemoryCache,
    now: AtomicU64,
    expires_at: Mutex<HashMap<String, u64>>,
    oid4vp_ttl_writes: Mutex<Vec<(String, u64)>>,
}

impl ExpiringCache {
    fn new() -> Self {
        Self {
            inner: MemoryCache::new(),
            now: AtomicU64::new(0),
            expires_at: Mutex::new(HashMap::new()),
            oid4vp_ttl_writes: Mutex::new(Vec::new()),
        }
    }

    fn advance(&self, seconds: u64) {
        self.now.fetch_add(seconds, Ordering::SeqCst);
    }

    /// Simulate elapsed request time without sleeping. The handler reads its
    /// wall-clock deadline from the serialized session/result, so shift those
    /// timestamps by the same amount that the virtual cache clock advances;
    /// their absolute deadline in virtual time remains unchanged.
    fn simulate_elapsed_request_time(
        &self,
        session_key: &str,
        result_key: &str,
        elapsed_seconds: u64,
        backing_ttl_seconds: u64,
    ) {
        for key in [session_key, result_key] {
            let bytes = self.inner.get(key).expect("stored OID4VP record");
            let mut record: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let exp = record["exp"].as_u64().expect("record expiry");
            record["exp"] = serde_json::json!(exp.saturating_sub(elapsed_seconds));
            self.inner
                .set(
                    key,
                    serde_json::to_vec(&record).unwrap(),
                    backing_ttl_seconds,
                )
                .unwrap();
        }
        self.advance(elapsed_seconds);
    }

    fn virtual_now(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn expiry_for(&self, key: &str) -> Option<u64> {
        self.expires_at.lock().unwrap().get(key).copied()
    }

    fn record_oid4vp_ttl(&self, key: &str, ttl_seconds: u64) {
        if key.starts_with("oid4vp:session:") || key.starts_with("oid4vp:result:") {
            let expires_at = self.virtual_now().saturating_add(ttl_seconds);
            self.expires_at
                .lock()
                .unwrap()
                .insert(key.to_string(), expires_at);
            self.oid4vp_ttl_writes
                .lock()
                .unwrap()
                .push((key.to_string(), ttl_seconds));
        }
    }

    fn evict_if_expired(&self, key: &str) -> bool {
        let now = self.virtual_now();
        let expired = {
            let mut expiries = self.expires_at.lock().unwrap();
            if expiries
                .get(key)
                .is_some_and(|expires_at| now >= *expires_at)
            {
                expiries.remove(key);
                true
            } else {
                false
            }
        };
        if expired {
            self.inner.delete(key);
        }
        expired
    }

    fn forget_expiry(&self, key: &str) {
        self.expires_at.lock().unwrap().remove(key);
    }
}

impl SharedCache for ExpiringCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        if self.evict_if_expired(key) {
            return None;
        }
        let value = self.inner.get(key);
        if value.is_none() {
            self.forget_expiry(key);
        }
        value
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()> {
        self.inner.set(key, value, ttl_seconds)?;
        self.record_oid4vp_ttl(key, ttl_seconds);
        Ok(())
    }

    fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool> {
        self.evict_if_expired(key);
        let inserted = self.inner.set_if_absent(key, value, ttl_seconds)?;
        if inserted {
            self.record_oid4vp_ttl(key, ttl_seconds);
        }
        Ok(inserted)
    }

    fn delete(&self, key: &str) {
        self.inner.delete(key);
        self.forget_expiry(key);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        if self.evict_if_expired(key) {
            return None;
        }
        let value = self.inner.take(key);
        self.forget_expiry(key);
        value
    }

    fn take_and_replace_if_matches(
        &self,
        take_key: &str,
        match_key: &str,
        expected_match_value: &[u8],
        replacement_value: Vec<u8>,
        replacement_ttl_seconds: u64,
    ) -> QidResult<bool> {
        if self.evict_if_expired(take_key) || self.evict_if_expired(match_key) {
            return Ok(false);
        }
        let replaced = self.inner.take_and_replace_if_matches(
            take_key,
            match_key,
            expected_match_value,
            replacement_value,
            replacement_ttl_seconds,
        )?;
        if replaced {
            self.forget_expiry(take_key);
            self.record_oid4vp_ttl(match_key, replacement_ttl_seconds);
        }
        Ok(replaced)
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_counter_pair(
        &self,
        first_key: &str,
        first_max: u32,
        second_key: &str,
        second_max: u32,
        window_seconds: u64,
        first_candidate: ulid::Ulid,
        second_candidate: ulid::Ulid,
    ) -> QidResult<Option<qid_core::cache::CounterPairWindows>> {
        self.inner.reserve_counter_pair(
            first_key,
            first_max,
            second_key,
            second_max,
            window_seconds,
            first_candidate,
            second_candidate,
        )
    }

    fn release_counter_pair(
        &self,
        first_key: &str,
        first_generation: ulid::Ulid,
        second_key: &str,
        second_generation: ulid::Ulid,
        window_seconds: u64,
    ) -> QidResult<()> {
        self.inner.release_counter_pair(
            first_key,
            first_generation,
            second_key,
            second_generation,
            window_seconds,
        )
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

fn verifier_config(ttl: u64) -> qid_core::config::QidConfig {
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
    ttl: u64,
) -> (
    Router,
    Arc<SharedState<SqlRepository>>,
    User,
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
    let requester = User {
        id: "requester-user".to_string(),
        realm_id: "verifier".to_string(),
        email: Some("requester@example.com".to_string()),
        email_verified: true,
        display_name: Some("Requester".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    let other_user = User {
        id: "other-user".to_string(),
        realm_id: "verifier".to_string(),
        email: Some("other@example.com".to_string()),
        email_verified: true,
        display_name: Some("Other".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&requester).await.unwrap();
    repo.create_user(&other_user).await.unwrap();

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-vc"));
    let config = verifier_config(ttl);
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
    (app, state, requester, other_user, fixture, db)
}

async fn issue_token(
    state: &SharedState<SqlRepository>,
    user: &User,
    client_id: &str,
    audiences: &[String],
    cnf: Option<&serde_json::Value>,
) -> String {
    let (access_token, _) = issue_access_token(
        state,
        "https://id.example.com",
        user,
        client_id,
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

async fn post_initiation(app: Router, token: &str) -> (StatusCode, serde_json::Value) {
    let response = app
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
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    (status, json)
}

async fn get_result(
    app: Router,
    state_token: &str,
    token: Option<&str>,
) -> axum::response::Response {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(format!("/vc/v1/verifier/result/{state_token}"));
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    app.oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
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
        _ => unreachable!(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_presentation(
    fixture: &Fixture,
    disclosed: &[&str],
    audience: &str,
    nonce: &str,
    kb_iat: u64,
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
    let kb_jwt = fixture
        .holder_signer
        .sign_with_typ(&kb_claims, "kb+jwt")
        .unwrap();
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

fn form_body(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in pairs {
        serializer.append_pair(name, value);
    }
    serializer.finish()
}

async fn post_wallet(
    app: Router,
    state_token: &str,
    presentation: &str,
) -> axum::response::Response {
    let vp_token = serde_json::json!({ QUERY_ID: [presentation] }).to_string();
    app.oneshot(
        Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/verifier/response")
            .header("content-type", FORM)
            .body(Body::from(form_body(&[
                ("state", state_token),
                ("vp_token", &vp_token),
            ])))
            .unwrap(),
    )
    .await
    .unwrap()
}

async fn response_json(
    response: axum::response::Response,
) -> (StatusCode, serde_json::Value, String) {
    let status = response.status();
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    (status, json, text)
}

#[tokio::test]
async fn result_poll_binds_requester_and_returns_claims_without_wallet_leak() {
    let (app, state, requester, other_user, fixture, db) = setup(600).await;
    let token = issue_token(
        &state,
        &requester,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let (status, json) = post_initiation(app.clone(), &token).await;
    assert_eq!(status, StatusCode::OK);
    let request_uri = json["request_uri"].as_str().unwrap().to_string();
    let state_token = json["state"].as_str().unwrap().to_string();
    assert_eq!(request_uri, format!("{REQUEST_URI_BASE}/{state_token}"));

    // Pending for the initiating requester.
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    let (status, json, _) = response_json(response).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(json, serde_json::json!({ "status": "pending" }));

    // Wallet flow completes the session.
    state
        .repo
        .store_vc_credential_status(&live_status(&fixture))
        .await
        .unwrap();
    let session = qid_vc::peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap();
    let now = util::now_seconds();
    let presentation = build_presentation(
        &fixture,
        &["sub", "email", "name"],
        CLIENT_ID,
        &session.nonce,
        now,
        fixture.issued_at,
        fixture.expires_at,
    );
    let wallet_body = form_body(&[
        ("state", &state_token),
        (
            "vp_token",
            &serde_json::json!({ QUERY_ID: [presentation.clone()] }).to_string(),
        ),
    ]);
    let wallet_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/verifier/response")
                .header("content-type", FORM)
                .body(Body::from(wallet_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    let (wallet_status, wallet_json, wallet_text) = response_json(wallet_response).await;
    assert_eq!(wallet_status, StatusCode::OK);
    assert_eq!(wallet_json, serde_json::json!({ "status": "ok" }));
    assert!(!wallet_text.contains("holder@example.com"));
    assert!(!wallet_text.contains(&presentation));

    // Same requester now reads only the requested claims.
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    let (status, json, text) = response_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json["verified_claims"],
        serde_json::json!({ "email": "holder@example.com" })
    );
    assert!(!text.contains(&presentation));
    assert!(!text.contains("Holder User"));

    // Repeated reads retry safely until expiry.
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    let (status, json, _) = response_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json["verified_claims"],
        serde_json::json!({ "email": "holder@example.com" })
    );

    // Another client with the same user cannot read.
    let other_client = issue_token(
        &state,
        &requester,
        "other-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let response = get_result(app.clone(), &state_token, Some(&other_client)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // Another user with the same client cannot read.
    let other_token = issue_token(
        &state,
        &other_user,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let response = get_result(app.clone(), &state_token, Some(&other_token)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // Wallet replay cannot process twice, and the stored result is untouched.
    let replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/verifier/response")
                .header("content-type", FORM)
                .body(Body::from(wallet_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    let (status, json, _) = response_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json["verified_claims"],
        serde_json::json!({ "email": "holder@example.com" })
    );

    db.close().await;
}

#[tokio::test]
async fn result_requires_audience_and_sender_constraint() {
    let (app, state, requester, _other, _fixture, db) = setup(600).await;
    let token = issue_token(
        &state,
        &requester,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let (_, json) = post_initiation(app.clone(), &token).await;
    let state_token = json["state"].as_str().unwrap().to_string();

    // Wrong audience is rejected like initiation.
    let other_aud = issue_token(
        &state,
        &requester,
        "requester-client",
        &[OTHER_AUDIENCE.to_string()],
        None,
    )
    .await;
    let response = get_result(app.clone(), &state_token, Some(&other_aud)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Missing bearer is rejected.
    let response = get_result(app.clone(), &state_token, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Sender-constrained tokens still require proof.
    let cnf = serde_json::json!({ "jkt": "MncI0uw8fSQQJ5JpJdIfkyIa2Yew4j3lH5T-K0L4" });
    let constrained = issue_token(
        &state,
        &requester,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        Some(&cnf),
    )
    .await;
    let response = get_result(app.clone(), &state_token, Some(&constrained)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    db.close().await;
}

#[tokio::test]
async fn failed_proof_yields_no_claims() {
    let (app, state, requester, _other, fixture, db) = setup(600).await;
    let token = issue_token(
        &state,
        &requester,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let (_, json) = post_initiation(app.clone(), &token).await;
    let state_token = json["state"].as_str().unwrap().to_string();
    state
        .repo
        .store_vc_credential_status(&live_status(&fixture))
        .await
        .unwrap();
    let session = qid_vc::peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap();
    let now = util::now_seconds();
    let mut presentation = build_presentation(
        &fixture,
        &["sub", "email", "name"],
        CLIENT_ID,
        &session.nonce,
        now,
        fixture.issued_at,
        fixture.expires_at,
    );
    // Tamper the presentation so verification fails after the atomic take.
    let last = presentation.pop().unwrap();
    presentation.push(if last == 'A' { 'B' } else { 'A' });
    let response = post_wallet(app.clone(), &state_token, &presentation).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // The requester sees only a generic failure, never claims or raw material.
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    db.close().await;
}

#[tokio::test]
async fn result_expires_with_request_ttl() {
    // Comfortably live TTL keeps the first authenticated poll well inside both
    // the cache TTL and the wall-clock `exp`; expiry is then forced
    // deterministically between polls, with no sleeps or 1s TTL.
    let (app, state, requester, _other, _fixture, db) = setup(600).await;
    drop(app);
    let cache = Arc::new(ExpiringCache::new());
    let state = Arc::new(
        Arc::try_unwrap(state)
            .map_err(|_| "test state must be uniquely owned after dropping app")
            .unwrap()
            .with_shared_cache(cache.clone()),
    );
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());
    let token = issue_token(
        &state,
        &requester,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let wall_start = util::now_seconds();
    let (_, json) = post_initiation(app.clone(), &token).await;
    let state_token = json["state"].as_str().unwrap().to_string();
    let session_key = format!("oid4vp:session:{}:{state_token}", state_token.len());
    let result_key = format!("oid4vp:result:{}:{state_token}", state_token.len());
    let session_deadline = cache
        .expiry_for(&session_key)
        .expect("session TTL recorded");
    let result_deadline = cache.expiry_for(&result_key).expect("result TTL recorded");
    assert_eq!(session_deadline - cache.virtual_now(), 600);
    assert_eq!(result_deadline - cache.virtual_now(), 600);
    assert_eq!(session_deadline, result_deadline);
    {
        let ttl_writes = cache.oid4vp_ttl_writes.lock().unwrap();
        assert_eq!(ttl_writes.len(), 2, "one session and one pending result");
        assert!(ttl_writes.iter().all(|(_, ttl)| *ttl == 600));
    }

    // The result's stored expiry exactly matches the original signed request
    // expiry, and the cache entries both honor the configured request TTL.
    let session_bytes = cache.inner.get(&session_key).expect("stored session");
    let result_bytes = cache.inner.get(&result_key).expect("stored pending result");
    let session: serde_json::Value = serde_json::from_slice(&session_bytes).unwrap();
    let result: serde_json::Value = serde_json::from_slice(&result_bytes).unwrap();
    let session_exp = session["exp"].as_u64().unwrap();
    assert_eq!(result["exp"].as_u64().unwrap(), session_exp);
    let request_object = session["request_object"].as_str().unwrap();
    let request_parts: Vec<&str> = request_object.split('.').collect();
    assert_eq!(request_parts.len(), 3, "request object is a signed JWT");
    let request_payload = URL_SAFE_NO_PAD.decode(request_parts[1]).unwrap();
    let request_claims: serde_json::Value = serde_json::from_slice(&request_payload).unwrap();
    assert_eq!(request_claims["exp"].as_u64().unwrap(), session_exp);
    assert_eq!(
        request_claims["exp"].as_u64().unwrap() - request_claims["iat"].as_u64().unwrap(),
        600
    );
    assert!(session_exp > util::now_seconds());
    assert!(session_exp >= wall_start + 600);

    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    // The request and result remain available through 599 virtual seconds,
    // then both expire at the exact 600-second TTL boundary.
    cache.advance(599);
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    cache.advance(1);
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    db.close().await;
}

#[tokio::test]
async fn completed_result_keeps_original_request_deadline() {
    let (app, state, requester, _other, fixture, db) = setup(600).await;
    drop(app);
    let cache = Arc::new(ExpiringCache::new());
    let state = Arc::new(
        Arc::try_unwrap(state)
            .map_err(|_| "test state must be uniquely owned after dropping app")
            .unwrap()
            .with_shared_cache(cache.clone()),
    );
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());
    let token = issue_token(
        &state,
        &requester,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let (_, json) = post_initiation(app.clone(), &token).await;
    let state_token = json["state"].as_str().unwrap().to_string();
    let session_key = format!("oid4vp:session:{}:{state_token}", state_token.len());
    let result_key = format!("oid4vp:result:{}:{state_token}", state_token.len());
    let original_deadline = cache
        .expiry_for(&session_key)
        .expect("session TTL recorded");
    assert_eq!(
        original_deadline,
        cache
            .expiry_for(&result_key)
            .expect("pending result TTL recorded")
    );

    let initial_session: serde_json::Value =
        serde_json::from_slice(&cache.inner.get(&session_key).expect("stored session")).unwrap();
    let initial_result: serde_json::Value =
        serde_json::from_slice(&cache.inner.get(&result_key).expect("stored pending result"))
            .unwrap();
    let original_exp = initial_session["exp"].as_u64().unwrap();
    assert_eq!(initial_result["exp"].as_u64().unwrap(), original_exp);
    let request_object = initial_session["request_object"].as_str().unwrap();
    let request_parts: Vec<&str> = request_object.split('.').collect();
    let request_payload = URL_SAFE_NO_PAD.decode(request_parts[1]).unwrap();
    let request_claims: serde_json::Value = serde_json::from_slice(&request_payload).unwrap();
    let signed_request_exp = request_claims["exp"].as_u64().unwrap();
    assert_eq!(signed_request_exp, original_exp);

    // Model completion after 200 seconds have elapsed: the virtual cache is
    // advanced and the cached protocol expiries are shifted by the same
    // amount, preserving the original deadline at virtual time 600.
    cache.simulate_elapsed_request_time(&session_key, &result_key, 200, 600);
    assert_eq!(cache.virtual_now(), 200);
    assert_eq!(cache.expiry_for(&result_key), Some(original_deadline));

    state
        .repo
        .store_vc_credential_status(&live_status(&fixture))
        .await
        .unwrap();
    let session = qid_vc::peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap();
    let presentation = build_presentation(
        &fixture,
        &["email"],
        CLIENT_ID,
        &session.nonce,
        util::now_seconds(),
        fixture.issued_at,
        fixture.expires_at,
    );
    let wallet_response = post_wallet(app.clone(), &state_token, &presentation).await;
    let (wallet_status, wallet_json, wallet_text) = response_json(wallet_response).await;
    assert_eq!(wallet_status, StatusCode::OK);
    assert_eq!(wallet_json, serde_json::json!({ "status": "ok" }));
    assert!(!wallet_text.contains("holder@example.com"));
    assert!(!wallet_text.contains(&presentation));

    let completion_ttl = {
        let ttl_writes = cache.oid4vp_ttl_writes.lock().unwrap();
        assert_eq!(
            ttl_writes.len(),
            3,
            "session, pending result, and completion"
        );
        assert_eq!(ttl_writes[0].1, 600);
        assert_eq!(ttl_writes[1].1, 600);
        let completion_ttl = ttl_writes[2].1;
        assert!(completion_ttl > 0 && completion_ttl <= 400);
        completion_ttl
    };
    assert!(
        cache.expiry_for(&session_key).is_none(),
        "session is consumed"
    );
    let completed_deadline = cache.expiry_for(&result_key).expect("completed result TTL");
    assert!(completed_deadline <= original_deadline);
    assert_eq!(
        completed_deadline,
        cache.virtual_now() + completion_ttl,
        "replacement uses only the remaining request lifetime"
    );

    let session_exp_after_completion = session.exp;
    let result_bytes = cache
        .inner
        .get(&result_key)
        .expect("stored verified result");
    let result: serde_json::Value = serde_json::from_slice(&result_bytes).unwrap();
    let result_exp = result["exp"].as_u64().unwrap();
    assert_eq!(result_exp, session_exp_after_completion);
    assert!(result_exp <= signed_request_exp);

    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    let (status, json, _) = response_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json["verified_claims"],
        serde_json::json!({ "email": "holder@example.com" })
    );

    let remaining = completed_deadline - cache.virtual_now();
    assert!(remaining > 0);
    cache.advance(remaining - 1);
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::OK);
    cache.advance(1);
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    db.close().await;
}
