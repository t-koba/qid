//! Sequence 835: browser-usable AAuth consent on the Person Server host.
//!
//! Drives the real assembled routers (`qid_oidc::routes` merged with
//! `qid_session::auth_routes`, plus the production CSRF layer) with the
//! Person Server `Host`: enrollment and the interaction come from the agent
//! flow, but the browser session comes only from an HTTP password login on
//! the Person Server host. No session is ever seeded or injected.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode},
};
use qid_core::{
    config::ServerPaths,
    models::{AuditEvent, PasswordCredential, User},
    state::SharedState,
    tenant::{RealmId, TenantId},
};
use qid_crypto::{ARGON2ID_ALGORITHM, Argon2idParams, LocalSigner, hash_password_with_params};
use qid_storage::{SqlRepository, prelude::*};
use std::sync::Arc;
use tower::ServiceExt;

const ISSUER: &str = "https://ps.example.com";
const PS_HOST: &str = "ps.example.com";
const REALM: &str = "test";
const OWNER: &str = "owner";
const OWNER_EMAIL: &str = "alice@example.com";
const PASSWORD: &str = "correct-password-123!";
const AGENT: &str = "aauth:alice@example.com";
const RESOURCE: &str = "https://api.example.com";
const SUBJECT_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

async fn setup() -> (
    axum::Router,
    Arc<SharedState<SqlRepository>>,
    serde_json::Value,
    String,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ps-subject.bin"), SUBJECT_SECRET).unwrap();
    let repo = SqlRepository::connect(&format!("sqlite:{}", dir.path().join("e2e.db").display()))
        .await
        .unwrap();
    repo.migrate().await.unwrap();

    let mut config = qid_core::test_helpers::test_config();
    config.realms[0].id = REALM.to_string();
    config.realms[0].issuer = "https://id.example.com".to_string();
    config.realms[0].protocols.aauth.person_server_issuer = Some(ISSUER.to_string());
    config.realms[0].protocols.aauth.subject_secret_file = Some(
        dir.path()
            .join("ps-subject.bin")
            .to_string_lossy()
            .into_owned(),
    );
    let cookie_name = config.realms[0].sessions.browser.cookie_name.clone();

    repo.create_realm(
        &TenantId::from("tenant-e2e"),
        &RealmId::from(REALM),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: OWNER.into(),
        realm_id: REALM.into(),
        email: Some(OWNER_EMAIL.into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.store_password_credential(&PasswordCredential {
        user_id: OWNER.into(),
        hash: hash_password_with_params(PASSWORD, &Argon2idParams::new(8, 1, 1)).unwrap(),
        algorithm: ARGON2ID_ALGORITHM.to_string(),
    })
    .await
    .unwrap();

    let generated = qid_crypto::jwk::generate_es256("e2e").unwrap();
    let public_jwk = serde_json::to_value(&generated.public_jwk).unwrap();
    let now = qid_core::util::now_seconds();
    repo.put_aauth_agent_enrollment(
        &qid_core::aauth::AgentEnrollment {
            realm_id: REALM.into(),
            person_server_issuer: ISSUER.into(),
            agent_id: AGENT.into(),
            user_id: OWNER.into(),
            public_key_jwk: public_jwk.clone(),
            created_at_epoch_seconds: now - 60,
            expires_at_epoch_seconds: now + 3600,
            revoked_at_epoch_seconds: None,
        },
        &AuditEvent {
            id: "enroll".into(),
            realm_id: Some(REALM.into()),
            actor: "admin".into(),
            action: "aauth.agent_enrollment.put".into(),
            target_type: "user".into(),
            target_id: OWNER.into(),
            reason: String::new(),
            metadata_json: serde_json::json!({}),
            created_at: now,
            previous_hash: None,
            event_hash: None,
        },
    )
    .await
    .unwrap();

    let repo = Arc::new(repo);
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(
        SharedState::new(
            config,
            Arc::clone(&repo),
            signer,
            serde_json::json!({"keys": []}),
        )
        .unwrap(),
    );
    let paths = ServerPaths::default();
    let limiter = Arc::new(qid_session::PasswordAttemptLimiter::new());
    // Same composition production serves (see qidd/src/main.rs
    // `with_http_middleware`): OIDC routes (including AAuth) plus the
    // session password API, behind the same same-origin CSRF layer and the
    // production CSP layer (`script-src 'none'`).
    let app = qid_oidc::routes_with_password_attempt_limiter(&paths, Arc::clone(&limiter))
        .merge(qid_session::auth_routes_with_password_attempt_limiter(
            &paths, limiter,
        ))
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            qid_http::CsrfConfig::new(paths, "https"),
            qid_http::csrf_protection_layer,
        ))
        .layer(axum::middleware::from_fn(qid_http::csp_headers_layer));
    assert_eq!(cookie_name, "__Host-qid", "host-only cookie prefix");
    (app, state, public_jwk, generated.private_pem, dir)
}

// --- Minimal RFC 9421 signing helpers (mirrors qid-oidc test support) ---

fn hwk(public_jwk: &serde_json::Value) -> String {
    use base64::Engine as _;
    format!(
        "hwk={}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(public_jwk).unwrap())
    )
}

fn signature_input(label: &str, components: &[&str], created: u64, alg: &str) -> String {
    format!(
        "{label}=({});created={created};alg=\"{alg}\"",
        components
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(" ")
    )
}

fn signature_value(label: &str, raw: &[u8]) -> String {
    use base64::Engine as _;
    format!(
        "{label}=:{}:",
        base64::engine::general_purpose::STANDARD.encode(raw)
    )
}

fn ec_sign(private_pem: &str, message: &[u8]) -> Vec<u8> {
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::DecodePrivateKey as _;
    let signing = p256::ecdsa::SigningKey::from_pkcs8_pem(private_pem).expect("ec test key");
    let signature: p256::ecdsa::Signature = signing.sign(message);
    signature.to_bytes().to_vec()
}

fn content_digest(body: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(body))
    )
}

fn signature_base(
    method: &str,
    authority: &str,
    path: &str,
    key: &str,
    digest: &str,
    params_text: &str,
    order: &[&str],
) -> Vec<u8> {
    let mut lines = Vec::new();
    for component in order {
        let value = match *component {
            "@method" => method.to_ascii_uppercase(),
            "@authority" => authority.to_ascii_lowercase(),
            "@path" => path.to_owned(),
            "content-digest" => digest.to_owned(),
            "signature-key" => key.to_owned(),
            _ => unreachable!("test covered set"),
        };
        lines.push(format!("\"{component}\": {value}"));
    }
    lines.push(format!("\"@signature-params\": {params_text}"));
    lines.join("\n").into_bytes()
}

fn signed_headers(
    method: &str,
    path: &str,
    public_jwk: &serde_json::Value,
    private_pem: &str,
    created: u64,
    digest: Option<&str>,
) -> HeaderMap {
    let components: &[&str] = match digest {
        Some(_) => &[
            "@method",
            "@authority",
            "@path",
            "content-digest",
            "signature-key",
        ],
        None => &["@method", "@authority", "@path", "signature-key"],
    };
    let key = hwk(public_jwk);
    let input = signature_input("sig1", components, created, "ES256");
    let params_text = input[input.find('(').unwrap()..].to_owned();
    let base = signature_base(
        method,
        PS_HOST,
        path,
        &key,
        digest.unwrap_or_default(),
        &params_text,
        components,
    );
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static(PS_HOST));
    headers.insert("signature-key", key.parse().unwrap());
    headers.insert("signature-input", input.parse().unwrap());
    headers.insert(
        "signature",
        signature_value("sig1", &ec_sign(private_pem, &base))
            .parse()
            .unwrap(),
    );
    if let Some(digest) = digest {
        headers.insert("content-digest", digest.parse().unwrap());
    }
    headers
}

async fn send(
    app: axum::Router,
    method: Method,
    uri: &str,
    headers: HeaderMap,
    body: Option<serde_json::Value>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let request = builder
        .body(body.map_or_else(Body::empty, |json| {
            Body::from(serde_json::to_vec(&json).unwrap())
        }))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let response_headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, response_headers, bytes)
}

async fn send_form(
    app: axum::Router,
    method: Method,
    uri: &str,
    headers: HeaderMap,
    fields: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let body = fields
        .iter()
        .map(|(k, v)| format!("{}={}", urlencoding_encode(k), urlencoding_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    builder = builder.header("content-type", "application/x-www-form-urlencoded");
    let request = builder.body(Body::from(body)).unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let response_headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, response_headers, bytes)
}

fn html_unescape(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
}

fn form_action(page: &str) -> String {
    let marker = "action=\"";
    let start = page.find(marker).expect("form action missing") + marker.len();
    let rest = &page[start..];
    let end = rest.find('"').expect("form action unterminated");
    html_unescape(&rest[..end])
}

fn hidden_input(page: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\"");
    let start = page
        .find(&marker)
        .unwrap_or_else(|| panic!("hidden input {name} missing"));
    let rest = &page[start..];
    let value_marker = "value=\"";
    let value_start = rest.find(value_marker).expect("hidden value missing") + value_marker.len();
    let value_rest = &rest[value_start..];
    let end = value_rest.find('"').expect("hidden value unterminated");
    html_unescape(&value_rest[..end])
}

fn assert_no_credentials_in_url(url: &str) {
    assert!(
        !url.contains(PASSWORD),
        "credentials must never appear in a URL: {url}"
    );
    assert!(
        !url.contains(OWNER_EMAIL),
        "credentials must never appear in a URL: {url}"
    );
}

fn requirement_code(headers: &HeaderMap) -> String {
    let value = headers
        .get("aauth-requirement")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let start = value.find("code=\"").unwrap() + 6;
    let rest = &value[start..];
    rest[..rest.find('"').unwrap()].to_owned()
}

fn pending_id(headers: &HeaderMap) -> String {
    headers
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .strip_prefix("/person-token/pending/")
        .unwrap()
        .to_owned()
}

fn session_cookie_value(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("__Host-qid=")
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn browser_consent_on_person_server_host() {
    let (app, _state, public_jwk, private_pem, _dir) = setup().await;

    // 1. Agent opens an interaction through the real signed flow.
    let open_body = serde_json::json!({"resource": RESOURCE, "capabilities": ["interaction"]});
    let open_bytes = serde_json::to_vec(&open_body).unwrap();
    let digest = content_digest(&open_bytes);
    let (status, headers, _) = send(
        app.clone(),
        Method::POST,
        "/person-token",
        signed_headers(
            "POST",
            "/person-token",
            &public_jwk,
            &private_pem,
            qid_core::util::now_seconds(),
            Some(&digest),
        ),
        Some(open_body),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let code = requirement_code(&headers);
    let interaction_id = pending_id(&headers);

    let page_uri = format!(
        "/person-token/interaction?code={}",
        urlencoding_encode(&code)
    );
    assert_no_credentials_in_url(&page_uri);
    let mut no_cookie = HeaderMap::new();
    no_cookie.insert("host", HeaderValue::from_static(PS_HOST));

    // 2a. Browser without a cookie gets the no-JS sign-in page on the same
    // host, with no interaction details leaked. Production CSP applies.
    let mut html_headers = no_cookie.clone();
    html_headers.insert("accept", HeaderValue::from_static("text/html"));
    let (status, response_headers, body) = send(
        app.clone(),
        Method::GET,
        &page_uri,
        html_headers.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        response_headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    let csp = response_headers
        .get("content-security-policy")
        .expect("production CSP must be present")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        csp.contains("script-src 'none'"),
        "production CSP must disable scripts: {csp}"
    );
    let page = String::from_utf8(body).unwrap();
    assert!(page.contains("Sign in to continue"), "{page}");
    assert!(
        !page.contains("<script"),
        "no-JS page must not contain scripts: {page}"
    );
    assert!(
        page.contains("method=\"post\""),
        "sign-in must be a plain POST form: {page}"
    );
    let signin_action = form_action(&page);
    assert_eq!(signin_action, "/person-token/interaction/signin", "{page}");
    let signin_return_to = hidden_input(&page, "return_to");
    assert_eq!(signin_return_to, page_uri, "{page}");
    assert!(
        !page.contains(AGENT),
        "sign-in page must not leak the agent"
    );
    assert!(
        !page.contains(RESOURCE),
        "sign-in page must not leak the resource"
    );

    // 2b. The JSON API keeps its 401 contract for non-HTML clients.
    let (status, _, body) =
        send(app.clone(), Method::GET, &page_uri, no_cookie.clone(), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "unauthorized");

    // 3. The browser submits the sign-in form exactly as a JS-disabled
    // browser would: form-encoded credentials in the body, never in the URL.
    let mut form_headers = no_cookie.clone();
    form_headers.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, login_headers, body) = send_form(
        app.clone(),
        Method::POST,
        &signin_action,
        form_headers.clone(),
        &[
            ("email", OWNER_EMAIL),
            ("password", PASSWORD),
            ("return_to", &signin_return_to),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let location = login_headers["location"].to_str().unwrap().to_owned();
    assert_eq!(location, page_uri, "{location}");
    assert_no_credentials_in_url(&location);
    let set_cookie = login_headers["set-cookie"].to_str().unwrap().to_owned();
    assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
    assert!(
        !set_cookie.to_ascii_lowercase().contains("domain="),
        "host-only: {set_cookie}"
    );
    let session = session_cookie_value(&set_cookie);

    // 3b. An evil form return_to falls back instead of redirecting away.
    let (status, evil_headers, _) = send_form(
        app.clone(),
        Method::POST,
        &signin_action,
        form_headers.clone(),
        &[
            ("email", OWNER_EMAIL),
            ("password", PASSWORD),
            ("return_to", "https://evil.example/x"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let evil_location = evil_headers["location"].to_str().unwrap().to_owned();
    assert!(!evil_location.contains("evil.example"), "{evil_location}");
    assert_no_credentials_in_url(&evil_location);

    let mut cookie_headers = HeaderMap::new();
    cookie_headers.insert("host", HeaderValue::from_static(PS_HOST));
    cookie_headers.insert("cookie", format!("__Host-qid={session}").parse().unwrap());
    let mut cookie_html = cookie_headers.clone();
    cookie_html.insert("accept", HeaderValue::from_static("text/html"));

    // 4. The JSON lookup still works for API callers after login.
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &page_uri,
        cookie_headers.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["interaction_id"], interaction_id);
    assert_eq!(json["agent_id"], AGENT);

    // 5. Following the sign-in redirect lands on the no-JS consent page.
    assert_no_credentials_in_url(&location);
    let (status, response_headers, body) = send(
        app.clone(),
        Method::GET,
        &location,
        cookie_html.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        response_headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    let csp = response_headers
        .get("content-security-policy")
        .expect("production CSP must be present")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(csp.contains("script-src 'none'"), "{csp}");
    let page = String::from_utf8(body).unwrap();
    assert!(!page.contains("<script"), "{page}");
    assert!(page.contains(AGENT), "{page}");
    assert!(page.contains(RESOURCE), "{page}");
    assert!(page.contains(&interaction_id), "{page}");
    assert!(page.contains("Approve") && page.contains("Deny"), "{page}");
    assert!(
        page.contains("/person-token/interaction/decide"),
        "consent forms must post to the form decide endpoint: {page}"
    );
    assert!(
        page.contains(&format!("/person-token/pending/{interaction_id}"))
            || page.contains(&interaction_id),
        "{page}"
    );
    let decide_action = form_action(&page);
    assert_eq!(decide_action, "/person-token/interaction/decide", "{page}");
    let decide_code = hidden_input(&page, "code");

    // 5b. An evil return_to is ignored: the consent page renders with no
    // trace of the attacker host.
    let evil_uri = format!("{page_uri}&return_to=https://evil.example/x");
    assert_no_credentials_in_url(&evil_uri);
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &evil_uri,
        cookie_html.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page = String::from_utf8(body).unwrap();
    assert!(!page.contains("evil.example"), "{page}");
    assert!(page.contains(AGENT), "{page}");

    // 5c. Without a session, an evil return_to falls back to the interaction
    // URL in the sign-in page.
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &evil_uri,
        html_headers.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let page = String::from_utf8(body).unwrap();
    assert!(!page.contains("evil.example"), "{page}");
    assert!(!page.contains("<script"), "{page}");
    assert!(page.contains("/person-token/interaction?code="), "{page}");
    assert_eq!(hidden_input(&page, "return_to"), page_uri);

    // 6. Approve through the no-JS consent form (same-origin form POST).
    let mut decide_headers = cookie_headers.clone();
    decide_headers.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, decide_response, body) = send_form(
        app.clone(),
        Method::POST,
        &decide_action,
        decide_headers.clone(),
        &[("code", &decide_code), ("decision", "approve")],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let decided_location = decide_response["location"].to_str().unwrap().to_owned();
    assert_no_credentials_in_url(&decided_location);
    assert!(
        decided_location.contains("/person-token/interaction?code="),
        "{decided_location}"
    );

    // 6b. Following the decide redirect renders the decided completion view:
    // the agent can now fetch the token.
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &decided_location,
        cookie_html.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let page = String::from_utf8(body).unwrap();
    assert!(!page.contains("<script"), "{page}");
    assert!(page.contains("Approved"), "{page}");
    assert!(
        page.contains(&format!("/person-token/pending/{interaction_id}")),
        "completion view must point the agent at its pending poll: {page}"
    );

    // 7. The agent now completes issuance through the existing flow.
    let issue_body = serde_json::json!({"resource": RESOURCE});
    let issue_bytes = serde_json::to_vec(&issue_body).unwrap();
    let digest = content_digest(&issue_bytes);
    let (status, _, body) = send(
        app.clone(),
        Method::POST,
        "/person-token",
        signed_headers(
            "POST",
            "/person-token",
            &public_jwk,
            &private_pem,
            qid_core::util::now_seconds(),
            Some(&digest),
        ),
        Some(issue_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json.get("person_token").and_then(|v| v.as_str()).is_some());

    // 8. Deny path works too: open a second interaction for a resource
    // with no active grant yet, and deny it through the no-JS form.
    let open_body = serde_json::json!({"resource": "https://other.example.com", "capabilities": ["interaction"]});
    let open_bytes = serde_json::to_vec(&open_body).unwrap();
    let digest = content_digest(&open_bytes);
    let (status, headers, _) = send(
        app.clone(),
        Method::POST,
        "/person-token",
        signed_headers(
            "POST",
            "/person-token",
            &public_jwk,
            &private_pem,
            qid_core::util::now_seconds(),
            Some(&digest),
        ),
        Some(open_body),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let deny_code = requirement_code(&headers);
    let deny_pending = pending_id(&headers);
    let deny_uri = format!(
        "/person-token/interaction?code={}",
        urlencoding_encode(&deny_code)
    );
    assert_no_credentials_in_url(&deny_uri);
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &deny_uri,
        cookie_html.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let deny_page = String::from_utf8(body).unwrap();
    assert!(!deny_page.contains("<script"), "{deny_page}");
    let deny_action = form_action(&deny_page);
    let deny_form_code = hidden_input(&deny_page, "code");
    let mut deny_headers = cookie_headers.clone();
    deny_headers.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, deny_response, _) = send_form(
        app.clone(),
        Method::POST,
        &deny_action,
        deny_headers,
        &[("code", &deny_form_code), ("decision", "deny")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let deny_location = deny_response["location"].to_str().unwrap().to_owned();
    assert_no_credentials_in_url(&deny_location);
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &deny_location,
        cookie_html.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let denied_page = String::from_utf8(body).unwrap();
    assert!(denied_page.contains("Denied"), "{denied_page}");
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &format!("/person-token/pending/{deny_pending}"),
        signed_headers(
            "GET",
            &format!("/person-token/pending/{deny_pending}"),
            &public_jwk,
            &private_pem,
            qid_core::util::now_seconds(),
            None,
        ),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{}",
        String::from_utf8_lossy(&body)
    );

    // 9. Negative: deciding without the session cookie fails closed.
    let mut anon = HeaderMap::new();
    anon.insert("host", HeaderValue::from_static(PS_HOST));
    anon.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, _, _) = send_form(
        app.clone(),
        Method::POST,
        "/person-token/interaction/decide",
        anon,
        &[("code", &deny_code), ("decision", "approve")],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 10. Negative: a cross-origin form decide is rejected by the CSRF layer.
    let mut cross = cookie_headers.clone();
    cross.insert("origin", HeaderValue::from_static("https://evil.example"));
    let (status, _, _) = send_form(
        app.clone(),
        Method::POST,
        "/person-token/interaction/decide",
        cross,
        &[("code", &deny_code), ("decision", "approve")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

fn urlencoding_encode(value: &str) -> String {
    // Crockford codes need no escapes, but keep the return-target builder
    // honest for any code shape the server may emit.
    value
        .chars()
        .flat_map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
                vec![c.to_string()]
            } else {
                vec![format!("%{:02X}", c as u32)]
            }
        })
        .collect::<Vec<_>>()
        .concat()
}
