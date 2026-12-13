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

// --- Push-required browser fixtures (mirrors qid-session/tests/password_push.rs) ---
//
// Reuses the storage enrollment pattern (`try_issue_push_registration` +
// `attempt_push_registration`) and the strict COSE device-proof pattern
// (`registration/login_payload` + `verify_login` via the JSON decision
// endpoint) from the session push tests: `push_factor_satisfied` flips to
// unsatisfied only once this device is enrolled, and approval goes through
// the same `push::record_decision` core the JSON API uses. Delivery is
// observed through the same `NotificationTransport` stub the session tests
// use.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as PUSH_URL_SAFE};
use qid_core::{
    config::ServerNotificationConfig,
    models::{PushAuthenticator, PushDecision, PushPublicJwk, PushRegistrationChallenge},
    notification::{NotificationRequest, NotificationResponse, NotificationTransport},
};

#[derive(Default)]
struct PushDelivery {
    requests: std::sync::Mutex<Vec<NotificationRequest>>,
}

#[async_trait::async_trait]
impl NotificationTransport for PushDelivery {
    async fn send(&self, req: NotificationRequest) -> Result<NotificationResponse, String> {
        self.requests.lock().unwrap().push(req);
        Ok(NotificationResponse {
            status: 202,
            sent: true,
            provider_message_id: None,
        })
    }
}

fn push_device_key() -> ring::signature::EcdsaKeyPair {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &rng,
    )
    .unwrap();
    ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        pkcs8.as_ref(),
        &rng,
    )
    .unwrap()
}

fn push_sign(key: &ring::signature::EcdsaKeyPair, payload: Vec<u8>) -> Vec<u8> {
    use ring::rand::SystemRandom;
    let protected = vec![0xa1, 1, 0x26];
    let mut signed = Vec::new();
    ciborium::into_writer(
        &(
            "Signature1",
            ciborium::Value::Bytes(protected.clone()),
            ciborium::Value::Bytes(vec![]),
            ciborium::Value::Bytes(payload.clone()),
        ),
        &mut signed,
    )
    .unwrap();
    let signature = key.sign(&SystemRandom::new(), &signed).unwrap();
    let mut proof = Vec::new();
    ciborium::into_writer(
        &ciborium::Value::Array(vec![
            ciborium::Value::Bytes(protected),
            ciborium::Value::Map(vec![]),
            ciborium::Value::Bytes(payload),
            ciborium::Value::Bytes(signature.as_ref().to_vec()),
        ]),
        &mut proof,
    )
    .unwrap();
    proof
}

async fn push_enroll(state: &Arc<SharedState<SqlRepository>>) -> ring::signature::EcdsaKeyPair {
    use ring::signature::KeyPair as _;
    let key = push_device_key();
    let point = key.public_key().as_ref();
    let now = qid_core::util::now_seconds();
    let nonce = PUSH_URL_SAFE.encode([1; 32]);
    let registration = PushRegistrationChallenge {
        authenticator: PushAuthenticator {
            id: "push-device".into(),
            realm_id: REALM.into(),
            user_id: OWNER.into(),
            destination: "account-owned-destination".into(),
            device_name: "Test Phone".into(),
            device_platform: "android".into(),
            public_jwk: PushPublicJwk::EC {
                crv: "P-256".into(),
                x: PUSH_URL_SAFE.encode(&point[1..33]),
                y: PUSH_URL_SAFE.encode(&point[33..]),
            },
            created_at: now,
            revoked_at: None,
        },
        nonce_verifier: qid_core::util::sha256_hex(nonce.as_bytes()),
        expires_at: now + 300,
        max_attempts: 2,
        attempt_count: 0,
    };
    assert!(
        state
            .repo
            .try_issue_push_registration(&registration, 5, 3600)
            .await
            .unwrap()
    );
    let proof = push_sign(
        &key,
        qid_mfa::push::registration_payload(&registration, &nonce).unwrap(),
    );
    qid_mfa::push::verify_registration(&registration, &nonce, &proof).unwrap();
    assert!(
        state
            .repo
            .attempt_push_registration(&registration, true, qid_core::util::now_seconds())
            .await
            .unwrap()
    );
    key
}

async fn setup_push() -> (
    axum::Router,
    Arc<SharedState<SqlRepository>>,
    serde_json::Value,
    String,
    Arc<PushDelivery>,
    ring::signature::EcdsaKeyPair,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("ps-subject.bin"), SUBJECT_SECRET).unwrap();
    let repo = SqlRepository::connect(&format!(
        "sqlite:{}",
        dir.path().join("e2e-push.db").display()
    ))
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
    // Same push policy the session tests use: push required once enrolled,
    // with a real delivery stub so the challenge actually sends.
    config.realms[0].authentication.mfa.push.enabled = true;
    config.server.public_base_url = "https://id.example.com".to_string();
    config.server.notification = Some(ServerNotificationConfig {
        provider: "https://delivery.example.com".to_string(),
        timeout_seconds: 5,
        max_concurrent_deliveries: 1,
    });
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
    let delivery = Arc::new(PushDelivery::default());
    let mut state = SharedState::new(
        config,
        Arc::clone(&repo),
        signer,
        serde_json::json!({"keys": []}),
    )
    .unwrap();
    state = state.with_notification_transport(delivery.clone());
    let state = Arc::new(state);
    let device_key = push_enroll(&state).await;
    let paths = ServerPaths::default();
    let limiter = Arc::new(qid_session::PasswordAttemptLimiter::new());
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
    (
        app,
        state,
        public_jwk,
        generated.private_pem,
        delivery,
        device_key,
        dir,
    )
}

fn push_binding_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("__Host-qid-password-push="))
        .and_then(|value| value.split(';').next().map(str::to_string))
}

fn has_session_cookie(headers: &HeaderMap) -> bool {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| {
            value.starts_with("__Host-qid=") && !value.starts_with("__Host-qid-password-push=")
        })
}

#[tokio::test]
async fn browser_push_approval_on_person_server_host() {
    let (app, state, public_jwk, private_pem, delivery, device_key, _dir) = setup_push().await;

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

    let page_uri = format!(
        "/person-token/interaction?code={}",
        urlencoding_encode(&code)
    );
    assert_no_credentials_in_url(&page_uri);
    let mut no_cookie = HeaderMap::new();
    no_cookie.insert("host", HeaderValue::from_static(PS_HOST));
    let mut html_headers = no_cookie.clone();
    html_headers.insert("accept", HeaderValue::from_static("text/html"));

    // 2. Form sign-in with valid credentials starts a push challenge and
    // renders the no-JS approval-pending page (no session yet).
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &page_uri,
        html_headers.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let page = String::from_utf8(body).unwrap();
    let signin_action = form_action(&page);
    assert_eq!(signin_action, "/person-token/interaction/signin", "{page}");
    let signin_return_to = hidden_input(&page, "return_to");
    assert_eq!(signin_return_to, page_uri);

    let mut form_headers = no_cookie.clone();
    form_headers.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, pending_headers, body) = send_form(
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
        StatusCode::ACCEPTED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    // A push challenge was actually started: the delivery stub observed it.
    assert_eq!(delivery.requests.lock().unwrap().len(), 1);
    let sent = delivery.requests.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        sent.channel,
        qid_core::notification::NotificationChannel::Push
    );
    assert_eq!(sent.recipient, "account-owned-destination");
    // No session is created before approval.
    assert!(
        !has_session_cookie(&pending_headers),
        "pending must not set a session cookie: {pending_headers:?}"
    );
    let push_cookie =
        push_binding_cookie(&pending_headers).expect("pending must set the push binding cookie");
    assert!(push_cookie.starts_with("__Host-qid-password-push="));
    for protection in [
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Path=/",
        "Max-Age=",
    ] {
        let raw: Vec<String> = pending_headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        assert!(
            raw.iter().any(|v| v.contains(protection)),
            "push cookie must carry {protection}: {raw:?}"
        );
    }
    let csp = pending_headers
        .get("content-security-policy")
        .expect("production CSP must be present")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(csp.contains("script-src 'none'"), "{csp}");
    assert!(
        pending_headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html"),
        "{pending_headers:?}"
    );
    let page = String::from_utf8(body).unwrap();
    assert!(!page.contains("<script"), "{page}");
    assert!(page.contains("Approve sign-in"), "{page}");
    assert_no_credentials_in_url(&page);
    let push_action = form_action(&page);
    assert_eq!(
        push_action, "/person-token/interaction/signin/push",
        "{page}"
    );
    let challenge_id = hidden_input(&page, "challenge_id");
    let push_user_id = hidden_input(&page, "user_id");
    assert_eq!(push_user_id, OWNER);
    let push_return_to = hidden_input(&page, "return_to");
    assert_eq!(push_return_to, page_uri);
    assert!(
        !page.contains(PASSWORD),
        "challenge page must not echo credentials"
    );
    // Display-only transaction number matches the device delivery.
    assert!(
        page.contains(sent.data_json["transaction_number"].as_str().unwrap()),
        "{page}"
    );
    assert_eq!(
        challenge_id,
        sent.data_json["challenge_id"].as_str().unwrap()
    );
    // The challenge is stored and still undecided.
    let stored = state
        .repo
        .get_push_login(&RealmId::from(REALM), OWNER, &challenge_id)
        .await
        .unwrap()
        .expect("push challenge must be stored");
    assert!(stored.decision.is_none());
    assert_eq!(stored.user_id, OWNER);

    // 3. Completion POST before approval renders pending again with no
    // session cookie.
    let mut push_headers = no_cookie.clone();
    push_headers.insert("origin", HeaderValue::from_static(ISSUER));
    push_headers.insert("cookie", push_cookie.parse().unwrap());
    let (status, waiting_headers, body) = send_form(
        app.clone(),
        Method::POST,
        &push_action,
        push_headers.clone(),
        &[
            ("challenge_id", &challenge_id),
            ("user_id", &push_user_id),
            ("return_to", &push_return_to),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert!(
        !has_session_cookie(&waiting_headers),
        "waiting must not set a session cookie: {waiting_headers:?}"
    );
    let waiting_page = String::from_utf8(body).unwrap();
    assert!(waiting_page.contains("Still waiting"), "{waiting_page}");
    assert!(!waiting_page.contains("<script"), "{waiting_page}");

    // 3b. Swapped hidden fields and a missing binding both fail closed
    // with no session, exactly as the JSON API rejects them.
    let mut swapped = push_headers.clone();
    swapped.insert("cookie", push_cookie.parse().unwrap());
    let (status, swapped_headers, _) = send_form(
        app.clone(),
        Method::POST,
        &push_action,
        swapped,
        &[
            ("challenge_id", &challenge_id),
            ("user_id", "other-user"),
            ("return_to", &push_return_to),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!has_session_cookie(&swapped_headers));
    let mut anon_push = no_cookie.clone();
    anon_push.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, anon_headers, _) = send_form(
        app.clone(),
        Method::POST,
        &push_action,
        anon_push,
        &[
            ("challenge_id", &challenge_id),
            ("user_id", &push_user_id),
            ("return_to", &push_return_to),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!has_session_cookie(&anon_headers));

    // 4. The device approves through the existing JSON decision path.
    let nonce = sent.data_json["nonce"].as_str().unwrap().to_owned();
    let proof = push_sign(
        &device_key,
        qid_mfa::push::login_payload(&stored, &nonce, PushDecision::Approve).unwrap(),
    );
    let decision_path = "/api/v1/test/auth/password/push/decision";
    let mut decision_headers = HeaderMap::new();
    decision_headers.insert("host", HeaderValue::from_static(PS_HOST));
    let (status, _, body) = send(
        app.clone(),
        Method::POST,
        decision_path,
        decision_headers,
        Some(serde_json::json!({
            "realm_id": REALM,
            "user_id": OWNER,
            "challenge_id": challenge_id,
            "nonce": nonce,
            "decision": PushDecision::Approve,
            "proof": PUSH_URL_SAFE.encode(proof),
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "{}",
        String::from_utf8_lossy(&body)
    );

    // 5. Completion POST after approval sets the session cookie and 303
    // redirects to the interaction, clearing the push binding.
    let (status, complete_headers, body) = send_form(
        app.clone(),
        Method::POST,
        &push_action,
        push_headers.clone(),
        &[
            ("challenge_id", &challenge_id),
            ("user_id", &push_user_id),
            ("return_to", &push_return_to),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let location = complete_headers["location"].to_str().unwrap().to_owned();
    assert_eq!(location, page_uri, "{location}");
    assert_no_credentials_in_url(&location);
    assert!(
        has_session_cookie(&complete_headers),
        "approved completion must set a session cookie: {complete_headers:?}"
    );
    let raw: Vec<String> = complete_headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_owned))
        .collect();
    assert!(
        raw.iter()
            .any(|v| v.starts_with("__Host-qid-password-push=") && v.contains("Max-Age=0")),
        "approved completion must clear the push binding: {raw:?}"
    );
    let session = raw
        .iter()
        .find(|v| v.starts_with("__Host-qid=") && !v.starts_with("__Host-qid-password-push="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("__Host-qid=")
        .unwrap()
        .to_owned();

    // 6. Following the redirect lands on the consent page; approve through
    // the no-JS decide form and the agent is issued a token.
    let mut cookie_headers = HeaderMap::new();
    cookie_headers.insert("host", HeaderValue::from_static(PS_HOST));
    cookie_headers.insert("cookie", format!("__Host-qid={session}").parse().unwrap());
    let mut cookie_html = cookie_headers.clone();
    cookie_html.insert("accept", HeaderValue::from_static("text/html"));
    let (status, _, body) = send(
        app.clone(),
        Method::GET,
        &location,
        cookie_html.clone(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let page = String::from_utf8(body).unwrap();
    assert!(page.contains(AGENT), "{page}");
    assert!(page.contains(RESOURCE), "{page}");
    let decide_action = form_action(&page);
    assert_eq!(decide_action, "/person-token/interaction/decide", "{page}");
    let decide_code = hidden_input(&page, "code");
    let mut decide_headers = cookie_headers.clone();
    decide_headers.insert("origin", HeaderValue::from_static(ISSUER));
    let (status, _decide_response, body) = send_form(
        app.clone(),
        Method::POST,
        &decide_action,
        decide_headers,
        &[("code", &decide_code), ("decision", "approve")],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );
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
