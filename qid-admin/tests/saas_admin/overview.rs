use super::*;
use axum::http::HeaderMap;
use qid_core::models::{AuditEvent, PasswordCredential};
use qid_crypto::{ARGON2ID_ALGORITHM, Argon2idParams, hash_password_with_params};
use serde_json::json;

const REALM: &str = "test";
const TENANT: &str = "tenant-overview";

async fn seed_realm_and_admin(
    state: &SharedState<SqlRepository>,
    admin_subject: &str,
    source_session_id: &str,
    roles: &[&str],
) {
    state
        .repo
        .create_realm(
            &TENANT.into(),
            &REALM.into(),
            "https://id.example.com",
            Some("Overview Realm"),
        )
        .await
        .unwrap();
    seed_source_session(&state.repo, REALM, admin_subject, source_session_id).await;
    state
        .repo
        .upsert_admin(&Admin {
            id: format!("admin-{admin_subject}"),
            tenant_id: TENANT.to_string(),
            subject: admin_subject.to_string(),
            roles: roles.iter().map(|role| role.to_string()).collect(),
            created_at: qid_core::util::now_seconds(),
        })
        .await
        .unwrap();
}

async fn seed_extra_records(state: &SharedState<SqlRepository>) {
    state
        .repo
        .create_user(&User {
            id: "overview-extra-user".to_string(),
            realm_id: REALM.to_string(),
            email: Some("extra@example.com".to_string()),
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    state
        .repo
        .create_client(&qid_core::test_helpers::sample_cross_realm_client(
            "overview-client",
            REALM,
            "overview-app",
        ))
        .await
        .unwrap();
    for (index, action) in ["overview.seed.one", "overview.seed.two"]
        .into_iter()
        .enumerate()
    {
        state
            .repo
            .append_audit_event(&AuditEvent {
                id: format!("overview-audit-{index}"),
                realm_id: Some(REALM.to_string()),
                actor: "overview-admin".to_string(),
                action: action.to_string(),
                target_type: "realm".to_string(),
                target_id: REALM.to_string(),
                reason: "overview seed".to_string(),
                metadata_json: json!({}),
                created_at: qid_core::util::now_seconds(),
                previous_hash: None,
                event_hash: None,
            })
            .await
            .unwrap();
    }
}

fn ui_request() -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri("/admin/ui")
        .body(Body::empty())
        .unwrap()
}

fn elevation_request(cookie: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(format!("/admin/api/v1/{REALM}/elevation"))
        .header("x-qid-admin-reason", "admin-overview");
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    builder.body(Body::empty()).unwrap()
}

fn overview_request(session_id: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(format!("/admin/api/v1/{REALM}/overview"));
    if let Some(session_id) = session_id {
        builder = builder.header("x-qid-admin-session-id", session_id);
    }
    builder.body(Body::empty()).unwrap()
}

async fn response_text(response: axum::response::Response) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn elevate(app: &Router, cookie_name: &str, source_session_id: &str) -> String {
    let cookie = format!("{cookie_name}={source_session_id}");
    let response = app
        .clone()
        .oneshot(elevation_request(Some(&cookie)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    body["admin_session_id"]
        .as_str()
        .expect("elevation must return admin_session_id")
        .to_string()
}

const ADMIN_EMAIL: &str = "operator@example.com";
const ADMIN_PASSWORD: &str = "correct horse battery staple";
const PASSWORD_PATH: &str = "/admin-overview-sign-in/:realm/password";
const WEBAUTHN_REGISTER_START_PATH: &str = "/admin-overview-sign-in/:realm/passkey/register/start";
const WEBAUTHN_REGISTER_FINISH_PATH: &str =
    "/admin-overview-sign-in/:realm/passkey/register/finish";
const WEBAUTHN_AUTH_START_PATH: &str = "/admin-overview-sign-in/:realm/passkey/start";
const WEBAUTHN_AUTH_FINISH_PATH: &str = "/admin-overview-sign-in/:realm/passkey/finish";

#[derive(Default)]
struct CookieJar {
    cookies: Vec<(String, String)>,
}

impl CookieJar {
    fn capture(&mut self, headers: &HeaderMap) {
        for value in headers.get_all("set-cookie").iter() {
            let Ok(value) = value.to_str() else {
                continue;
            };
            let mut parts = value.split(';');
            let Some(pair) = parts.next() else {
                continue;
            };
            let Some((name, cookie_value)) = pair.split_once('=') else {
                continue;
            };
            let name = name.trim();
            let cookie_value = cookie_value.trim();
            let expired = cookie_value.is_empty()
                || parts.any(|attr| attr.trim().eq_ignore_ascii_case("Max-Age=0"));
            self.cookies.retain(|(existing, _)| existing != name);
            if !expired {
                self.cookies
                    .push((name.to_string(), cookie_value.to_string()));
            }
        }
    }

    fn header(&self) -> Option<String> {
        if self.cookies.is_empty() {
            None
        } else {
            Some(
                self.cookies
                    .iter()
                    .map(|(name, value)| format!("{name}={value}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        }
    }

    fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }
}

struct TestResponse {
    status: StatusCode,
    headers: HeaderMap,
    text: String,
}

async fn send(
    app: &Router,
    jar: &mut CookieJar,
    method: Method,
    uri: &str,
    body: Option<serde_json::Value>,
    headers: &[(&str, &str)],
) -> TestResponse {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(cookie) = jar.header() {
        builder = builder.header("cookie", cookie);
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    jar.capture(&headers);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    TestResponse {
        status,
        headers,
        text,
    }
}

#[tokio::test]
async fn overview_page_takes_a_fresh_browser_through_sign_in_and_step_up() {
    const PAGE_ORIGIN: &str = "http://localhost:8080";
    const RP_ID: &str = "localhost";
    let mut config = test_helpers::test_config();
    config.server.public_base_url = PAGE_ORIGIN.to_string();
    config.realms[0].authentication.passkeys.rp_id = Some(RP_ID.to_string());
    config.realms[0].authentication.passkeys.rp_origin = Some(PAGE_ORIGIN.to_string());
    config.server.paths.auth_password = PASSWORD_PATH.to_string();
    config.server.paths.auth_webauthn_start = WEBAUTHN_REGISTER_START_PATH.to_string();
    config.server.paths.auth_webauthn_finish = WEBAUTHN_REGISTER_FINISH_PATH.to_string();
    config.server.paths.auth_webauthn_auth_start = WEBAUTHN_AUTH_START_PATH.to_string();
    config.server.paths.auth_webauthn_auth_finish = WEBAUTHN_AUTH_FINISH_PATH.to_string();
    config.realms[0].authentication.passkeys.enabled = true;
    // Keep synthetic credential creation fast without changing production defaults.
    config.realms[0].authentication.password.argon2id.memory_kib = 8;
    config.realms[0].authentication.password.argon2id.time_cost = 1;
    config.realms[0]
        .authentication
        .password
        .argon2id
        .parallelism = 1;
    let (_admin_app, state, db) = setup_with_config_and_admins(config, &[]).await;
    let authenticator = super::webauthn_login::WebAuthnTestConfig {
        origin: state.plan.public_base_url.clone(),
        rp_id: state.config.realms[0]
            .authentication
            .passkeys
            .rp_id
            .clone()
            .expect("page journey needs the configured WebAuthn RP ID"),
    };
    let app = Router::new()
        .merge(qid_admin::admin_routes(&state.paths))
        .merge(qid_session::auth_routes(&state.paths))
        .merge(qid_session::totp_api::totp_routes(&state.paths))
        .with_state(state.clone());

    state
        .repo
        .create_realm(
            &TENANT.into(),
            &REALM.into(),
            "https://id.example.com",
            Some("Overview Realm"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "operator".to_string(),
            realm_id: REALM.to_string(),
            email: Some(ADMIN_EMAIL.to_string()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    state
        .repo
        .store_password_credential(&PasswordCredential {
            user_id: "operator".to_string(),
            hash: hash_password_with_params(ADMIN_PASSWORD, &Argon2idParams::new(8, 1, 1)).unwrap(),
            algorithm: ARGON2ID_ALGORITHM.into(),
        })
        .await
        .unwrap();
    state
        .repo
        .upsert_admin(&Admin {
            id: "admin-operator".to_string(),
            tenant_id: TENANT.to_string(),
            subject: "operator".to_string(),
            roles: vec![
                "directory.admin".to_string(),
                "realm.admin".to_string(),
                "security.admin".to_string(),
            ],
            created_at: qid_core::util::now_seconds(),
        })
        .await
        .unwrap();
    seed_extra_records(&state).await;

    // A fresh browser receives only the data-free shell and has no enrolled
    // passkey; the page itself must take the administrator through enrollment.
    let mut jar = CookieJar::default();
    let page = send(&app, &mut jar, Method::GET, "/admin/ui", None, &[]).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.headers["cache-control"], "no-store");
    assert!(jar.is_empty(), "the shell itself must not set a session");
    let ui = page.text;

    // Execute the delivered page script against the combined router. Its
    // fetch calls enter that same router through HTTP `oneshot`; the page's
    // own handlers sign in with the password, enroll a passkey in the same
    // session, authenticate with it, elevate, and render the overview.
    let runtime = tokio::runtime::Handle::current();
    let journey_app = app.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        super::overview_page::run_page_journey(
            journey_app,
            runtime,
            &ui,
            authenticator,
            REALM,
            ADMIN_EMAIL,
            ADMIN_PASSWORD,
        )
    })
    .await
    .expect("page journey task")
    .expect("page journey");

    use super::overview_page::RecordedRequest;
    let recorded = |method: &str, path: String, status: u64| RecordedRequest {
        method: method.to_string(),
        path,
        status,
    };
    assert_eq!(
        outcome.requests,
        vec![
            recorded(
                "POST",
                format!("/admin-overview-sign-in/{REALM}/password"),
                200
            ),
            recorded("POST", format!("/admin/api/v1/{REALM}/elevation"), 401),
            recorded(
                "POST",
                format!("/admin-overview-sign-in/{REALM}/passkey/register/start"),
                200
            ),
            recorded(
                "POST",
                format!("/admin-overview-sign-in/{REALM}/passkey/register/finish"),
                201
            ),
            recorded(
                "POST",
                format!("/admin-overview-sign-in/{REALM}/passkey/start"),
                404
            ),
            recorded(
                "POST",
                format!("/admin-overview-sign-in/{REALM}/passkey/start"),
                200
            ),
            recorded(
                "POST",
                format!("/admin-overview-sign-in/{REALM}/passkey/finish"),
                200
            ),
            recorded("POST", format!("/admin/api/v1/{REALM}/elevation"), 200),
            recorded("GET", format!("/admin/api/v1/{REALM}/overview"), 200),
        ],
        "the page must drive exactly this request sequence"
    );
    let expected_audit_total = state
        .repo
        .count_audit_events(&RealmId::from(REALM))
        .await
        .unwrap();
    for line in [
        format!("Realm: {REALM}"),
        "Issuer: https://id.example.com".to_string(),
        "Users: 2".to_string(),
        "Clients: 1".to_string(),
        format!("Audit total: {expected_audit_total}"),
        "overview.seed.one".to_string(),
    ] {
        assert!(
            outcome.overview_text.contains(&line),
            "rendered overview must contain {line:?}: {:?}",
            outcome.overview_text
        );
    }
    assert_eq!(outcome.status_text, "");
    assert_eq!(
        state
            .repo
            .get_webauthn_credentials("operator")
            .await
            .unwrap()
            .len(),
        1,
        "the page must enroll exactly one credential through the production route"
    );

    // The session the page's passkey finish created carries phr/webauthn.
    let mut stepped_up = false;
    for cookie in &outcome.cookies {
        if let Ok(Some(session)) = state.repo.get_session(&cookie.value).await
            && session.acr.as_deref() == Some("phr")
        {
            assert_eq!(session.amr, ["webauthn"]);
            stepped_up = true;
        }
    }
    assert!(
        stepped_up,
        "passkey finish must leave a phr/webauthn session cookie"
    );

    // The overview data route still refuses callers without an elevated
    // admin session.
    let response = app.clone().oneshot(overview_request(None)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    db.close().await;
}

#[tokio::test]
async fn overview_ui_runs_under_the_production_csp_layer() {
    let (app, _state, db) = setup_with_config_and_admins(test_helpers::test_config(), &[]).await;
    // In production qidd wraps these routes with csp_headers_layer, which
    // inserts `script-src 'none'` only when the handler sets no policy.
    let app = app.layer(axum::middleware::from_fn(
        qid_http::middleware::csp_headers_layer,
    ));
    let response = app.oneshot(ui_request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let csp = response.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        !csp.contains("script-src 'none'"),
        "production CSP must not block the page script: {csp}"
    );
    let nonce = csp
        .split("script-src 'nonce-")
        .nth(1)
        .and_then(|rest| rest.split('\'').next())
        .expect("CSP must carry a script nonce");
    let ui = response_text(response).await;
    assert!(
        ui.contains(&format!("<script nonce=\"{nonce}\">")),
        "the inline script must carry the CSP nonce"
    );
    assert!(
        !ui.contains("__QID_CSP_NONCE__"),
        "the nonce placeholder must be replaced"
    );
    db.close().await;
}

#[tokio::test]
async fn overview_reports_exact_audit_total_beyond_recent_event_limit() {
    let (app, state, db) = setup_with_config_and_admins(test_helpers::test_config(), &[]).await;
    seed_realm_and_admin(
        &state,
        "count-admin",
        "count-source-session",
        &["directory.admin", "security.admin"],
    )
    .await;

    let created_at = qid_core::util::now_seconds();
    for index in 0..501 {
        let id = format!("overview-count-audit-{index}");
        state
            .repo
            .append_audit_event(&AuditEvent {
                id: id.clone(),
                realm_id: Some(REALM.to_string()),
                actor: "overview-admin".to_string(),
                action: "overview.count.fixture".to_string(),
                target_type: "realm".to_string(),
                target_id: REALM.to_string(),
                reason: "overview count fixture".to_string(),
                metadata_json: json!({}),
                created_at: created_at + index,
                previous_hash: None,
                event_hash: None,
            })
            .await
            .unwrap();
    }

    let cookie_name = state
        .require_realm(REALM)
        .unwrap()
        .browser_session
        .cookie_name
        .clone();
    let admin_session_id = elevate(&app, &cookie_name, "count-source-session").await;
    let expected_total = state
        .repo
        .count_audit_events(&RealmId::from(REALM))
        .await
        .unwrap();
    assert!(expected_total > 500);

    let response = app
        .clone()
        .oneshot(overview_request(Some(&admin_session_id)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body = response_json(response).await;
    assert_eq!(body["audit_total"].as_u64(), Some(expected_total));
    assert_eq!(body["recent_audit_events"].as_array().unwrap().len(), 10);
    db.close().await;
}

#[tokio::test]
async fn overview_sections_follow_single_role_permissions() {
    let (app, state, db) = setup_with_config_and_admins(test_helpers::test_config(), &[]).await;
    seed_realm_and_admin(
        &state,
        "directory-admin",
        "directory-source-session",
        &["directory.admin"],
    )
    .await;
    for (subject, source_session_id, role) in [
        ("app-admin", "app-source-session", "app.admin"),
        ("realm-admin", "realm-source-session", "realm.admin"),
        ("auditor", "auditor-source-session", "auditor"),
        ("unrelated-admin", "unrelated-source-session", "support"),
    ] {
        seed_source_session(&state.repo, REALM, subject, source_session_id).await;
        state
            .repo
            .upsert_admin(&Admin {
                id: format!("admin-{subject}"),
                tenant_id: TENANT.to_string(),
                subject: subject.to_string(),
                roles: vec![role.to_string()],
                created_at: qid_core::util::now_seconds(),
            })
            .await
            .unwrap();
    }
    seed_extra_records(&state).await;
    let cookie_name = state
        .require_realm(REALM)
        .unwrap()
        .browser_session
        .cookie_name
        .clone();
    let realm_id = RealmId::from(REALM);
    let expected_users = state.repo.count_users(&realm_id).await.unwrap();
    let expected_clients = state.repo.count_clients(&realm_id).await.unwrap();
    for (source_session_id, issuer, users, clients, audit) in [
        ("directory-source-session", false, true, false, false),
        ("app-source-session", false, false, true, false),
        ("realm-source-session", true, false, true, false),
        ("auditor-source-session", false, false, false, true),
    ] {
        let admin_session_id = elevate(&app, &cookie_name, source_session_id).await;
        let expected_audit_total = state.repo.count_audit_events(&realm_id).await.unwrap();
        let response = app
            .clone()
            .oneshot(overview_request(Some(&admin_session_id)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{source_session_id}");
        let body = response_json(response).await;
        assert_eq!(body["realm_id"], REALM);
        for (key, expected) in [
            ("issuer", issuer),
            ("users", users),
            ("clients", clients),
            ("audit_total", audit),
            ("recent_audit_events", audit),
        ] {
            assert_eq!(
                body.get(key).is_some(),
                expected,
                "{key} visibility for {source_session_id}: {body}"
            );
        }
        if issuer {
            assert_eq!(body["issuer"], "https://id.example.com");
        }
        if users {
            assert_eq!(body["users"].as_u64(), Some(expected_users));
        }
        if clients {
            assert_eq!(body["clients"].as_u64(), Some(expected_clients));
        }
        if audit {
            assert_eq!(body["audit_total"].as_u64(), Some(expected_audit_total));
            assert_eq!(
                body["recent_audit_events"].as_array().unwrap().len(),
                expected_audit_total.min(10) as usize
            );
        }
    }

    let unrelated_session = elevate(&app, &cookie_name, "unrelated-source-session").await;
    let response = app
        .oneshot(overview_request(Some(&unrelated_session)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    db.close().await;
}
