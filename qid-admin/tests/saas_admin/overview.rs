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

    fn insert_pair(&mut self, cookie: &str) {
        if let Some((name, value)) = cookie.split_once('=') {
            self.cookies.retain(|(existing, _)| existing != name);
            self.cookies.push((name.to_string(), value.to_string()));
        }
    }

    fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }
}

struct TestResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: serde_json::Value,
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
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    TestResponse {
        status,
        headers,
        body,
        text,
    }
}

fn page_routes(ui: &str) -> serde_json::Value {
    let marker = "var ROUTES = ";
    let start = ui.find(marker).expect("page must embed its routes") + marker.len();
    let rest = &ui[start..];
    let end = rest.find(";\n").expect("embedded routes must terminate") + start;
    let json = &ui[start..end];
    serde_json::from_slice(json.as_bytes()).expect("embedded routes must be JSON")
}

fn route_template(routes: &serde_json::Value, key: &str) -> String {
    routes[key]
        .as_str()
        .unwrap_or_else(|| panic!("page routes must include {key}"))
        .to_string()
}

fn route_path(routes: &serde_json::Value, key: &str) -> String {
    route_template(routes, key).replace(":realm", REALM)
}

#[tokio::test]
async fn overview_page_takes_a_fresh_browser_through_sign_in_and_step_up() {
    let mut config = test_helpers::test_config();
    config.server.paths.auth_password = PASSWORD_PATH.to_string();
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
            roles: vec!["directory.admin".to_string(), "security.admin".to_string()],
            created_at: qid_core::util::now_seconds(),
        })
        .await
        .unwrap();
    seed_extra_records(&state).await;

    // A fresh browser receives only the data-free shell, and the routes in
    // that shell are the configured session-auth routes exercised below.
    let mut jar = CookieJar::default();
    let page = send(&app, &mut jar, Method::GET, "/admin/ui", None, &[]).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.headers["cache-control"], "no-store");
    assert!(jar.is_empty(), "the shell itself must not set a session");
    let ui = page.text;
    let routes = page_routes(&ui);
    assert_eq!(route_template(&routes, "password"), PASSWORD_PATH);
    assert_eq!(
        route_template(&routes, "webauthnAuthStart"),
        WEBAUTHN_AUTH_START_PATH
    );
    assert_eq!(
        route_template(&routes, "webauthnAuthFinish"),
        WEBAUTHN_AUTH_FINISH_PATH
    );
    assert_eq!(
        route_template(&routes, "elevation"),
        "/admin/api/v1/:realm/elevation"
    );
    assert_eq!(
        route_template(&routes, "overview"),
        "/admin/api/v1/:realm/overview"
    );
    assert!(
        ui.contains("navigator.credentials.get"),
        "the delivered page must run the passkey ceremony"
    );

    // Enrollment is prerequisite setup, done through the production
    // registration routes. The browser journey below starts with a new,
    // empty jar after this setup.
    let mut enrollment_jar = CookieJar::default();
    let enrollment_login = send(
        &app,
        &mut enrollment_jar,
        Method::POST,
        &route_path(&routes, "password"),
        Some(json!({"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})),
        &[],
    )
    .await;
    assert_eq!(enrollment_login.status, StatusCode::OK);
    let enrollment_cookie = enrollment_jar
        .header()
        .expect("enrollment login must set a session cookie");
    super::webauthn_login::register(&app, &enrollment_cookie).await;

    // Elevation without a signed-in browser session fails, as the page's
    // first Load overview attempt would.
    let response = send(
        &app,
        &mut jar,
        Method::POST,
        &route_path(&routes, "elevation"),
        None,
        &[("x-qid-admin-reason", "admin-overview")],
    )
    .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);

    // The page's password sign-in sets the cookie. Elevation then reports
    // that a password session does not meet the default admin assurance.
    let response = send(
        &app,
        &mut jar,
        Method::POST,
        &route_path(&routes, "password"),
        Some(json!({"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})),
        &[],
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "password login: {}",
        response.body
    );
    assert_eq!(response.body["user"]["id"], "operator");
    assert!(!jar.is_empty(), "password login must set a session cookie");
    let response = send(
        &app,
        &mut jar,
        Method::POST,
        &route_path(&routes, "elevation"),
        None,
        &[("x-qid-admin-reason", "admin-overview")],
    )
    .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert!(
        response.body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("step-up"),
        "password-only elevation must name the missing step-up: {}",
        response.body
    );

    // The page's passkey ceremony runs on the same combined router. The
    // only credential carried forward is the cookie its finish response set.
    let password_cookie = jar.header().expect("password session cookie");
    let (strong_cookie, strong_session_id) = super::webauthn_login::webauthn_login_at(
        &app,
        &route_path(&routes, "webauthnAuthStart"),
        &route_path(&routes, "webauthnAuthFinish"),
        ADMIN_EMAIL,
        Some(&password_cookie),
    )
    .await;
    jar.insert_pair(&strong_cookie);
    let strong = state
        .repo
        .get_session(&strong_session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(strong.acr.as_deref(), Some("phr"));
    assert_eq!(strong.amr, ["webauthn"]);

    let response = send(
        &app,
        &mut jar,
        Method::POST,
        &route_path(&routes, "elevation"),
        None,
        &[("x-qid-admin-reason", "admin-overview")],
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "stepped-up elevation must succeed: {}",
        response.body
    );
    let admin_session_id = response.body["admin_session_id"]
        .as_str()
        .expect("elevation must return admin_session_id")
        .to_string();

    let response = send(
        &app,
        &mut jar,
        Method::GET,
        &route_path(&routes, "overview"),
        None,
        &[("x-qid-admin-session-id", &admin_session_id)],
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);
    let body = &response.body;
    assert_eq!(body["realm_id"], REALM);
    assert_eq!(body["issuer"], "https://id.example.com");
    assert_eq!(body["users"].as_u64(), Some(2));
    assert_eq!(body["clients"].as_u64(), Some(1));
    let expected_audit_total = state
        .repo
        .count_audit_events(&RealmId::from(REALM))
        .await
        .unwrap();
    assert_eq!(body["audit_total"].as_u64(), Some(expected_audit_total));
    let recent = body["recent_audit_events"]
        .as_array()
        .expect("recent_audit_events must be a list");
    assert!(
        recent
            .iter()
            .any(|event| event["action"] == "overview.seed.one"),
        "recent audit events must include the seeded event"
    );

    let mut empty_jar = CookieJar::default();
    let response = send(
        &app,
        &mut empty_jar,
        Method::GET,
        &route_path(&routes, "overview"),
        None,
        &[],
    )
    .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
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
async fn overview_omits_audit_without_audit_read_permission() {
    let (app, state, db) = setup_with_config_and_admins(test_helpers::test_config(), &[]).await;
    seed_realm_and_admin(
        &state,
        "directory-admin",
        "directory-source-session",
        &["directory.admin"],
    )
    .await;
    seed_extra_records(&state).await;
    let cookie_name = state
        .require_realm(REALM)
        .unwrap()
        .browser_session
        .cookie_name
        .clone();

    let admin_session_id = elevate(&app, &cookie_name, "directory-source-session").await;
    let response = app
        .clone()
        .oneshot(overview_request(Some(&admin_session_id)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert_eq!(body["users"].as_u64(), Some(2));
    assert_eq!(body["clients"].as_u64(), Some(1));
    assert!(body.get("audit_total").is_none());
    assert!(body.get("recent_audit_events").is_none());
    db.close().await;
}
