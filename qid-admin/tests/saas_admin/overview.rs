use super::*;
use qid_core::models::AuditEvent;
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

#[tokio::test]
async fn overview_ui_and_elevated_counts_with_audit_read() {
    let (app, state, db) = setup_with_config_and_admins(test_helpers::test_config(), &[]).await;
    seed_realm_and_admin(
        &state,
        "overview-admin",
        "overview-source-session",
        &["directory.admin", "security.admin"],
    )
    .await;
    seed_extra_records(&state).await;
    let cookie_name = state
        .require_realm(REALM)
        .unwrap()
        .browser_session
        .cookie_name
        .clone();

    let response = app.clone().oneshot(ui_request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let ui = response_text(response).await;
    assert!(
        ui.contains("/elevation"),
        "UI must call the elevation route"
    );
    assert!(ui.contains("overview"), "UI must reference the overview");

    let response = app.clone().oneshot(elevation_request(None)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let admin_session_id = elevate(&app, &cookie_name, "overview-source-session").await;

    let response = app
        .clone()
        .oneshot(overview_request(Some(&admin_session_id)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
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
