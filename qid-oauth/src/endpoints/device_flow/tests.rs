use super::*;
use axum::{
    body::Body,
    http::{Request, StatusCode},
    middleware,
};
use http_body_util::BodyExt;
use qid_core::{
    models::{Client, ClientType, User},
    test_helpers,
};
use qid_crypto::LocalSigner;
use qid_session::browser::SessionManager;
use qid_storage::FileRepository;
use tower::ServiceExt;

// Remove the file store and its lock even if an assertion fails.
struct TestDirectory(std::path::PathBuf);
impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Parse the page's request literal and its fetch body expression, rather
// than constructing an unrelated approval payload in the endpoint test.
fn page_submission(html: &str) -> (String, String) {
    let script = html
        .split_once("<script>const request=")
        .unwrap()
        .1
        .split_once("</script>")
        .unwrap()
        .0;
    let mut json = serde_json::Deserializer::from_str(script).into_iter::<serde_json::Value>();
    let request = json.next().unwrap().unwrap();
    let handler = &script[json.byte_offset()..];
    assert!(handler.starts_with(";const approve="));
    assert!(handler.contains(
        "fetch(request.path,{method:\"POST\",headers:{\"Content-Type\":\"application/json\"},body:JSON.stringify(request.body),credentials:\"same-origin\"})"
    ));
    (
        request["path"].as_str().unwrap().to_string(),
        serde_json::to_string(&request["body"]).unwrap(),
    )
}

#[test]
fn verification_submission_serializes_json_without_script_injection() {
    let hostile = "\"\\\n&</script><script>alert('x')</script><!--\u{2028}\u{2029}";
    let path = format!("/device/{hostile}/approve");
    let page = verification_page_for_grant(
        &path,
        hostile,
        &[hostile.to_string()],
        &[hostile.to_string()],
        hostile,
    );
    assert_eq!(page.matches("<script>").count(), 1);
    assert_eq!(page.matches("</script>").count(), 1);
    assert!(page.contains(&html_escape(hostile)));
    let script = page.split_once("<script>").unwrap().1;
    assert!(!script.contains(hostile));
    assert!(script.contains("\\u003c/script>"));
    assert!(script.contains("\\u2028\\u2029"));
    let (actual_path, body) = page_submission(&page);
    assert_eq!(actual_path, path);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"user_code": hostile})
    );
}

async fn response_text(response: Response) -> String {
    String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
}

#[tokio::test]
async fn device_token_auth_time_is_the_approval_time_not_redemption_time() {
    let dir = TestDirectory(
        std::env::temp_dir().join(format!("qid_device_authtime_{}", ulid::Ulid::new())),
    );
    let repo = Arc::new(
        FileRepository::new(dir.0.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    repo.create_realm(
        &"tenant".into(),
        &"test".into(),
        &config.realms[0].issuer,
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "test-user".into(),
        realm_id: "test".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.create_client(&Client {
        id: "device-client-id".into(),
        realm_id: "test".into(),
        client_id: "device-client".into(),
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".into(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: serde_json::json!({"keys": []}),
        redirect_uris: Vec::new(),
        grant_types: vec!["urn:ietf:params:oauth:grant-type:device_code".into()],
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
    })
    .await
    .unwrap();
    let state = Arc::new(
        SharedState::new(
            config,
            repo.clone(),
            Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests")),
            serde_json::json!({"keys": []}),
        )
        .unwrap(),
    );

    let now = qid_core::util::now_seconds();
    let approved_at = now - 600;
    let device_code = "device-code-with-old-approval";
    let grant = DeviceAuthorizationGrant {
        client_registration_id: Some("device-client-id".into()),
        device_code_hash: qid_core::util::sha256_base64url(device_code),
        user_code: "ABCD-EFGH".into(),
        client_id: "device-client".into(),
        realm_id: "test".into(),
        scopes: vec![],
        resource: vec![],
        audience: vec![],
        user_id: Some("test-user".into()),
        expires_at: now + 600,
        approved_at: Some(approved_at),
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: now - 1200,
    };
    repo.store_device_authorization_grant(&grant).await.unwrap();

    let response = device_code_grant(
        &state,
        &TokenRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:device_code".into(),
            client_id: Some("device-client".into()),
            device_code: Some(device_code.into()),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    let claims = state
        .signer
        .decode_signature_only(&response.access_token)
        .unwrap()
        .claims;
    assert_eq!(
        claims.extra["auth_time"],
        serde_json::json!(approved_at),
        "device token auth_time must be the approval time, not the redemption time"
    );
}

#[tokio::test]
async fn verification_payload_approves_authenticated_session_then_redeems_device_token() {
    let dir =
        TestDirectory(std::env::temp_dir().join(format!("qid_device_page_{}", ulid::Ulid::new())));
    let repo = Arc::new(
        FileRepository::new(dir.0.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://other.example.com".into();
    config.realms.push(other);
    for realm in &config.realms {
        repo.create_realm(
            &"tenant".into(),
            &realm.id.as_str().into(),
            &realm.issuer,
            None,
        )
        .await
        .unwrap();
        repo.create_user(&User {
            id: format!("{}-user", realm.id),
            realm_id: realm.id.clone(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    }
    let mut client = Client {
        id: "device-client-id".into(),
        realm_id: "test".into(),
        client_id: "device-client".into(),
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".into(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: serde_json::json!({"keys": []}),
        redirect_uris: Vec::new(),
        grant_types: vec!["urn:ietf:params:oauth:grant-type:device_code".into()],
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
    };
    repo.create_client(&client).await.unwrap();
    client.id = "wrong-client-id".into();
    client.client_id = "wrong-client".into();
    repo.create_client(&client).await.unwrap();
    let state = Arc::new(
        SharedState::new(
            config,
            repo.clone(),
            Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests")),
            serde_json::json!({"keys": []}),
        )
        .unwrap(),
    );
    let app = super::super::routes(&state.paths, state.config.server.max_dcr_request_bytes)
        .layer(middleware::from_fn_with_state(
            qid_http::CsrfConfig::new(state.paths.clone(), "https"),
            qid_http::csrf_protection_layer,
        ))
        .with_state(state.clone());
    let authorization = app
        .clone()
        .oneshot(
            Request::post(&state.paths.device_authorization)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("client_id=device-client&scope=api"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorization.status(), StatusCode::OK);
    let authorization: serde_json::Value =
        serde_json::from_str(&response_text(authorization).await).unwrap();
    let page = app
        .clone()
        .oneshot(
            Request::get(authorization["verification_uri_complete"].as_str().unwrap())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let (path, body) = page_submission(&response_text(page).await);
    assert_eq!(
        path,
        format!("{}/approve", state.paths.device_authorization)
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"user_code": authorization["user_code"]})
    );
    let sessions = SessionManager::new(repo.clone(), 60, 24);
    let active = sessions
        .create("test", "test-user", "password", &[])
        .await
        .unwrap();
    let wrong_realm = sessions
        .create("other", "other-user", "password", &[])
        .await
        .unwrap();
    let revoked = sessions
        .create("test", "test-user", "password", &[])
        .await
        .unwrap();
    repo.revoke_session(&revoked.id, None).await.unwrap();
    let cookie_name = &state
        .require_realm("test")
        .unwrap()
        .browser_session
        .cookie_name;
    for (cookie_header, site, expected) in [
        (None, "same-origin", StatusCode::UNAUTHORIZED),
        (
            Some(format!("{cookie_name}=missing")),
            "same-origin",
            StatusCode::UNAUTHORIZED,
        ),
        (
            Some(format!("{cookie_name}={}", revoked.id)),
            "same-origin",
            StatusCode::UNAUTHORIZED,
        ),
        (
            Some(format!("{cookie_name}={}", wrong_realm.id)),
            "same-origin",
            StatusCode::UNAUTHORIZED,
        ),
        // A repeated name is ambiguous, so not even a valid first value is accepted.
        (
            Some(format!(
                "{cookie_name}={}; {cookie_name}={}",
                active.id, wrong_realm.id
            )),
            "same-origin",
            StatusCode::UNAUTHORIZED,
        ),
        (
            Some(format!("{cookie_name}={}", active.id)),
            "cross-site",
            StatusCode::FORBIDDEN,
        ),
        (
            Some(format!("{cookie_name}={}", active.id)),
            "same-origin",
            StatusCode::OK,
        ),
    ] {
        let mut request = Request::post(&path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("sec-fetch-site", site);
        if let Some(cookie_header) = cookie_header {
            request = request.header(header::COOKIE, cookie_header);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::from(body.clone())).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        let grant = repo
            .get_device_authorization_grant_by_user_code(
                authorization["user_code"].as_str().unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            grant.user_id.as_deref(),
            (expected == StatusCode::OK).then_some("test-user")
        );
    }
    // Wrong-client redemption must not consume the approved grant; the
    // rightful client gets tokens once and replay is rejected.
    for (client, expected) in [
        ("wrong-client", StatusCode::UNAUTHORIZED),
        ("device-client", StatusCode::OK),
        ("device-client", StatusCode::UNAUTHORIZED),
    ] {
        let form = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id={client}&device_code={}",
            authorization["device_code"].as_str().unwrap(),
        );
        let response = app
            .clone()
            .oneshot(
                Request::post(&state.paths.token)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        if expected == StatusCode::OK {
            let token: serde_json::Value =
                serde_json::from_str(&response_text(response).await).unwrap();
            assert!(!token["access_token"].as_str().unwrap().is_empty());
            assert!(!token["refresh_token"].as_str().unwrap().is_empty());
            assert_eq!(token["scope"], "api");
        }
    }
}

fn reuse_test_client(id: &str, client_id: &str) -> Client {
    Client {
        id: id.to_string(),
        realm_id: "test".to_string(),
        client_id: client_id.to_string(),
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".to_string(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: serde_json::json!({"keys": []}),
        redirect_uris: Vec::new(),
        grant_types: vec![
            "urn:ietf:params:oauth:grant-type:device_code".into(),
            "urn:openid:params:grant-type:ciba".into(),
        ],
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

fn reuse_test_config() -> qid_core::config::QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .device_authorization
        .enabled = true;
    config.realms[0].protocols.oauth.ciba.enabled = true;
    config
}

fn reuse_test_state_from_repo(repo: &Arc<FileRepository>) -> Arc<SharedState<FileRepository>> {
    Arc::new(
        SharedState::new(
            reuse_test_config(),
            repo.clone(),
            Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests")),
            serde_json::json!({"keys": []}),
        )
        .unwrap(),
    )
}

async fn reuse_test_state() -> (
    TestDirectory,
    Arc<SharedState<FileRepository>>,
    Arc<FileRepository>,
) {
    let dir =
        TestDirectory(std::env::temp_dir().join(format!("qid_device_reuse_{}", ulid::Ulid::new())));
    let repo = Arc::new(
        FileRepository::new(dir.0.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    let config = reuse_test_config();
    repo.create_realm(
        &"tenant".into(),
        &"test".into(),
        &config.realms[0].issuer,
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "reuse-user".into(),
        realm_id: "test".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    let state = reuse_test_state_from_repo(&repo);
    // Retain the guard for the whole test: dropping it deletes the store
    // out from under the repository, and later writes then recreate
    // leaked qid_device_reuse_* directories in the system temp dir.
    (dir, state, repo)
}

/// Reopen the file store at the same path after every repository handle
/// was dropped (the process lock forbids two concurrent opens).
async fn reopen_reuse_test_state(
    dir: &TestDirectory,
) -> (Arc<SharedState<FileRepository>>, Arc<FileRepository>) {
    let repo = Arc::new(
        FileRepository::new(dir.0.join("store.json").to_str().unwrap())
            .await
            .unwrap(),
    );
    repo.migrate().await.unwrap();
    let state = reuse_test_state_from_repo(&repo);
    (state, repo)
}

/// Clear the deletion sweep's `consumed` flag on one persisted grant so
/// the test redeems a surviving unconsumed old-registration row. The
/// sweep only flips `consumed` and keeps the registration binding, so
/// assert both before reviving. Callers must have dropped every
/// repository handle first so the on-disk store is quiescent.
fn revive_swept_grant(dir: &TestDirectory, map: &str, key: &str, registration: &str) {
    let path = dir.0.join("store.json");
    let raw = std::fs::read_to_string(&path).unwrap();
    let mut store: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let grants = store
        .get_mut("store")
        .and_then(|document| document.get_mut(map))
        .and_then(|value| value.as_object_mut())
        .unwrap_or_else(|| panic!("file store must persist {map}"));
    let grant = grants
        .get_mut(key)
        .unwrap_or_else(|| panic!("swept grant must be persisted under {map}"));
    assert_eq!(
        grant["client_registration_id"],
        serde_json::json!(registration),
        "sweep must keep the old registration binding"
    );
    assert_eq!(
        grant["consumed"],
        serde_json::Value::Bool(true),
        "client deletion must have swept the old grant"
    );
    grant["consumed"] = serde_json::Value::Bool(false);
    std::fs::write(&path, serde_json::to_string_pretty(&store).unwrap()).unwrap();
}

#[tokio::test]
async fn reregistered_client_cannot_redeem_deleted_device_grant() {
    let (dir, state, repo) = reuse_test_state().await;
    repo.create_client(&reuse_test_client("reg-a", "reuse-client"))
        .await
        .unwrap();
    let now = qid_core::util::now_seconds();
    let stale_code = "reuse-device-code-stale";
    let stale_hash = qid_core::util::sha256_base64url(stale_code);
    repo.store_device_authorization_grant(&DeviceAuthorizationGrant {
        client_registration_id: Some("reg-a".into()),
        device_code_hash: stale_hash.clone(),
        user_code: "ABCD-EFGH".into(),
        client_id: "reuse-client".into(),
        realm_id: "test".into(),
        scopes: vec![],
        resource: vec![],
        audience: vec![],
        user_id: Some("reuse-user".into()),
        expires_at: now + 600,
        approved_at: Some(now),
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: now,
    })
    .await
    .unwrap();
    repo.delete_client(&RealmId::from("test"), "reg-a")
        .await
        .unwrap();
    repo.create_client(&reuse_test_client("reg-b", "reuse-client"))
        .await
        .unwrap();
    // Live control on the same path: the recreated registration redeems
    // a grant carrying its own registration id.
    let live_code = "reuse-device-code-live";
    repo.store_device_authorization_grant(&DeviceAuthorizationGrant {
        client_registration_id: Some("reg-b".into()),
        device_code_hash: qid_core::util::sha256_base64url(live_code),
        user_code: "IJKL-MNOP".into(),
        client_id: "reuse-client".into(),
        realm_id: "test".into(),
        scopes: vec![],
        resource: vec![],
        audience: vec![],
        user_id: Some("reuse-user".into()),
        expires_at: now + 600,
        approved_at: Some(now),
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: now,
    })
    .await
    .unwrap();
    // The deletion sweep already consumed the stale grant, which would
    // refuse redemption before the registration check runs. Revive it as
    // a surviving unconsumed old-registration row so this test exercises
    // the registration check itself.
    drop(state);
    drop(repo);
    revive_swept_grant(&dir, "device_authorization_grants", &stale_hash, "reg-a");
    let (state, _repo) = reopen_reuse_test_state(&dir).await;
    let error = device_code_grant(
        &state,
        &TokenRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:device_code".into(),
            client_id: Some("reuse-client".into()),
            device_code: Some(stale_code.into()),
            ..Default::default()
        },
        None,
    )
    .await
    .expect_err("recreated registration must not redeem the deleted device grant");
    assert!(
        matches!(error, QidError::Unauthorized { ref message } if message == "client_id does not match device_code"),
        "device grant reuse must fail on the registration binding, got {error:?}"
    );
    device_code_grant(
        &state,
        &TokenRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:device_code".into(),
            client_id: Some("reuse-client".into()),
            device_code: Some(live_code.into()),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn reregistered_client_browser_verification_refuses_swept_grant() {
    let (dir, state, repo) = reuse_test_state().await;
    repo.create_client(&reuse_test_client("reg-a", "reuse-client"))
        .await
        .unwrap();
    let now = qid_core::util::now_seconds();
    repo.store_device_authorization_grant(&DeviceAuthorizationGrant {
        client_registration_id: Some("reg-a".into()),
        device_code_hash: qid_core::util::sha256_base64url("reuse-device-code-stale-page"),
        user_code: "STALE-PAGE".into(),
        client_id: "reuse-client".into(),
        realm_id: "test".into(),
        scopes: vec![],
        resource: vec![],
        audience: vec![],
        user_id: None,
        expires_at: now + 600,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: now,
    })
    .await
    .unwrap();
    repo.delete_client(&RealmId::from("test"), "reg-a")
        .await
        .unwrap();
    repo.create_client(&reuse_test_client("reg-b", "reuse-client"))
        .await
        .unwrap();
    repo.store_device_authorization_grant(&DeviceAuthorizationGrant {
        client_registration_id: Some("reg-b".into()),
        device_code_hash: qid_core::util::sha256_base64url("reuse-device-code-live-page"),
        user_code: "LIVE-PAGE".into(),
        client_id: "reuse-client".into(),
        realm_id: "test".into(),
        scopes: vec![],
        resource: vec![],
        audience: vec![],
        user_id: None,
        expires_at: now + 600,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: now,
    })
    .await
    .unwrap();
    // Revive the swept stale row as a surviving unconsumed
    // old-registration grant so the browser checks face it directly.
    let stale_hash = qid_core::util::sha256_base64url("reuse-device-code-stale-page");
    drop(state);
    drop(repo);
    revive_swept_grant(&dir, "device_authorization_grants", &stale_hash, "reg-a");
    let (state, repo) = reopen_reuse_test_state(&dir).await;
    // Stale grant: the browser page refuses like an unknown user code.
    let stale_page = device_verification_page(
        State(state.clone()),
        Query(DeviceVerificationQuery {
            user_code: Some("STALE-PAGE".into()),
        }),
    )
    .await;
    assert_eq!(stale_page.status(), StatusCode::NOT_FOUND);
    // Live grant: the browser page renders the approval form.
    let live_page = device_verification_page(
        State(state.clone()),
        Query(DeviceVerificationQuery {
            user_code: Some("LIVE-PAGE".into()),
        }),
    )
    .await;
    assert_eq!(live_page.status(), StatusCode::OK);
    assert!(response_text(live_page).await.contains("LIVE-PAGE"));
    // Browser approval needs an active session for the same realm user.
    let sessions = SessionManager::new(repo.clone(), 60, 24);
    let active = sessions
        .create("test", "reuse-user", "password", &[])
        .await
        .unwrap();
    let cookie_name = state
        .require_realm("test")
        .unwrap()
        .browser_session
        .cookie_name
        .clone();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("{cookie_name}={}", active.id).parse().unwrap(),
    );
    let stale = approve_device_authorization(
        &state,
        &DeviceAuthorizationApprovalRequest {
            user_code: "STALE-PAGE".into(),
        },
        &headers,
    )
    .await
    .expect_err("swept grant must not approve");
    assert!(
        matches!(stale, QidError::NotFound { .. }),
        "swept grant approval must look like an unknown user code, got {stale:?}"
    );
    approve_device_authorization(
        &state,
        &DeviceAuthorizationApprovalRequest {
            user_code: "LIVE-PAGE".into(),
        },
        &headers,
    )
    .await
    .expect("live grant must approve");
    device_code_grant(
        &state,
        &TokenRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:device_code".into(),
            client_id: Some("reuse-client".into()),
            device_code: Some("reuse-device-code-live-page".into()),
            ..Default::default()
        },
        None,
    )
    .await
    .expect("approved live grant must redeem");
}

#[tokio::test]
async fn reregistered_client_cannot_redeem_deleted_ciba_grant() {
    use qid_core::models::BackchannelAuthenticationGrant;
    let (dir, state, repo) = reuse_test_state().await;
    repo.create_client(&reuse_test_client("reg-a", "reuse-client"))
        .await
        .unwrap();
    let now = qid_core::util::now_seconds();
    let stale_req_id = "reuse-auth-req-id-stale";
    let stale_hash = qid_core::util::sha256_base64url(stale_req_id);
    repo.store_backchannel_authentication_grant(&BackchannelAuthenticationGrant {
        client_registration_id: Some("reg-a".into()),
        auth_req_id_hash: stale_hash.clone(),
        client_id: "reuse-client".into(),
        realm_id: "test".into(),
        login_hint: "reuse-user".into(),
        binding_message: None,
        scopes: vec![],
        resource: vec![],
        audience: vec![],
        user_id: Some("reuse-user".into()),
        expires_at: now + 600,
        approved_at: Some(now),
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: now,
    })
    .await
    .unwrap();
    repo.delete_client(&RealmId::from("test"), "reg-a")
        .await
        .unwrap();
    repo.create_client(&reuse_test_client("reg-b", "reuse-client"))
        .await
        .unwrap();
    // Live control on the same path: the recreated registration redeems
    // a grant carrying its own registration id.
    let live_req_id = "reuse-auth-req-id-live";
    repo.store_backchannel_authentication_grant(&BackchannelAuthenticationGrant {
        client_registration_id: Some("reg-b".into()),
        auth_req_id_hash: qid_core::util::sha256_base64url(live_req_id),
        client_id: "reuse-client".into(),
        realm_id: "test".into(),
        login_hint: "reuse-user".into(),
        binding_message: None,
        scopes: vec![],
        resource: vec![],
        audience: vec![],
        user_id: Some("reuse-user".into()),
        expires_at: now + 600,
        approved_at: Some(now),
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: now,
    })
    .await
    .unwrap();
    // The deletion sweep already consumed the stale grant, which would
    // refuse redemption before the registration check runs. Revive it as
    // a surviving unconsumed old-registration row so this test exercises
    // the registration check itself.
    drop(state);
    drop(repo);
    revive_swept_grant(
        &dir,
        "backchannel_authentication_grants",
        &stale_hash,
        "reg-a",
    );
    let (state, _repo) = reopen_reuse_test_state(&dir).await;
    let error = super::super::ciba_grant(
        &state,
        &TokenRequest {
            grant_type: "urn:openid:params:grant-type:ciba".into(),
            client_id: Some("reuse-client".into()),
            auth_req_id: Some(stale_req_id.into()),
            ..Default::default()
        },
        None,
    )
    .await
    .expect_err("recreated registration must not redeem the deleted CIBA grant");
    assert!(
        matches!(error, QidError::Unauthorized { ref message } if message == "client_id does not match auth_req_id"),
        "CIBA grant reuse must fail on the registration binding, got {error:?}"
    );
    super::super::ciba_grant(
        &state,
        &TokenRequest {
            grant_type: "urn:openid:params:grant-type:ciba".into(),
            client_id: Some("reuse-client".into()),
            auth_req_id: Some(live_req_id.into()),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
}
