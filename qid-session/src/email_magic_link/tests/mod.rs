use super::*;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use qid_core::{
    config::{QidConfig, ServerNotificationConfig},
    models::User,
    notification::{NotificationResponse, NotificationTransport},
    test_helpers,
};
use qid_crypto::LocalSigner;
use qid_storage::{FileRepository, SqlRepository};
use serde_json::{Value, json};
use std::sync::{
    Mutex,
    atomic::{AtomicU16, Ordering},
};
use tower::ServiceExt;

// Same recording/error-echo transport pattern as the CIAM delivery tests;
// requests are observed only by the test, never by a route response.
#[derive(Default)]
struct Delivery {
    requests: Mutex<Vec<NotificationRequest>>,
    outcome: AtomicU16,
}
#[async_trait::async_trait]
impl NotificationTransport for Delivery {
    async fn send(&self, request: NotificationRequest) -> Result<NotificationResponse, String> {
        tracing::debug!(?request, "test delivery");
        self.requests.lock().unwrap().push(request.clone());
        let status = self.outcome.load(Ordering::Relaxed);
        if status == 0 {
            return Err(format!(
                "untrusted adapter error {} {}",
                request.recipient, request.body
            ));
        }
        Ok(NotificationResponse {
            status,
            sent: status == 200,
            provider_message_id: Some(request.body),
        })
    }
}
fn config() -> QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.email_magic_link.enabled = true;
    config.server.notification = Some(ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 1,
    });
    config
}
async fn seed(repo: &impl Repository) {
    for realm in ["test", "other"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://id.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }
    repo.create_user(&user()).await.unwrap();
}
fn user() -> User {
    User {
        id: "alice".into(),
        realm_id: "test".into(),
        email: Some("Stored.Address@example.com".into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    }
}
fn state<R: Repository>(
    repo: Arc<R>,
    config: QidConfig,
    transport: Option<Arc<Delivery>>,
) -> Arc<SharedState<R>> {
    let mut state = SharedState::new(
        config,
        repo,
        Arc::new(LocalSigner::from_secret("test", b"test-secret")),
        json!({"keys":[]}),
    )
    .unwrap();
    state.notification_transport = transport.map(|t| t as Arc<dyn NotificationTransport>);
    Arc::new(state)
}
struct Fixture {
    app: Router,
    state: Arc<SharedState<FileRepository>>,
    delivery: Arc<Delivery>,
    _dir: tempfile::TempDir,
}
impl Fixture {
    async fn new(configure: impl FnOnce(&mut QidConfig), transport: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let repo = Arc::new(
            FileRepository::new(dir.path().join("store.json").to_str().unwrap())
                .await
                .unwrap(),
        );
        repo.migrate().await.unwrap();
        seed(&*repo).await;
        let mut config = config();
        configure(&mut config);
        let delivery = Arc::new(Delivery::default());
        delivery.outcome.store(200, Ordering::Relaxed);
        let state = state(repo, config, transport.then(|| delivery.clone()));
        let app = crate::auth_routes(&state.paths)
            .with_state(state.clone())
            .layer(axum::middleware::from_fn_with_state(
                qid_http::CsrfConfig::new(
                    state.paths.clone(),
                    "https",
                    state
                        .config
                        .realms
                        .iter()
                        .map(|realm| realm.sessions.browser.cookie_name.clone()),
                ),
                qid_http::csrf_protection_layer,
            ))
            .layer(axum::middleware::from_fn(qid_http::csp_headers_layer))
            .layer(axum::middleware::from_fn(
                qid_http::security_headers_middleware,
            ));
        Self {
            app,
            state,
            delivery,
            _dir: dir,
        }
    }
    async fn drain(&self) {
        let permit = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.state.notification_delivery_slots.acquire(),
        )
        .await
        .unwrap()
        .unwrap();
        drop(permit);
    }
    async fn issue(&self, cookie: Option<&str>) -> (String, Value, String) {
        let response = post(
            &self.app,
            "/api/v1/test/auth/email-magic-link/send",
            cookie,
            json!({"email": user().email}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let cookie = cookie_value(&response);
        let body = body(response).await;
        self.drain().await;
        let requests = self.delivery.requests.lock().unwrap();
        let request = requests.last().unwrap();
        assert_eq!(request.recipient, user().email.unwrap());
        assert!(request.body.contains("same browser"));
        let link = url::Url::parse(request.body.lines().last().unwrap()).unwrap();
        assert_eq!(
            link.origin().ascii_serialization(),
            "https://id.example.com"
        );
        assert!(link.query().is_none());
        let (id, token) = link.fragment().unwrap().split_once('.').unwrap();
        assert!(well_formed(id) && well_formed(token));
        assert!(!body.contains(id) && !body.contains(token) && !body.contains(&request.recipient));
        (cookie, json!({"challenge_id":id,"token":token}), body)
    }
}
async fn post(app: &Router, path: &str, cookie: Option<&str>, body: Value) -> Response {
    post_raw(app, path, cookie, &body.to_string()).await
}
async fn post_raw(app: &Router, path: &str, cookie: Option<&str>, body: &str) -> Response {
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::HOST, "untrusted.example")
        .header("forwarded", "host=untrusted.example;proto=http");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(request.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap()
}
async fn body(response: Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), 65536)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}
fn cookie_value(response: &Response) -> String {
    let value = response.headers()[header::SET_COOKIE].to_str().unwrap();
    for flag in [
        "HttpOnly",
        "Secure",
        "SameSite=Lax",
        "Path=/",
        "Max-Age=3600",
    ] {
        assert!(value.contains(flag));
    }
    value.split(';').next().unwrap().into()
}
async fn reject(app: &Router, realm: &str, cookie: Option<&str>, credential: Value) {
    let response = post(
        app,
        &format!("/api/v1/{realm}/auth/email-magic-link/verify"),
        cookie,
        credential,
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    assert_eq!(
        body(response).await,
        r#"{"status":"authentication_failed"}"#
    );
}
async fn row(repo: &impl Repository, credential: &Value) -> CiamVerificationChallengeRecord {
    repo.get_ciam_verification_challenge(
        &"test".into(),
        credential["challenge_id"].as_str().unwrap(),
    )
    .await
    .unwrap()
    .unwrap()
}

mod binding;
mod delivery;
mod malformed;
mod redemption;
mod send;
mod single_use;
