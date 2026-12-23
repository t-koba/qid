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
    atomic::{AtomicBool, Ordering},
};
use tower::ServiceExt;

const PHONE: &str = "+12025550123";
#[derive(Default)]
struct Delivery {
    requests: Mutex<Vec<NotificationRequest>>,
    fail: AtomicBool,
}
#[async_trait::async_trait]
impl NotificationTransport for Delivery {
    async fn send(&self, request: NotificationRequest) -> Result<NotificationResponse, String> {
        tracing::debug!(?request, "test delivery");
        self.requests.lock().unwrap().push(request.clone());
        if self.fail.load(Ordering::Relaxed) {
            return Err(format!(
                "provider diagnostic {} {}",
                request.recipient, request.body
            ));
        }
        let response = NotificationResponse {
            sent: true,
            status: 202,
            provider_message_id: Some(request.body),
        };
        tracing::debug!(?response, "test acceptance");
        Ok(response)
    }
}
fn config() -> QidConfig {
    let mut c = test_helpers::test_config();
    c.realms[0].authentication.mfa.sms_recovery.enabled = true;
    c.realms[0]
        .authentication
        .mfa
        .sms_recovery
        .destinations
        .insert("alice".into(), PHONE.into());
    c.realms[0].authentication.email_magic_link.enabled = true;
    let mut other = c.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://id.example.com/other".into();
    c.realms.push(other);
    c.server.notification = Some(ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 1,
    });
    c
}
struct Fixture<R: Repository> {
    app: Router,
    state: Arc<SharedState<R>>,
    delivery: Arc<Delivery>,
}
impl<R: Repository> Fixture<R> {
    async fn new(repo: Arc<R>, c: QidConfig) -> Self {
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
        for id in ["alice", "bob"] {
            repo.create_user(&User {
                id: id.into(),
                realm_id: "test".into(),
                email: Some(format!("{id}@example.com")),
                email_verified: true,
                display_name: None,
                failed_login_attempts: 0,
                locked_until: None,
                org: None,
            })
            .await
            .unwrap();
        }
        let delivery = Arc::new(Delivery::default());
        let state = state(repo, c, Some(delivery.clone()));
        let app = crate::auth_routes(&state.paths).with_state(state.clone());
        Self {
            app,
            state,
            delivery,
        }
    }
    async fn drain(&self) {
        let _permit = self
            .state
            .notification_delivery_slots
            .acquire()
            .await
            .unwrap();
    }
    async fn issue(&self) -> (String, Value) {
        let response = post(
            &self.app,
            &path("test", "send"),
            None,
            json!({"user_id":"alice"}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let cookie = cookie(&response);
        let response = body(response).await;
        self.drain().await;
        let request = self
            .delivery
            .requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .clone();
        assert_eq!(request.channel, NotificationChannel::Sms);
        assert_eq!(request.recipient, PHONE);
        let code = request
            .body
            .split_whitespace()
            .nth(6)
            .unwrap()
            .trim_end_matches('.');
        assert_eq!(code.len(), 8);
        assert!(!response.contains(code) && !response.contains(PHONE));
        let response: Value = serde_json::from_str(&response).unwrap();
        (
            cookie,
            json!({"user_id":"alice", "challenge_id":response["challenge_id"], "code":code}),
        )
    }
    async fn record(&self, credential: &Value) -> CiamVerificationChallengeRecord {
        self.state
            .repo
            .get_ciam_verification_challenge(
                &"test".into(),
                credential["challenge_id"].as_str().unwrap(),
            )
            .await
            .unwrap()
            .unwrap()
    }
    async fn reject(&self, realm: &str, cookie: Option<&str>, credential: Value) {
        let response = post(&self.app, &path(realm, "redeem"), cookie, credential).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert_eq!(body(response).await, "{\"status\":\"recovery_failed\"}");
    }
}
fn state<R: Repository>(
    repo: Arc<R>,
    c: QidConfig,
    delivery: Option<Arc<Delivery>>,
) -> Arc<SharedState<R>> {
    let mut s = SharedState::new(
        c,
        repo,
        Arc::new(LocalSigner::from_secret("test", b"test-secret")),
        json!({"keys":[]}),
    )
    .unwrap();
    s.notification_transport = delivery.map(|d| d as Arc<dyn NotificationTransport>);
    Arc::new(s)
}
fn path(realm: &str, action: &str) -> String {
    format!("/api/v1/{realm}/auth/password/recovery/sms/{action}")
}
fn cookie(response: &Response) -> String {
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .into()
}
async fn body(response: Response) -> String {
    String::from_utf8(to_bytes(response.into_body(), 8192).await.unwrap().to_vec()).unwrap()
}
async fn post(app: &Router, path: &str, cookie: Option<&str>, data: Value) -> Response {
    post_raw(app, path, cookie, &data.to_string()).await
}
async fn post_raw(app: &Router, path: &str, cookie: Option<&str>, data: &str) -> Response {
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        req = req.header(header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(req.body(Body::from(data.to_owned())).unwrap())
        .await
        .unwrap()
}

mod delivery;
mod duplicate_json;
mod e2e;
mod runtime;
