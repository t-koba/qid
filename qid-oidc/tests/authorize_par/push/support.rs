use super::super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use qid_core::{models::*, notification::*};
use serde_json::{Value as JsonValue, json};
use std::sync::Mutex;

pub(super) type Fixture = (Router, Arc<SharedState<SqlRepository>>, Arc<Delivery>);
#[derive(Default)]
pub(super) struct Delivery(pub(super) Mutex<Vec<NotificationRequest>>);
#[async_trait::async_trait]
impl NotificationTransport for Delivery {
    async fn send(&self, request: NotificationRequest) -> Result<NotificationResponse, String> {
        self.0.lock().unwrap().push(request);
        Ok(NotificationResponse {
            status: 202,
            sent: true,
            provider_message_id: None,
        })
    }
}
pub(super) async fn fixture(enabled: bool) -> Fixture {
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.mfa.push.enabled = enabled;
    config.realms[0]
        .authentication
        .mfa
        .push
        .resend_cooldown_seconds = 1;
    config.realms[0]
        .protocols
        .oidc
        .authorization_code
        .request_object_signing_alg_values
        .push("HS256".into());
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 1,
    });
    let (app, state) = setup_with_config(config).await;
    drop(app);
    let delivery = Arc::new(Delivery::default());
    let state = Arc::new(
        Arc::try_unwrap(state)
            .ok()
            .unwrap()
            .with_notification_transport(delivery.clone()),
    );
    let app = qid_oidc::routes(&state.paths).with_state(state.clone());
    (app, state, delivery)
}
pub(super) fn sign(key: &SigningKey, payload: Vec<u8>) -> Vec<u8> {
    let protected = vec![0xa1, 1, 0x26];
    let mut signed = Vec::new();
    ciborium::into_writer(
        &(
            "Signature1",
            Value::Bytes(protected.clone()),
            Value::Bytes(vec![]),
            Value::Bytes(payload.clone()),
        ),
        &mut signed,
    )
    .unwrap();
    let signature: Signature = key.sign(&signed);
    let mut proof = Vec::new();
    ciborium::into_writer(
        &Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(vec![]),
            Value::Bytes(payload),
            Value::Bytes(signature.to_bytes().to_vec()),
        ]),
        &mut proof,
    )
    .unwrap();
    proof
}
pub(super) async fn enroll(state: &SharedState<SqlRepository>) -> SigningKey {
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let point = key.verifying_key().to_sec1_point(false);
    let nonce = URL_SAFE_NO_PAD.encode([1; 32]);
    let now = util::now_seconds();
    let registration = PushRegistrationChallenge {
        authenticator: PushAuthenticator {
            id: "push-device".into(),
            realm_id: "test".into(),
            user_id: "par-user".into(),
            destination: "account-device-destination".into(),
            device_name: "Test Phone".into(),
            device_platform: "android".into(),
            public_jwk: PushPublicJwk::EC {
                crv: "P-256".into(),
                x: URL_SAFE_NO_PAD.encode(point.x().unwrap()),
                y: URL_SAFE_NO_PAD.encode(point.y().unwrap()),
            },
            created_at: now,
            revoked_at: None,
        },
        nonce_verifier: util::sha256_hex(nonce.as_bytes()),
        expires_at: now + 300,
        max_attempts: 5,
        attempt_count: 0,
    };
    assert!(
        state
            .repo
            .try_issue_push_registration(&registration, 5, 3600)
            .await
            .unwrap()
    );
    let proof = sign(
        &key,
        qid_mfa::push::registration_payload(&registration, &nonce).unwrap(),
    );
    qid_mfa::push::verify_registration(&registration, &nonce, &proof).unwrap();
    assert!(
        state
            .repo
            .attempt_push_registration(&registration, true, util::now_seconds())
            .await
            .unwrap()
    );
    key
}
pub(super) async fn post_json(
    app: Router,
    path: String,
    cookie: Option<&str>,
    body: JsonValue,
) -> axum::response::Response {
    post_raw(app, path, cookie, &body.to_string()).await
}
pub(super) async fn post_raw(
    app: Router,
    path: String,
    cookie: Option<&str>,
    body: &str,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    app.oneshot(request.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap()
}
pub(super) fn with_duplicate_member(body: &JsonValue, key: &str, value: JsonValue) -> String {
    let mut raw = body.to_string();
    raw.pop(); // closing brace; append a later member of the same name
    format!("{raw},\"{key}\":{value}}}")
}
pub(super) async fn refused_duplicate(response: axum::response::Response) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json = json_body(response).await;
    assert!(
        json["error"]
            .as_str()
            .unwrap()
            .contains("duplicate JSON member name")
    );
}
pub(super) fn completion(delivery: &NotificationRequest) -> JsonValue {
    json!({"realm_id": "test", "user_id": "par-user", "client_id": "par-client", "challenge_id": delivery.data_json["challenge_id"]})
}
pub(super) async fn decide(
    app: Router,
    state: &SharedState<SqlRepository>,
    key: &SigningKey,
    delivery: &NotificationRequest,
    decision: PushDecision,
) -> axum::response::Response {
    let id = delivery.data_json["challenge_id"].as_str().unwrap();
    let c = state
        .repo
        .get_push_login(&"test".into(), "par-user", id)
        .await
        .unwrap()
        .unwrap();
    let nonce = delivery.data_json["nonce"].as_str().unwrap();
    let proof = sign(
        key,
        qid_mfa::push::login_payload(&c, nonce, decision).unwrap(),
    );
    post_json(app, format!("{}/push/decision", state.paths.authorize), None, json!({"realm_id": "test", "user_id": "par-user", "challenge_id": id, "nonce": nonce, "decision": decision, "proof": URL_SAFE_NO_PAD.encode(proof)})).await
}
pub(super) async fn pending(
    app: Router,
    state: &SharedState<SqlRepository>,
    delivery: &Delivery,
    uri: String,
) -> (String, NotificationRequest) {
    let response = post_form(app, uri, LOGIN_FORM).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert!(response.headers().get("location").is_none());
    assert_eq!(response.headers()["cache-control"], "no-store");
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let body = json_body(response).await;
    assert_eq!(body["challenge"], "push_required");
    assert!(body.get("nonce").is_none());
    assert!(
        state
            .repo
            .list_sessions("test", Some("par-user"))
            .await
            .unwrap()
            .is_empty()
    );
    let delivered = delivery.0.lock().unwrap().last().unwrap().clone();
    assert_eq!(delivered.channel, NotificationChannel::Push);
    assert_eq!(delivered.recipient, "account-device-destination");
    assert_eq!(body["challenge_id"], delivered.data_json["challenge_id"]);
    assert_eq!(
        body["transaction_number"],
        delivered.data_json["transaction_number"]
    );
    let number = body["transaction_number"].as_str().unwrap();
    assert_eq!(number.len(), 6);
    assert!(number.bytes().all(|b| b.is_ascii_digit()));
    (cookie, delivered)
}
pub(super) async fn finish(
    app: Router,
    state: &SharedState<SqlRepository>,
    cookie: Option<&str>,
    req: JsonValue,
) -> axum::response::Response {
    post_json(
        app,
        format!("{}/push/complete", state.paths.authorize),
        cookie,
        req,
    )
    .await
}
pub(super) fn refused(response: &axum::response::Response) {
    assert!(response.status().is_client_error());
    assert!(response.headers().get("location").is_none());
}
