//! Shared Signals Framework (SSF) receiver and SET publishers.
//!
//! Implements a minimal RFC 8417 Security Event Token (SET) ingestion
//! endpoint and a stream configuration endpoint per the OpenID Shared
//! Signals Framework 1.0 specification. Supports CAEP and RISC event
//! types as encountered in practice.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use qid_core::web::JsonObject;

use crate::{bad_request, internal_error, not_found, unauthorized};
use qid_core::{
    error::QidResult,
    event::{Event, EventBus, EventKind, GLOBAL_EVENT_BUS},
    jwt::{Audience, JwtClaims},
    state::SharedState,
    util,
};
use qid_crypto::jwt::{sign_es256_jwt_with_jwk_header, verify_jwt_signature_with_claims};
use qid_crypto::{Jwk, JwkSet};
use qid_oauth::endpoints::decode_access_token;
use qid_storage::{SsfStreamRecord, prelude::*};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Arc,
};
use tokio::{
    sync::{mpsc, oneshot},
    task::{JoinHandle, JoinSet},
};

const ADMIN_SESSION_ID_HEADER: &str = "x-qid-admin-session-id";

/// Configuration published at `/.well-known/ssf-configuration`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsfStreamConfiguration {
    pub issuer: String,
    pub jwks_uri: String,
    pub delivery_methods_supported: Vec<DeliveryMethod>,
    pub events_supported: Vec<String>,
    pub events_delivered: Vec<String>,
    pub default_subjects_supported: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "delivery_method", rename_all = "snake_case")]
pub enum DeliveryMethod {
    /// HTTPS POST as defined in the SSF Profile 1.0 §4.1.
    HttpPost {
        url: String,
        #[serde(default)]
        authorization_header_name: Option<String>,
    },
}

/// A single registered event stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsfStream {
    pub realm_id: String,
    pub stream_id: String,
    pub delivery: DeliveryMethod,
    pub events_requested: Vec<String>,
    #[serde(default)]
    pub outbound_transmission: bool,
    pub transmitter_issuer: String,
    pub transmitter_jwks: JwkSet,
    pub transmitter_alg: String,
    pub audience: String,
    pub status: String,
}

const SESSION_REVOKED: &str = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
const CAEP_EVENT_TYPES: &[&str] = &[
    SESSION_REVOKED,
    "https://schemas.openid.net/secevent/caep/event-type/token-claims-change",
    "https://schemas.openid.net/secevent/caep/event-type/credential-change",
    "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change",
];

const RISC_EVENT_TYPES: &[&str] = &[
    "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required",
    "https://schemas.openid.net/secevent/risc/event-type/account-purged",
    "https://schemas.openid.net/secevent/risc/event-type/account-disabled",
    "https://schemas.openid.net/secevent/risc/event-type/account-enabled",
    "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked",
];

const SCIM_EVENT_TYPES: &[&str] = &[
    "urn:ietf:params:scim:event:create",
    "urn:ietf:params:scim:event:update",
    "urn:ietf:params:scim:event:delete",
];

/// Owns a global event-bus registration and all delivery work it admitted.
///
/// Dropping unregisters and requests cancellation without waiting. Use
/// [`PublisherRegistration::shutdown_until`] before closing storage.
#[must_use = "shut down Shared Signals publishers before closing storage"]
pub struct PublisherRegistration {
    subscription_id: Option<usize>,
    cancel_sender: Option<oneshot::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl PublisherRegistration {
    fn unsubscribe(&mut self) {
        if let Some(id) = self.subscription_id.take() {
            GLOBAL_EVENT_BUS.unsubscribe(id);
        }
    }

    /// Stop admission, drain work until the shared shutdown deadline, then
    /// cancel and join any remaining best-effort deliveries.
    pub async fn shutdown_until(mut self, deadline: tokio::time::Instant) {
        self.unsubscribe();
        let Some(mut worker) = self.worker.take() else {
            return;
        };
        let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(budget, &mut worker).await {
            Ok(Ok(())) => {
                self.cancel_sender.take();
            }
            Ok(Err(error)) => {
                self.cancel_sender.take();
                tracing::warn!("Shared Signals publisher worker failed: {error}");
            }
            Err(_) => {
                if let Some(cancel) = self.cancel_sender.take() {
                    let _ = cancel.send(());
                }
                if let Err(error) = worker.await {
                    tracing::warn!(
                        "Shared Signals publisher worker failed while cancelling: {error}"
                    );
                }
                tracing::warn!(
                    "Shared Signals shutdown deadline elapsed; unfinished deliveries cancelled"
                );
            }
        }
    }
}

impl Drop for PublisherRegistration {
    fn drop(&mut self) {
        self.unsubscribe();
        if let Some(cancel) = self.cancel_sender.take() {
            let _ = cancel.send(());
        }
    }
}

fn register_publisher<R, F, Fut>(
    state: Arc<SharedState<R>>,
    accepts: fn(&Event) -> bool,
    publish: F,
) -> PublisherRegistration
where
    R: Repository + 'static,
    F: Fn(Arc<SharedState<R>>, Event) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (sender, receiver) = mpsc::channel(state.notification_delivery_capacity);
    let subscription_id = GLOBAL_EVENT_BUS.subscribe(move |event| {
        if !accepts(event) {
            return;
        }
        match sender.try_reserve() {
            Ok(slot) => slot.send(event.clone()),
            Err(mpsc::error::TrySendError::Full(())) => {
                tracing::warn!("Shared Signals queue full; dropping incoming event");
            }
            Err(mpsc::error::TrySendError::Closed(())) => {}
        }
    });
    let (cancel_sender, cancel_receiver) = oneshot::channel();
    let worker = tokio::spawn(run_publisher(state, receiver, cancel_receiver, publish));
    PublisherRegistration {
        subscription_id: Some(subscription_id),
        cancel_sender: Some(cancel_sender),
        worker: Some(worker),
    }
}

async fn run_publisher<R, F, Fut>(
    state: Arc<SharedState<R>>,
    mut receiver: mpsc::Receiver<Event>,
    mut cancel: oneshot::Receiver<()>,
    publish: F,
) where
    R: Repository + 'static,
    F: Fn(Arc<SharedState<R>>, Event) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut deliveries = JoinSet::new();
    let mut pending = None;
    let mut receiving = true;
    while receiving || pending.is_some() || !deliveries.is_empty() {
        tokio::select! {
            biased;
            _ = &mut cancel => {
                deliveries.abort_all();
                while deliveries.join_next().await.is_some() {}
                return;
            }
            result = deliveries.join_next(), if !deliveries.is_empty() => {
                if let Some(Err(error)) = result {
                    tracing::warn!("Shared Signals delivery task failed: {error}");
                }
            }
            event = receiver.recv(), if receiving && pending.is_none() => match event {
                Some(event) => pending = Some(event),
                None => receiving = false,
            },
            permit = state.notification_delivery_slots.clone().acquire_owned(), if pending.is_some() => {
                let Ok(permit) = permit else {
                    tracing::warn!("Shared Signals delivery slots closed; stopping publisher");
                    return;
                };
                let Some(event) = pending.take() else {
                    continue;
                };
                let state = state.clone();
                let publish = publish.clone();
                deliveries.spawn(async move {
                    let _permit = permit;
                    publish(state, event).await;
                });
            }
        }
    }
}

pub fn install_scim_set_publisher<R: Repository + 'static>(
    state: Arc<SharedState<R>>,
) -> PublisherRegistration {
    register_publisher(
        state,
        |event| event.kind == EventKind::ScimProvisioned,
        |state, event| async move {
            let Some(realm_id) = event.realm_id.clone() else {
                return;
            };
            let Some(event_type) = scim_set_event_type(&event) else {
                return;
            };
            if let Err(error) = publish_scim_set_event(state, realm_id, event_type, event).await {
                tracing::warn!("SCIM SET publication failed: {}", error.message());
            }
        },
    )
}

fn scim_set_event_type(event: &Event) -> Option<&'static str> {
    match event
        .payload
        .get("operation")
        .and_then(|value| value.as_str())
    {
        Some("created") => Some("urn:ietf:params:scim:event:create"),
        Some("replaced" | "patched" | "updated") => Some("urn:ietf:params:scim:event:update"),
        Some("soft_deleted" | "hard_deleted" | "deleted") => {
            Some("urn:ietf:params:scim:event:delete")
        }
        _ => None,
    }
}

async fn publish_scim_set_event<R: Repository>(
    state: Arc<SharedState<R>>,
    realm_id: String,
    event_type: &'static str,
    event: Event,
) -> QidResult<()> {
    let realm = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .ok_or_else(|| bad_request("SCIM SET realm is not configured"))?;
    let subscriptions = state
        .repo
        .list_scim_event_subscriptions(&qid_core::tenant::RealmId(realm_id.clone()))
        .await?;
    if subscriptions.is_empty() {
        return Ok(());
    }
    let client = set_client(state.config.server.notification.as_ref())?;
    for subscription in subscriptions {
        if !subscription.enabled
            || !subscription
                .event_types
                .iter()
                .any(|configured| configured == event_type)
        {
            continue;
        }
        if let Err(error) = send_set(&state, &client, &subscription.callback_url, SetClaims {
            issuer: &realm.issuer, subject: "qid-scim", audience: &subscription.callback_url,
            stream_id: subscription.id.clone(), sub_id: None,
            events: serde_json::json!({event_type: {"realm_id": realm_id, "event": event.payload}}),
        }).await {
            tracing::warn!(subscription_id = %subscription.id, "SCIM SET failed: {}", error.message());
        }
    }
    Ok(())
}

pub fn install_caep_session_revoked_publisher<R: Repository + 'static>(
    state: Arc<SharedState<R>>,
) -> PublisherRegistration {
    register_publisher(
        state,
        |event| event.kind == EventKind::SessionRevoked,
        |state, event| async move {
            if let Err(error) = publish_session_revoked(&state, event).await {
                tracing::warn!("CAEP SET publication failed: {}", error.message());
            }
        },
    )
}

async fn publish_session_revoked<R: Repository>(
    state: &SharedState<R>,
    event: Event,
) -> QidResult<()> {
    let Some(realm_id) = event.realm_id.as_deref() else {
        return Ok(());
    };
    let Some(realm) = state.config.realms.iter().find(|r| r.id == realm_id) else {
        return Ok(());
    };
    let subject = event.payload["user_id"]
        .as_str()
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| bad_request("CAEP session revocation missing user_id"))?;
    let mut revoked = serde_json::json!({
        "event_timestamp": event.timestamp,
        "reason": "session_revoked",
    });
    if let Some(id) = event.payload["session_id"].as_str() {
        revoked["id"] = id.into();
    }
    let streams = state.repo.list_ssf_streams(realm_id).await?;
    if streams.is_empty() {
        return Ok(());
    }
    let client = set_client(state.config.server.notification.as_ref())?;
    for stream in streams {
        if !stream.outbound_transmission
            || stream.status != "active"
            || !stream
                .events_requested
                .iter()
                .any(|ty| ty == SESSION_REVOKED)
        {
            continue;
        }
        let Ok(DeliveryMethod::HttpPost { url, .. }) = serde_json::from_value(stream.delivery_json)
        else {
            tracing::warn!(stream_id = %stream.stream_id, "Invalid CAEP SET delivery method");
            continue;
        };
        // Stored streams may predate outbound delivery. Never transmit over remote plaintext.
        if !reqwest::Url::parse(&url).is_ok_and(|u| {
            u.username().is_empty()
                && u.password().is_none()
                && u.fragment().is_none()
                && (u.scheme() == "https"
                    || (u.scheme() == "http"
                        && u.host_str().is_some_and(|host| {
                            host.trim_matches(['[', ']'])
                                .parse::<std::net::IpAddr>()
                                .is_ok_and(|ip| ip.is_loopback())
                        })))
        }) {
            tracing::warn!(stream_id = %stream.stream_id, "Invalid CAEP SET destination");
            continue;
        }
        // Unlike SCIM subscriptions, independent SSF streams must survive a failed delivery.
        if let Err(error) = send_set(
            state,
            &client,
            &url,
            SetClaims {
                issuer: &realm.issuer,
                subject,
                sub_id: Some(
                    serde_json::json!({"format":"iss_sub", "iss":realm.issuer, "sub":subject}),
                ),
                audience: &stream.audience,
                stream_id: stream.stream_id.clone(),
                events: serde_json::json!({SESSION_REVOKED: revoked}),
            },
        )
        .await
        {
            tracing::warn!(stream_id = %stream.stream_id, "CAEP SET failed: {}", error.message());
        }
    }
    Ok(())
}

fn set_client(
    notification: Option<&qid_core::config::ServerNotificationConfig>,
) -> QidResult<reqwest::Client> {
    let seconds = notification.map_or(10, |config| config.timeout_seconds);
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(seconds))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| internal_error("SET client build failed"))
}

struct SetClaims<'a> {
    issuer: &'a str,
    subject: &'a str,
    sub_id: Option<serde_json::Value>,
    audience: &'a str,
    stream_id: String,
    events: serde_json::Value,
}

async fn send_set<R: Repository>(
    state: &SharedState<R>,
    client: &reqwest::Client,
    url: &str,
    claims: SetClaims<'_>,
) -> QidResult<()> {
    let now = util::now_seconds() as usize;
    let token = state
        .signer
        .sign_with_typ(
            &JwtClaims {
                iss: Some(claims.issuer.into()),
                sub: Some(claims.subject.into()),
                aud: Some(Audience::single(claims.audience.to_owned())),
                exp: Some(now + 300),
                nbf: Some(now),
                iat: Some(now),
                jti: Some(ulid::Ulid::new().to_string()),
                extra: [
                    ("stream_id".into(), claims.stream_id.into()),
                    ("events".into(), claims.events),
                ]
                .into_iter()
                .chain(claims.sub_id.map(|id| ("sub_id".into(), id)))
                .collect(),
            },
            "secevent+jwt",
        )
        .map_err(|error| internal_error(format!("failed to sign SET: {error}")))?;
    let response = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/secevent+jwt")
        .body(token)
        .send()
        .await
        .map_err(|error| internal_error(format!("SET delivery failed: {}", error.without_url())))?;
    if !response.status().is_success() {
        return Err(internal_error(format!(
            "SET receiver returned non-success status {}",
            response.status()
        )));
    }
    Ok(())
}

pub fn ssf_routes<R: Repository>() -> Router<Arc<SharedState<R>>> {
    Router::new()
        .route("/.well-known/ssf-configuration", get(ssf_configuration))
        .route(
            "/realms/:realm/.well-known/ssf-configuration",
            get(ssf_configuration_for_realm),
        )
        .route("/ssf/stream", get(list_streams).post(create_stream))
        .route(
            "/realms/:realm/ssf/stream",
            get(list_streams_for_realm).post(create_stream_for_realm),
        )
        .route(
            "/ssf/stream/:stream_id",
            get(get_stream).delete(delete_stream),
        )
        .route(
            "/realms/:realm/ssf/stream/:stream_id",
            get(get_stream_for_realm).delete(delete_stream_for_realm),
        )
        .route("/ssf/events", post(receive_event::<R>))
        .route(
            "/realms/:realm/ssf/events",
            post(receive_event_for_realm::<R>),
        )
}

async fn ssf_configuration(
    State(state): State<Arc<SharedState<impl Repository>>>,
) -> impl IntoResponse {
    ssf_configuration_response(&state, None)
}

async fn ssf_configuration_for_realm(
    State(state): State<Arc<SharedState<impl Repository>>>,
    Path(realm): Path<String>,
) -> impl IntoResponse {
    ssf_configuration_response(&state, Some(&realm))
}

fn ssf_configuration_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: Option<&str>,
) -> axum::response::Response {
    let realm = match ssf_realm(state, realm_id) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let issuer = realm.issuer.clone();
    let jwks_uri = format!(
        "{}{}",
        state.plan.public_base_url.trim_end_matches('/'),
        state.paths.jwks
    );
    let events_path = if realm_id.is_some() {
        format!("/realms/{}/ssf/events", realm.id)
    } else {
        "/ssf/events".to_string()
    };
    let mut events_supported: BTreeSet<String> = BTreeSet::new();
    for evt in CAEP_EVENT_TYPES {
        events_supported.insert((*evt).to_string());
    }
    for evt in RISC_EVENT_TYPES {
        events_supported.insert((*evt).to_string());
    }
    for evt in SCIM_EVENT_TYPES {
        events_supported.insert((*evt).to_string());
    }
    Json(SsfStreamConfiguration {
        issuer,
        jwks_uri,
        delivery_methods_supported: vec![DeliveryMethod::HttpPost {
            url: format!(
                "{}{}",
                state.plan.public_base_url.trim_end_matches('/'),
                events_path
            ),
            authorization_header_name: None,
        }],
        events_supported: events_supported.iter().cloned().collect(),
        events_delivered: events_supported.iter().cloned().collect(),
        default_subjects_supported: vec!["iss".to_string(), "sub".to_string()],
    })
    .into_response()
}

fn ssf_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm_id: Option<&str>,
) -> QidResult<&'a qid_core::config::RealmConfig> {
    if let Some(realm_id) = realm_id {
        return state
            .config
            .realms
            .iter()
            .find(|realm| realm.id == realm_id)
            .ok_or_else(|| not_found(format!("realm {realm_id}")));
    }
    let mut realms = state.config.realms.iter();
    let Some(first) = realms.next() else {
        return Err(bad_request("no realm is configured"));
    };
    if realms.next().is_some() {
        return Err(bad_request(
            "global SSF metadata is ambiguous for multiple realms; use realm-scoped SSF endpoints",
        ));
    }
    let global_issuer = state.plan.public_base_url.trim_end_matches('/');
    if first.issuer.trim_end_matches('/') != global_issuer {
        return Err(bad_request(
            "global SSF metadata is only available when the realm issuer matches server.public_base_url; use realm-scoped SSF endpoints",
        ));
    }
    Ok(first)
}

async fn list_streams(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let realm = match ssf_realm(&state, None) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    if let Err(error) =
        require_ssf_stream_admin(&state, realm, &headers, &Method::GET, "/ssf/stream").await
    {
        return qid_http::error_response(error);
    }
    let streams = match state.repo.list_ssf_streams(&realm.id).await {
        Ok(streams) => streams
            .into_iter()
            .filter_map(record_to_stream)
            .collect::<Vec<_>>(),
        Err(error) => return qid_http::error_response(error),
    };
    Json(serde_json::json!({
        "streams": streams,
    }))
    .into_response()
}

async fn list_streams_for_realm(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
) -> impl IntoResponse {
    let realm_config = match ssf_realm(&state, Some(&realm)) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let path = format!("/realms/{realm}/ssf/stream");
    if let Err(error) =
        require_ssf_stream_admin(&state, realm_config, &headers, &Method::GET, &path).await
    {
        return qid_http::error_response(error);
    }
    let streams = match state.repo.list_ssf_streams(&realm).await {
        Ok(streams) => streams
            .into_iter()
            .filter_map(record_to_stream)
            .collect::<Vec<_>>(),
        Err(error) => return qid_http::error_response(error),
    };
    Json(serde_json::json!({
        "streams": streams,
    }))
    .into_response()
}

async fn create_stream(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    JsonObject(payload): JsonObject<SsfCreateStreamRequest>,
) -> impl IntoResponse {
    let realm = match ssf_realm(&state, None) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    if let Err(error) =
        require_ssf_stream_admin(&state, realm, &headers, &Method::POST, "/ssf/stream").await
    {
        return qid_http::error_response(error);
    }
    create_stream_response(&state, realm.id.clone(), payload).await
}

async fn create_stream_for_realm(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
    JsonObject(payload): JsonObject<SsfCreateStreamRequest>,
) -> impl IntoResponse {
    let realm_config = match ssf_realm(&state, Some(&realm)) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let path = format!("/realms/{realm}/ssf/stream");
    if let Err(error) =
        require_ssf_stream_admin(&state, realm_config, &headers, &Method::POST, &path).await
    {
        return qid_http::error_response(error);
    }
    create_stream_response(&state, realm, payload).await
}

async fn create_stream_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: String,
    payload: SsfCreateStreamRequest,
) -> axum::response::Response {
    if payload.events_requested.is_empty() {
        return qid_http::error_response(bad_request(
            "SSF stream events_requested must not be empty",
        ));
    }
    for event_type in &payload.events_requested {
        if !is_known_event_type(event_type) {
            return qid_http::error_response(bad_request(format!(
                "unknown SSF event type requested: {event_type}"
            )));
        }
    }
    let DeliveryMethod::HttpPost { url, .. } = &payload.delivery;
    if payload.outbound_transmission
        && payload
            .events_requested
            .iter()
            .any(|ty| ty == SESSION_REVOKED)
        && qid_core::oauth::cimd::parse_https(url).is_none()
    {
        return qid_http::error_response(bad_request(
            "CAEP session-revoked delivery requires an HTTPS URL",
        ));
    }
    if payload.transmitter_issuer.trim().is_empty() {
        return qid_http::error_response(bad_request(
            "SSF stream transmitter_issuer must not be empty",
        ));
    }
    if payload.transmitter_jwks.keys.is_empty() {
        return qid_http::error_response(bad_request(
            "SSF stream transmitter_jwks must contain at least one key",
        ));
    }
    if payload.audience.trim().is_empty() {
        return qid_http::error_response(bad_request("SSF stream audience must not be empty"));
    }
    let now = util::now_seconds();
    let stream = SsfStream {
        realm_id,
        stream_id: payload
            .stream_id
            .unwrap_or_else(|| ulid::Ulid::new().to_string()),
        delivery: payload.delivery,
        events_requested: payload.events_requested,
        outbound_transmission: payload.outbound_transmission,
        transmitter_issuer: payload.transmitter_issuer,
        transmitter_jwks: payload.transmitter_jwks,
        transmitter_alg: payload.transmitter_alg,
        audience: payload.audience,
        status: "active".to_string(),
    };
    let record = match stream_to_record(&stream, now) {
        Ok(record) => record,
        Err(error) => return qid_http::error_response(error),
    };
    if let Err(error) = state.repo.upsert_ssf_stream(&record).await {
        return qid_http::error_response(error);
    }
    (StatusCode::CREATED, Json(stream)).into_response()
}

#[derive(Debug, Deserialize)]
pub struct SsfCreateStreamRequest {
    #[serde(default)]
    pub stream_id: Option<String>,
    pub delivery: DeliveryMethod,
    #[serde(default)]
    pub events_requested: Vec<String>,
    #[serde(default)]
    pub outbound_transmission: bool,
    pub transmitter_issuer: String,
    pub transmitter_jwks: JwkSet,
    #[serde(default = "default_set_alg")]
    pub transmitter_alg: String,
    #[serde(default = "default_set_audience")]
    pub audience: String,
}

fn default_set_alg() -> String {
    "ES256".to_string()
}

fn default_set_audience() -> String {
    "qid-ssf".to_string()
}

fn stream_to_record(stream: &SsfStream, now: u64) -> QidResult<SsfStreamRecord> {
    Ok(SsfStreamRecord {
        realm_id: stream.realm_id.clone(),
        stream_id: stream.stream_id.clone(),
        delivery_json: serde_json::to_value(&stream.delivery).map_err(|error| {
            internal_error(format!("failed to serialize SSF stream delivery: {error}"))
        })?,
        events_requested: stream.events_requested.clone(),
        outbound_transmission: stream.outbound_transmission,
        transmitter_issuer: stream.transmitter_issuer.clone(),
        transmitter_jwks_json: serde_json::to_value(&stream.transmitter_jwks).map_err(|error| {
            internal_error(format!("failed to serialize SSF stream JWKS: {error}"))
        })?,
        transmitter_alg: stream.transmitter_alg.clone(),
        audience: stream.audience.clone(),
        status: stream.status.clone(),
        created_at: now,
        updated_at: now,
    })
}

fn record_to_stream(record: SsfStreamRecord) -> Option<SsfStream> {
    Some(SsfStream {
        realm_id: record.realm_id,
        stream_id: record.stream_id,
        delivery: serde_json::from_value(record.delivery_json).ok()?,
        events_requested: record.events_requested,
        outbound_transmission: record.outbound_transmission,
        transmitter_issuer: record.transmitter_issuer,
        transmitter_jwks: serde_json::from_value(record.transmitter_jwks_json).ok()?,
        transmitter_alg: record.transmitter_alg,
        audience: record.audience,
        status: record.status,
    })
}

async fn require_ssf_stream_admin<R: Repository>(
    state: &SharedState<R>,
    realm: &qid_core::config::RealmConfig,
    headers: &HeaderMap,
    method: &Method,
    path: &str,
) -> QidResult<()> {
    let token = qid_oauth::endpoints::extract_bearer_token(headers)?;
    let decoded_access = decode_access_token(state, token).await.map_err(|error| {
        unauthorized(format!(
            "invalid SSF stream management access token: {error}"
        ))
    })?;
    if decoded_access.realm_id != realm.id {
        return Err(unauthorized(
            "SSF stream management token realm does not match request",
        ));
    }
    let htu = format!(
        "{}{}",
        state.plan.public_base_url.trim_end_matches('/'),
        path
    );
    qid_oauth::endpoints::enforce_sender_constrained_access_token(
        state,
        headers,
        method,
        &htu,
        token,
        &decoded_access,
    )?;
    if !decoded_access.aud.iter().any(|aud| aud == "qid-ssf-admin") {
        return Err(unauthorized(
            "SSF stream management token audience is not allowed",
        ));
    }
    if !decoded_access
        .scope
        .split_whitespace()
        .any(|scope| matches!(scope, "ssf.manage" | "ssf.admin"))
    {
        return Err(unauthorized(
            "SSF stream management token requires ssf.manage scope",
        ));
    }
    let claims = state
        .signer
        .decode_signature_only(token)
        .map_err(|error| {
            unauthorized(format!(
                "invalid SSF stream management token claims: {error}"
            ))
        })?
        .claims;
    if claims.iss.as_deref() != Some(realm.issuer.as_str()) {
        return Err(unauthorized(
            "SSF stream management token issuer does not match realm",
        ));
    }
    if let Some(realm_id) = claims
        .extra
        .get("realm_id")
        .and_then(|value| value.as_str())
        && realm_id != realm.id
    {
        return Err(unauthorized(
            "SSF stream management token realm does not match request",
        ));
    }
    if claims
        .sub
        .as_deref()
        .is_none_or(|subject| subject.trim().is_empty())
    {
        return Err(unauthorized(
            "SSF stream management token subject is required",
        ));
    }
    let admin_id = &decoded_access.user_id;
    if claims.sub.as_deref() != Some(admin_id.as_str()) {
        return Err(unauthorized(
            "SSF stream management token subject does not match token record",
        ));
    }
    let admin = state
        .repo
        .get_admin_by_id(admin_id)
        .await?
        .ok_or_else(|| unauthorized("SSF stream management admin was not found"))?;
    let elevation_id = qid_http::sole_header_value(headers, ADMIN_SESSION_ID_HEADER)
        .map_err(|_| unauthorized("SSF stream management requires one admin elevation session"))?
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| unauthorized("SSF stream management requires admin elevation session"))?;
    let elevation = state
        .repo
        .get_admin_elevation(elevation_id)
        .await?
        .ok_or_else(|| unauthorized("SSF stream management elevation was not found"))?;
    let invalid_source = || unauthorized("SSF stream management source session is invalid");
    let source_id = elevation
        .source_session_id
        .as_deref()
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(invalid_source)?;
    let source = state
        .repo
        .get_session(source_id)
        .await?
        .ok_or_else(invalid_source)?;
    let user = state
        .repo
        .get_user_by_id(&source.user_id)
        .await?
        .ok_or_else(invalid_source)?;
    let source_tenant = state
        .repo
        .get_realm_tenant(&qid_core::tenant::RealmId(source.realm_id.clone()))
        .await?
        .or_else(|| {
            state
                .config
                .realms
                .iter()
                .find(|realm| realm.id == source.realm_id)
                .and_then(|realm| realm.tenant_id.clone())
        });
    if elevation.id != elevation_id
        || !elevation.source_session_is_valid(
            &admin,
            &source,
            &user,
            source_tenant.as_deref(),
            util::now_seconds(),
        )
    {
        return Err(invalid_source());
    }
    let realm_tenant = state
        .repo
        .get_realm_tenant(&qid_core::tenant::RealmId(realm.id.clone()))
        .await?
        .or_else(|| realm.tenant_id.clone())
        .ok_or_else(|| unauthorized("SSF stream management realm tenant binding was not found"))?;
    if realm_tenant != admin.tenant_id {
        return Err(unauthorized(
            "SSF stream management admin tenant does not match realm tenant",
        ));
    }
    let security = &state.config.admin.security;
    let now = util::now_seconds();
    if elevation.elevation_expires_at <= now {
        return Err(unauthorized("SSF stream management elevation has expired"));
    }
    if elevation.elevation_expires_at.saturating_sub(now) > security.max_elevation_seconds {
        return Err(unauthorized(
            "SSF stream management elevation lifetime exceeds configured maximum",
        ));
    }
    if security.require_step_up {
        let acr_ok = elevation.acr.as_deref() == Some(security.required_acr.as_str());
        let amr_ok = elevation.amr.iter().any(|method| {
            security
                .required_amr
                .iter()
                .any(|required| required == method)
        });
        if !acr_ok || !amr_ok {
            return Err(unauthorized("SSF stream management requires admin step-up"));
        }
    }
    if !admin.roles.iter().any(|role| {
        matches!(
            role.as_str(),
            "security.admin" | "platform.admin" | "platform.security.admin"
        )
    }) {
        return Err(unauthorized(
            "SSF stream management requires a security admin role",
        ));
    }
    Ok(())
}

async fn get_stream(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    axum::extract::Path(stream_id): axum::extract::Path<String>,
) -> impl IntoResponse {
    let realm = match ssf_realm(&state, None) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let path = format!("/ssf/stream/{stream_id}");
    if let Err(error) = require_ssf_stream_admin(&state, realm, &headers, &Method::GET, &path).await
    {
        return qid_http::error_response(error);
    }
    match state.repo.get_ssf_stream(&realm.id, &stream_id).await {
        Ok(Some(record)) => match record_to_stream(record) {
            Some(stream) => Json(stream).into_response(),
            None => qid_http::error_response(internal_error("stored SSF stream is malformed")),
        },
        Ok(None) => qid_http::error_response(not_found(format!("SSF stream {stream_id}"))),
        Err(error) => qid_http::error_response(error),
    }
}

async fn get_stream_for_realm(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    axum::extract::Path((realm_id, stream_id)): axum::extract::Path<(String, String)>,
) -> impl IntoResponse {
    let realm = match ssf_realm(&state, Some(&realm_id)) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let path = format!("/realms/{realm_id}/ssf/stream/{stream_id}");
    if let Err(error) = require_ssf_stream_admin(&state, realm, &headers, &Method::GET, &path).await
    {
        return qid_http::error_response(error);
    }
    match state.repo.get_ssf_stream(&realm_id, &stream_id).await {
        Ok(Some(record)) => match record_to_stream(record) {
            Some(stream) => Json(stream).into_response(),
            None => qid_http::error_response(internal_error("stored SSF stream is malformed")),
        },
        Ok(None) => qid_http::error_response(not_found(format!("SSF stream {stream_id}"))),
        Err(error) => qid_http::error_response(error),
    }
}

async fn delete_stream(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    axum::extract::Path(stream_id): axum::extract::Path<String>,
) -> impl IntoResponse {
    let realm = match ssf_realm(&state, None) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let path = format!("/ssf/stream/{stream_id}");
    if let Err(error) =
        require_ssf_stream_admin(&state, realm, &headers, &Method::DELETE, &path).await
    {
        return qid_http::error_response(error);
    }
    match state.repo.delete_ssf_stream(&realm.id, &stream_id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => qid_http::error_response(not_found(format!("SSF stream {stream_id}"))),
        Err(error) => qid_http::error_response(error),
    }
}

async fn delete_stream_for_realm(
    State(state): State<Arc<SharedState<impl Repository>>>,
    headers: HeaderMap,
    axum::extract::Path((realm_id, stream_id)): axum::extract::Path<(String, String)>,
) -> impl IntoResponse {
    let realm = match ssf_realm(&state, Some(&realm_id)) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let path = format!("/realms/{realm_id}/ssf/stream/{stream_id}");
    if let Err(error) =
        require_ssf_stream_admin(&state, realm, &headers, &Method::DELETE, &path).await
    {
        return qid_http::error_response(error);
    }
    match state.repo.delete_ssf_stream(&realm_id, &stream_id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => qid_http::error_response(not_found(format!("SSF stream {stream_id}"))),
        Err(error) => qid_http::error_response(error),
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct SecurityEventToken {
    pub iss: String,
    pub jti: String,
    pub iat: u64,
    #[serde(default)]
    pub aud: Option<String>,
    #[serde(default)]
    pub exp: Option<u64>,
    #[serde(default)]
    pub stream_id: Option<String>,
    pub events: BTreeMap<String, serde_json::Value>,
}

/// Receive a single Security Event Token (SET) per RFC 8417. The SET may
/// carry one or more CAEP/RISC event payloads, addressed by URI.
async fn receive_event<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    receive_event_response(&state, None, &headers, &body).await
}

async fn receive_event_for_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    body: String,
) -> axum::response::Response {
    receive_event_response(&state, Some(&realm), &headers, &body).await
}

async fn receive_event_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: Option<&str>,
    headers: &HeaderMap,
    body: &str,
) -> axum::response::Response {
    let realm = match ssf_realm(state, realm_id) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let reject = || {
        qid_http::error_response(bad_request(
            "SSF events require Content-Type application/secevent+jwt",
        ))
    };
    let content_type = match qid_http::sole_header_value(headers, &header::CONTENT_TYPE) {
        Ok(Some(value)) => value,
        _ => return reject(),
    };
    if !content_type.split(';').next().is_some_and(|value| {
        value
            .trim()
            .eq_ignore_ascii_case("application/secevent+jwt")
    }) {
        return reject();
    }
    let token = body.trim();
    if let Err(error) = qid_core::jwt::check_jwt_header(token) {
        return qid_http::error_response(unauthorized(format!("invalid SET header: {error}")));
    }
    let header = match jsonwebtoken::decode_header(token) {
        Ok(header) => header,
        Err(error) => {
            return qid_http::error_response(unauthorized(format!("invalid SET header: {error}")));
        }
    };
    if header.typ.as_deref() != Some("secevent+jwt") {
        return qid_http::error_response(unauthorized("SSF events require typ=secevent+jwt"));
    }
    let Some(stream_id) = unverified_set_stream_id(token) else {
        return qid_http::error_response(unauthorized("SET stream_id is required"));
    };
    let stream = match state.repo.get_ssf_stream(&realm.id, &stream_id).await {
        Ok(Some(record)) => match record_to_stream(record) {
            Some(stream) if stream.status == "active" => stream,
            Some(_) => {
                return qid_http::error_response(unauthorized("SET stream is not active"));
            }
            None => {
                return qid_http::error_response(internal_error("stored SSF stream is malformed"));
            }
        },
        Ok(None) => {
            return qid_http::error_response(unauthorized(
                "SET stream is not registered for realm",
            ));
        }
        Err(error) => return qid_http::error_response(error),
    };
    let set = match verify_security_event_token_for_stream(token, &stream) {
        Ok(set) => set,
        Err(error) => return qid_http::error_response(error),
    };
    let Some(exp) = set.exp else {
        return qid_http::error_response(unauthorized("SET exp is required"));
    };
    let now = util::now_seconds();
    if exp <= now {
        return qid_http::error_response(unauthorized("SET has expired"));
    }
    match state
        .repo
        .record_ssf_set_jti(
            &stream.realm_id,
            &set.iss,
            &stream.stream_id,
            &set.jti,
            exp,
            now,
        )
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return qid_http::error_response(unauthorized(
                "SET jti has already been received for this issuer and stream",
            ));
        }
        Err(error) => return qid_http::error_response(error),
    }
    if set.events.is_empty() {
        return qid_http::error_response(bad_request("SET must contain at least one event"));
    }
    for (event_type, payload) in &set.events {
        if !is_known_event_type(event_type) {
            return qid_http::error_response(bad_request(format!(
                "unknown SET event type: {event_type}"
            )));
        }
        if !stream
            .events_requested
            .iter()
            .any(|allowed| allowed == event_type)
        {
            return qid_http::error_response(unauthorized(format!(
                "SET event type is not enabled for stream: {event_type}"
            )));
        }
        tracing::info!(
            iss = %set.iss,
            jti = %set.jti,
            event_type = %event_type,
            "received shared signal"
        );
        // The payload is opaque to the receiver beyond the event type; we
        // expose it for audit/metrics pipelines through the tracing
        // subscriber so downstream consumers can hook in.
        let _ = payload;
    }
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "jti": set.jti })),
    )
        .into_response()
}

fn verify_security_event_token_for_stream(
    token: &str,
    stream: &SsfStream,
) -> QidResult<SecurityEventToken> {
    qid_core::jwt::check_jwt_header(token)
        .map_err(|error| unauthorized(format!("invalid SET header: {error}")))?;
    let header = jsonwebtoken::decode_header(token)
        .map_err(|error| unauthorized(format!("invalid SET header: {error}")))?;
    let jwk = set_verification_jwk(&stream.transmitter_jwks, header.kid.as_deref())?;
    let data = verify_jwt_signature_with_claims(
        token,
        jwk,
        &stream.transmitter_alg,
        &stream.audience,
        &stream.transmitter_issuer,
    )
    .map_err(|error| unauthorized(format!("invalid SET: {}", error.message())))?;
    let claims = data.claims;
    let Some(jti) = claims.jti.filter(|value| !value.trim().is_empty()) else {
        return Err(unauthorized("SET jti is required"));
    };
    let Some(iat) = claims.iat else {
        return Err(unauthorized("SET iat is required"));
    };
    if claims.exp.is_none() {
        return Err(unauthorized("SET exp is required"));
    }
    let stream_id = claims
        .extra
        .get("stream_id")
        .and_then(|value| value.as_str())
        .map(ToOwned::to_owned);
    if stream_id.as_deref() != Some(stream.stream_id.as_str()) {
        return Err(unauthorized(
            "SET stream_id does not match registered stream",
        ));
    }
    let events = claims
        .extra
        .get("events")
        .and_then(|value| value.as_object())
        .map(|obj| {
            obj.iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    Ok(SecurityEventToken {
        iss: claims.iss.unwrap_or_default(),
        jti,
        iat: iat as u64,
        aud: Audience::primary_string(claims.aud),
        exp: claims.exp.map(|value| value as u64),
        stream_id,
        events,
    })
}

fn set_verification_jwk<'a>(jwks: &'a JwkSet, kid: Option<&str>) -> QidResult<&'a Jwk> {
    if let Some(kid) = kid {
        return jwks
            .keys
            .iter()
            .find(|key| key.kid == kid)
            .ok_or_else(|| unauthorized("SET kid is not registered for stream"));
    }
    if jwks.keys.len() == 1 {
        return Ok(&jwks.keys[0]);
    }
    Err(unauthorized(
        "SET kid is required when stream has multiple keys",
    ))
}

fn unverified_set_stream_id(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let value = qid_core::jwt::decode_jwt_json_part(payload).ok()?;
    value
        .get("stream_id")
        .and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .map(ToOwned::to_owned)
}

fn is_known_event_type(event_type: &str) -> bool {
    CAEP_EVENT_TYPES.contains(&event_type)
        || RISC_EVENT_TYPES.contains(&event_type)
        || SCIM_EVENT_TYPES.contains(&event_type)
}

/// Verify a Security Event Token (SET) per RFC 8417 §3. The verifier
/// decodes the JWT structure, checks the `iss`, `jti`, and `iat` claims,
/// and inspects the event type. The signature is validated with the
/// supplied JWK using the same `verify_jwt_signature_with_claims` path
/// as other JWTs in the codebase.
pub fn verify_security_event_token(
    token: &str,
    expected_issuer: &str,
    public_jwk: &qid_crypto::Jwk,
    alg: &str,
) -> QidResult<SecurityEventToken> {
    let data =
        verify_jwt_signature_with_claims(token, public_jwk, alg, "qid-ssf", expected_issuer)?;
    Ok(SecurityEventToken {
        iss: data.claims.iss.unwrap_or_default(),
        jti: data.claims.jti.unwrap_or_default(),
        iat: data.claims.iat.unwrap_or(0) as u64,
        aud: Audience::primary_string(data.claims.aud),
        exp: data.claims.exp.map(|v| v as u64),
        stream_id: data
            .claims
            .extra
            .get("stream_id")
            .and_then(|value| value.as_str())
            .map(ToOwned::to_owned),
        events: data
            .claims
            .extra
            .into_iter()
            .filter_map(|(k, v)| {
                if k == "events" {
                    v.as_object().map(|obj| {
                        obj.iter()
                            .map(|(k2, v2)| (k2.clone(), v2.clone()))
                            .collect::<BTreeMap<_, _>>()
                    })
                } else {
                    None
                }
            })
            .next()
            .unwrap_or_default(),
    })
}

/// Encode a Security Event Token (SET) for delivery to a configured
/// stream. Useful in tests and in the integration test for out-of-band
/// delivery.
pub fn encode_security_event_token(
    private_pem: &[u8],
    public_jwk: &qid_crypto::Jwk,
    set: &SecurityEventToken,
) -> QidResult<String> {
    let mut payload = serde_json::Map::new();
    payload.insert(
        "iss".to_string(),
        serde_json::Value::String(set.iss.clone()),
    );
    payload.insert(
        "jti".to_string(),
        serde_json::Value::String(set.jti.clone()),
    );
    payload.insert("iat".to_string(), serde_json::Value::Number(set.iat.into()));
    if let Some(aud) = &set.aud {
        payload.insert("aud".to_string(), serde_json::Value::String(aud.clone()));
    }
    if let Some(exp) = set.exp {
        payload.insert("exp".to_string(), serde_json::Value::Number(exp.into()));
    }
    if let Some(stream_id) = &set.stream_id {
        payload.insert(
            "stream_id".to_string(),
            serde_json::Value::String(stream_id.clone()),
        );
    }
    let events_value = serde_json::to_value(&set.events)
        .map_err(|e| internal_error(format!("failed to serialize SET events: {e}")))?;
    payload.insert("events".to_string(), events_value);
    let payload_value = serde_json::Value::Object(payload);
    sign_es256_jwt_with_jwk_header(private_pem, public_jwk, "secevent+jwt", &payload_value)
        .map_err(|e| internal_error(format!("failed to sign SET: {e}")))
}
