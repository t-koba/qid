use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use qid_core::web::JsonObject;
use qid_core::{
    config::{
        CAPPORT_BIND_PATH, CAPPORT_LOOKUP_PATH, CAPPORT_UNBIND_PATH, NetworkAaaProtocolConfig,
        QidConfig, ServerPaths,
    },
    error::{QidError, QidResult},
    state::SharedState,
    util::now_seconds,
};
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::Mutex;

const CAPPORT_CONTROL_CAPABILITY: &str = "captive_portal";
const CAPPORT_CONTROL_CAPABILITY_ALIAS: &str = "capport";

/// RFC 8908 §4.1 captive-portal API response body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaptivePortalApiResponse {
    /// RFC 8908 §4.1.1: `true` when the requesting client is operating from
    /// inside a captive portal. When `false` the other fields MAY be omitted
    /// or returned as `null`.
    pub captive: bool,
    /// RFC 8908 §4.1.2: URL the user should be redirected to in order to
    /// satisfy the portal's terms. Omitted when `captive` is `false`.
    #[serde(rename = "user-portal-url", skip_serializing_if = "Option::is_none")]
    pub user_portal_url: Option<String>,
    /// RFC 8908 §4.1.3: URL that human operators can visit to learn more
    /// about the venue that is operating the captive portal.
    #[serde(rename = "venue-info-url", skip_serializing_if = "Option::is_none")]
    pub venue_info_url: Option<String>,
    /// RFC 8908 §4.1.4: seconds remaining until the current grant of
    /// network access expires. Omitted when the portal does not enforce
    /// a time limit.
    #[serde(rename = "seconds-remaining", skip_serializing_if = "Option::is_none")]
    pub seconds_remaining: Option<u64>,
}

type Key = (String, IpAddr);
type Bindings = Arc<Mutex<Leases>>;

struct Binding {
    user_id: String,
    session_id: String,
    device_id: Option<String>,
    created_at: u64,
    expires_at: u64,
}

// Router clones share leases. Keep one expiry entry per live key, including
// across renewals, so a lookup need not scan every other client.
#[derive(Default)]
struct Leases {
    clients: HashMap<Key, Arc<Binding>>,
    expiry: BTreeSet<(u64, Key)>,
}

impl Leases {
    fn expire(&mut self, now: u64) {
        while self
            .expiry
            .first()
            .is_some_and(|(deadline, _)| *deadline <= now)
        {
            if let Some((_, key)) = self.expiry.pop_first() {
                self.clients.remove(&key);
            }
        }
    }

    fn remove(&mut self, key: Key) {
        if let Some(old) = self.clients.remove(&key) {
            self.expiry.remove(&(old.expires_at, key));
        }
    }

    fn bind(&mut self, key: Key, binding: Binding) {
        self.expire(binding.created_at);
        self.remove(key.clone());
        self.expiry.insert((binding.expires_at, key.clone()));
        self.clients.insert(key, Arc::new(binding));
    }
}

#[derive(Deserialize)]
struct BindRequest {
    src_ip: IpAddr,
    session_id: String,
    device_id: Option<String>,
    ttl_seconds: Option<std::num::NonZeroU64>,
}

#[derive(Deserialize)]
struct LookupQuery {
    src_ip: IpAddr,
}

/// Returns true when at least one realm enables `network_aaa.capport`.
///
/// Mount `captive_portal_routes` only when this returns true; the default
/// deployment behavior stays off.
pub fn capport_routes_enabled(config: &QidConfig) -> bool {
    config
        .realms
        .iter()
        .any(|realm| realm.protocols.network_aaa.capport)
}

/// Reject realms that do not exist or do not enable `network_aaa.capport`.
///
/// Route mounting is global per process, so each handler re-checks the
/// requested realm: enabling CAPPORT for one realm must not enable another.
fn require_capport_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm_id: &str,
) -> QidResult<&'a NetworkAaaProtocolConfig> {
    let Some(realm) = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
    else {
        return Err(QidError::NotFound {
            resource: format!("realm {realm_id}"),
        });
    };
    if !realm.protocols.network_aaa.capport {
        return Err(QidError::NotFound {
            resource: format!("capport disabled for realm {realm_id}"),
        });
    }
    Ok(&realm.protocols.network_aaa)
}

fn lease_deadline(session: &qid_core::Session, realm: &str, now: u64, limit: u64) -> Option<u64> {
    let end = limit
        .min(session.idle_expires_at)
        .min(session.absolute_expires_at);
    (session.realm_id == realm && session.is_active(now) && now < end).then_some(end)
}

pub fn captive_portal_routes<R: Repository>(paths: &ServerPaths) -> Router<Arc<SharedState<R>>> {
    Router::new()
        .route(CAPPORT_BIND_PATH, post(captive_portal_bind::<R>))
        .route(CAPPORT_UNBIND_PATH, post(captive_portal_unbind::<R>))
        .route(CAPPORT_LOOKUP_PATH, get(captive_portal_lookup::<R>))
        .layer(Extension(Bindings::default()))
        // RFC 8908 §4.1 CAPPORT API path (configurable via server.paths).
        .route(&paths.capport_details, get(captive_portal_details::<R>))
        .layer(axum::middleware::map_response(no_store))
}

async fn captive_portal_bind<R: Repository>(
    Path(realm): Path<String>,
    State(state): State<Arc<SharedState<R>>>,
    Extension(bindings): Extension<Bindings>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<BindRequest>,
) -> Response {
    if let Err(error) = authenticate_capport_control_adapter(&headers, &state, &realm) {
        return qid_http::error_response(error);
    }
    let policy = match require_capport_realm(&state, &realm) {
        Ok(policy) => policy,
        Err(error) => return qid_http::error_response(error),
    };
    let session = match state.repo.get_session(&req.session_id).await {
        Ok(Some(session)) => session,
        Ok(None) => {
            return qid_http::error_response(QidError::NotFound {
                resource: "session".into(),
            });
        }
        Err(e) => return qid_http::error_response(e),
    };

    let now = now_seconds();
    let ttl = req
        .ttl_seconds
        .unwrap_or(policy.capport_binding_ttl_seconds)
        .min(policy.capport_binding_max_ttl_seconds);
    let Some(expires_at) = lease_deadline(&session, &realm, now, now.saturating_add(ttl.get()))
    else {
        return qid_http::error_response(QidError::Unauthorized {
            message: "no active session in this realm".into(),
        });
    };
    let src_ip = req.src_ip;
    bindings.lock().unwrap_or_else(|e| e.into_inner()).bind(
        (realm, src_ip),
        Binding {
            user_id: session.user_id.clone(),
            session_id: session.id.clone(),
            device_id: req.device_id,
            created_at: now,
            expires_at,
        },
    );
    Json(serde_json::json!({
        "status": "bound",
        "src_ip": src_ip,
        "user_id": session.user_id,
        "session_id": session.id,
        "expires_at": expires_at,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct UnbindRequest {
    src_ip: IpAddr,
    session_id: Option<String>,
}

async fn captive_portal_unbind<R: Repository>(
    Path(realm): Path<String>,
    State(state): State<Arc<SharedState<R>>>,
    Extension(bindings): Extension<Bindings>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<UnbindRequest>,
) -> Response {
    if let Err(error) = authenticate_capport_control_adapter(&headers, &state, &realm) {
        return qid_http::error_response(error);
    }
    if let Err(error) = require_capport_realm(&state, &realm) {
        return qid_http::error_response(error);
    }
    let mut store = bindings.lock().unwrap_or_else(|e| e.into_inner());
    store.expire(now_seconds());
    let src_ip = req.src_ip;
    if let Some(sid) = req.session_id {
        let keys: Vec<_> = store
            .clients
            .iter()
            .filter(|((id, _), b)| id == &realm && b.session_id == sid)
            .map(|(key, _)| key.clone())
            .collect();
        let removed = keys.len();
        for key in keys {
            store.remove(key);
        }
        let msg = if removed > 0 {
            "unbound"
        } else {
            "no_binding_found"
        };
        return Json(serde_json::json!({"status": msg, "removed": removed})).into_response();
    }

    store.remove((realm, src_ip));
    Json(serde_json::json!({"status": "unbound", "src_ip": src_ip})).into_response()
}

async fn captive_portal_lookup<R: Repository>(
    Path(realm): Path<String>,
    State(state): State<Arc<SharedState<R>>>,
    Extension(bindings): Extension<Bindings>,
    headers: HeaderMap,
    Query(query): Query<LookupQuery>,
) -> Response {
    if let Err(error) = authenticate_capport_control_adapter(&headers, &state, &realm) {
        return qid_http::error_response(error);
    }
    if let Err(error) = require_capport_realm(&state, &realm) {
        return qid_http::error_response(error);
    }
    let key = (realm, query.src_ip);
    let not_bound =
        || Json(serde_json::json!({"status":"not_bound","src_ip":query.src_ip})).into_response();
    let binding = {
        let mut store = bindings.lock().unwrap_or_else(|e| e.into_inner());
        store.expire(now_seconds());
        store.clients.get(&key).cloned()
    };
    let Some(binding) = binding else {
        return not_bound();
    };
    let session = match state.repo.get_session(&binding.session_id).await {
        Ok(s) => s,
        Err(error) => return qid_http::error_response(error),
    };
    // Unbind or replacement during the read wins. Never remove a newer lease.
    let mut store = bindings.lock().unwrap_or_else(|e| e.into_inner());
    if !store
        .clients
        .get(&key)
        .is_some_and(|current| Arc::ptr_eq(current, &binding))
    {
        return not_bound();
    }
    let Some(expires_at) = session
        .filter(|s| s.user_id == binding.user_id && s.id == binding.session_id)
        .and_then(|s| lease_deadline(&s, &key.0, now_seconds(), binding.expires_at))
    else {
        store.remove(key);
        return not_bound();
    };
    drop(store);
    Json(serde_json::json!({
        "status": "bound",
        "realm_id": key.0,
        "src_ip": key.1,
        "user_id": binding.user_id,
        "session_id": binding.session_id,
        "device_id": binding.device_id,
        "created_at": binding.created_at,
        "expires_at": expires_at,
    }))
    .into_response()
}

fn authenticate_capport_control_adapter<R: Repository>(
    headers: &HeaderMap,
    state: &SharedState<R>,
    realm_id: &str,
) -> QidResult<()> {
    let token = qid_oauth::endpoints::extract_bearer_token(headers)?;
    let realm = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .ok_or_else(|| QidError::Unauthorized {
            message: "CAPPORT control realm is not configured".to_string(),
        })?;

    let (matches, _) = qid_core::oauth::match_pep_adapter_token(
        token,
        state.signer.as_ref(),
        std::slice::from_ref(realm),
        |_, adapter| {
            adapter.capabilities.iter().any(|capability| {
                capability.effect == CAPPORT_CONTROL_CAPABILITY
                    || capability.effect == CAPPORT_CONTROL_CAPABILITY_ALIAS
            })
        },
        None,
        |_| Ok(true),
    )?;
    let authenticated = !matches.is_empty();

    if authenticated {
        Ok(())
    } else {
        Err(QidError::Unauthorized {
            message: "CAPPORT control requires an authenticated PEP adapter with captive_portal capability".to_string(),
        })
    }
}

/// RFC 8908 §4.1 CAPPORT API handler.
async fn captive_portal_details<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
) -> Response {
    if let Err(error) = require_capport_realm(&state, &realm) {
        return qid_http::error_response(error);
    }
    let body = CaptivePortalApiResponse {
        captive: false,
        user_portal_url: None,
        venue_info_url: Some(format!(
            "{}/api/v1/{}/captive-portal/venue",
            state.plan.public_base_url.trim_end_matches('/'),
            realm
        )),
        seconds_remaining: None,
    };
    Json(body).into_response()
}

async fn no_store(mut response: Response) -> Response {
    // The `Cache-Control` header on CAPPORT responses must forbid
    // shared caching to avoid leaking session state across users.
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store, max-age=0"),
    );
    response
}

#[cfg(test)]
mod control_adapter_tests;
