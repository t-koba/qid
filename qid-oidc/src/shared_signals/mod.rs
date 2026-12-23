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
/// Owns a global event-bus registration and all delivery work it admitted.
///
/// Dropping unregisters and requests cancellation without waiting. Use
/// [`PublisherRegistration::shutdown_until`] before closing storage.
mod admin;

use admin::require_ssf_stream_admin;
mod publishers;
pub use publishers::*;

mod configuration;
mod events;
mod models;
mod streams;

pub use events::{SecurityEventToken, encode_security_event_token};
use {configuration::*, events::*, models::*, streams::*};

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
