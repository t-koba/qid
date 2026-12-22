#![cfg(test)]

//! Route contract for non-creating Device and EventSubscription writes.

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use qid_core::{state::SharedState, test_helpers};
use qid_crypto::LocalSigner;
use qid_storage::{FileRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, prelude::*};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn scim_test_config() -> qid_core::config::QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0].id = "corp".to_string();
    config.realms[0].protocols.scim.cursor_secret =
        Some("0123456789abcdef0123456789abcdef".to_string());
    config.realms[0].protocols.scim.event_callback_allowed_hosts =
        vec!["events.example.com".into()];
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.protocols.scim.event_callback_allowed_hosts = vec!["other.example.com".into()];
    config.realms.push(other);
    config
}

fn test_app(repo: Arc<FileRepository>) -> Router {
    let config = scim_test_config();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap());
    qid_scim::scim_routes().with_state(state)
}

async fn delete_request(app: &Router, path: &str, realm: Option<&str>) -> StatusCode {
    let mut builder = Request::builder().method(Method::DELETE).uri(path);
    if let Some(realm) = realm {
        builder = builder.extension(qid_scim::ScimRequestContext {
            realm_id: realm.into(),
        });
    }
    let request = builder.body(Body::empty()).unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

fn device(id: &str, realm: &str) -> ScimDeviceRecord {
    ScimDeviceRecord {
        id: id.into(),
        realm_id: realm.into(),
        active: true,
        external_id: None,
        mud_url: None,
        display_name: Some("phone".into()),
        manufacturer: None,
        model: None,
        os: None,
        os_version: None,
        last_seen: None,
    }
}

fn subscription(id: &str, realm: &str) -> ScimEventSubscriptionRecord {
    ScimEventSubscriptionRecord {
        id: id.into(),
        realm_id: realm.into(),
        callback_url: "https://events.example.com/hook".into(),
        event_types: vec!["user.created".into()],
        enabled: true,
        created_at: 1_000,
    }
}

const DEVICE: &str = "/scim/v2/Devices/item";
const SUB: &str = "/scim/v2/EventSubscriptions/item";
const EXT: &str = qid_scim::QID_DEVICE_METADATA_SCHEMA;

async fn request(
    app: &Router,
    method: Method,
    url: &str,
    realm: &str,
    tag: Option<&str>,
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(url)
        .extension(qid_scim::ScimRequestContext {
            realm_id: realm.into(),
        })
        .header(header::CONTENT_TYPE, "application/scim+json");
    if let Some(tag) = tag {
        req = req.header(header::IF_MATCH, tag);
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    let data = serde_json::from_slice(&body.collect().await.unwrap().to_bytes()).unwrap();
    (parts.status, parts.headers, data)
}

fn patch(operations: Value) -> Value {
    json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": operations})
}

mod deletes;
mod devices;
mod discovery;
mod search;
mod subscriptions;
mod writes;
