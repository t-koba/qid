//! SCIM 2.0 server endpoints.
#![forbid(unsafe_code)]

pub mod filter;
#[cfg(test)]
mod filter_tests;
mod inbound;
mod outbound;
mod response;

pub use outbound::{
    OutboundAttributeSource, OutboundDrift, OutboundGroupReconciliationPlan,
    OutboundInventoryLimits, OutboundOperation, OutboundOrphanAction, OutboundOrphanCleanupPlan,
    OutboundOrphanCleanupPolicy, OutboundProvisioningExecutionPlan, OutboundProvisioningPlan,
    OutboundProvisioningResult, OutboundRetryDecision, OutboundRetryPolicy,
    OutboundScimClientConfig, OutboundScimHttpRequest, OutboundScimHttpResponse,
    OutboundScimTransport, OutboundUserMapping, ReqwestOutboundScimTransport,
    build_outbound_scim_request, default_outbound_orphan_cleanup_policy,
    default_outbound_retry_policy, default_outbound_user_mapping,
    execute_outbound_user_provisioning, list_outbound_resources, lookup_outbound_resource,
    plan_outbound_group_entitlement_reconciliation, plan_outbound_orphan_cleanup,
    plan_outbound_retry, plan_outbound_user_execution, plan_outbound_user_provisioning,
    render_outbound_user,
};
pub use response::negotiation::scim_auth_error_response;

use axum::{
    Json, Router,
    extract::{Extension, OriginalUri, Path, Request, State, rejection::PathRejection},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use qid_core::state::SharedState;
use qid_core::{tenant::RealmId, web::is_json_media_type};
use qid_http::sole_header_value;
use qid_storage::{ScimDeleteOutcome, ScimDeviceRecord, ScimEventSubscriptionRecord, prelude::*};
use std::sync::Arc;

use response::{parent_path, resource_location, resource_response, versioned_scim_resource};

pub(crate) const ENTERPRISE_USER_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
pub(crate) const CORE_DEVICE_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Device";
pub const QID_DEVICE_METADATA_SCHEMA: &str =
    "https://github.com/t-koba/qid/scim/schemas/DeviceMetadata";
pub const QID_EVENT_SUBSCRIPTION_SCHEMA: &str =
    "https://github.com/t-koba/qid/scim/schemas/EventSubscription";

#[derive(Debug, Clone)]
pub struct ScimRequestContext {
    pub realm_id: String,
}

fn scoped_realm(context: Option<&ScimRequestContext>, requested: String) -> String {
    context
        .map(|context| context.realm_id.clone())
        .unwrap_or(requested)
}

pub fn scim_routes<R: Repository>() -> Router<Arc<SharedState<R>>> {
    scim_routes_at("/scim/v2")
}

pub fn scim_routes_at<R: Repository>(base_path: &str) -> Router<Arc<SharedState<R>>> {
    let base_path = normalize_base_path(base_path);
    let routes = Router::new()
        .route(
            &scim_path(&base_path, "/ServiceProviderConfig"),
            get(inbound::service_provider_config::<R>),
        )
        .route(
            &scim_path(&base_path, "/Schemas"),
            get(inbound::schemas::<R>),
        )
        .route(
            &scim_path(&base_path, "/Schemas/:id"),
            get(inbound::get_schema::<R>),
        )
        .route(
            &scim_path(&base_path, "/ResourceTypes"),
            get(inbound::resource_types::<R>),
        )
        .route(
            &scim_path(&base_path, "/ResourceTypes/:id"),
            get(inbound::get_resource_type::<R>),
        )
        .route(
            &scim_path(&base_path, "/.search"),
            post(root_search_not_supported),
        )
        .route(
            &scim_path(&base_path, "/Users"),
            get(inbound::list_users::<R>).post(inbound::create_user::<R>),
        )
        .route(
            &scim_path(&base_path, "/Users/.search"),
            post(inbound::search_users::<R>),
        )
        .route(
            &scim_path(&base_path, "/Users/:id"),
            get(inbound::get_user::<R>)
                .put(inbound::replace_user::<R>)
                .patch(inbound::patch_user::<R>)
                .delete(inbound::delete_user::<R>),
        )
        .route(
            &scim_path(&base_path, "/Groups"),
            get(inbound::list_groups::<R>).post(inbound::create_group::<R>),
        )
        .route(
            &scim_path(&base_path, "/Groups/.search"),
            post(inbound::search_groups::<R>),
        )
        .route(
            &scim_path(&base_path, "/Groups/:id"),
            get(inbound::get_group::<R>)
                .put(inbound::replace_group::<R>)
                .patch(inbound::patch_group::<R>)
                .delete(inbound::delete_group::<R>),
        )
        .route(&scim_path(&base_path, "/Bulk"), post(inbound::bulk::<R>))
        // RFC 9944: Device schema endpoint.
        .route(
            &scim_path(&base_path, "/Devices"),
            get(list_devices::<R>).post(create_device::<R>),
        )
        .route(
            &scim_path(&base_path, "/Devices/:id"),
            get(get_device::<R>)
                .put(inbound::auxiliary::update::<R, ScimDeviceRecord>)
                .patch(inbound::auxiliary::update::<R, ScimDeviceRecord>)
                .delete(delete_device::<R>),
        )
        // qid-defined EventSubscription resource.
        .route(
            &scim_path(&base_path, "/EventSubscriptions"),
            get(list_event_subscriptions::<R>).post(create_event_subscription::<R>),
        )
        .route(
            &scim_path(&base_path, "/EventSubscriptions/:id"),
            get(get_event_subscription::<R>)
                .put(inbound::auxiliary::update::<R, ScimEventSubscriptionRecord>)
                .patch(inbound::auxiliary::update::<R, ScimEventSubscriptionRecord>)
                .delete(delete_event_subscription::<R>),
        )
        .layer(middleware::from_fn(require_json_media_type));
    let fallthrough: Router<Arc<SharedState<R>>> = Router::new()
        .route(&base_path, any(scim_not_found))
        .route(&format!("{base_path}/*scim_path"), any(scim_not_found));
    routes
        .merge(fallthrough)
        .method_not_allowed_fallback(scim_method_not_allowed)
        .route_layer(middleware::from_fn(response::negotiation::negotiate))
}

async fn scim_not_found() -> Response {
    response::scim_error(StatusCode::NOT_FOUND, "SCIM endpoint not found")
}

// RFC 7644 permits 501 when cross-resource search is not supported.
async fn root_search_not_supported() -> Response {
    response::scim_error(
        StatusCode::NOT_IMPLEMENTED,
        "Cross-resource SCIM Search is not supported",
    )
}

async fn scim_method_not_allowed() -> Response {
    response::scim_error(
        StatusCode::METHOD_NOT_ALLOWED,
        "SCIM method not allowed for this endpoint",
    )
}

// JsonObject rejects duplicate members but intentionally reads the body bytes
// itself, so the media-type check formerly supplied by axum's Json extractor
// must be restored at the SCIM boundary. All POST/PUT/PATCH endpoints carry
// JSON bodies, including the read-only SearchRequest endpoints.
async fn require_json_media_type(request: Request, next: Next) -> Response {
    if matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::PATCH
    ) {
        let value = match sole_header_value(request.headers(), &header::CONTENT_TYPE) {
            Ok(value) => value,
            Err(_) => {
                return response::scim_error(
                    StatusCode::BAD_REQUEST,
                    "Malformed SCIM Content-Type header",
                );
            }
        };
        let Some(value) = value else {
            return response::scim_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "SCIM requests require a JSON Content-Type",
            );
        };
        if !is_json_media_type(value) {
            return response::scim_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "SCIM requests require a JSON Content-Type",
            );
        }
    }
    next.run(request).await
}

fn normalize_base_path(base_path: &str) -> String {
    let trimmed = base_path.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        "/scim/v2".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn scim_path(base_path: &str, suffix: &str) -> String {
    format!("{base_path}{suffix}")
}

fn malformed_auxiliary_query_response() -> Response {
    response::scim_error(
        StatusCode::BAD_REQUEST,
        "Malformed SCIM collection query parameter",
    )
}

async fn list_devices<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    query: Result<
        axum::extract::Query<inbound::AuxiliaryListQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> Response {
    let Some(query) = inbound::scim_query(query) else {
        return malformed_auxiliary_query_response();
    };
    let realm = scoped_realm(context.as_ref().map(|ext| &ext.0), query.realm.clone());
    let pagination = if query.is_cursor_mode() {
        let pagination_result: Result<_, inbound::PaginationError> =
            inbound::Pagination::new_auxiliary(&state, "Devices", &realm, &query);
        match pagination_result {
            Ok(pagination) => Some(pagination),
            Err(error) => return inbound::pagination_error(error),
        }
    } else {
        None
    };
    let (offset, limit) = pagination
        .as_ref()
        .map_or_else(|| query.page(), |page| (page.start, page.count));
    let (total, devices) = match state
        .repo
        .list_scim_devices_page(&RealmId(realm), offset, limit)
        .await
    {
        Ok(page) => page,
        Err(error) => return inbound::scim_backend_error(error),
    };
    let resources: Vec<_> = devices
        .into_iter()
        .map(|record| {
            let location = resource_location(uri.path(), &record.id);
            scim_device_response(&record, &location).1
        })
        .collect();
    match pagination {
        Some(pagination) => pagination.response(total, resources),
        None => Json(response::list_response_body(total, offset, resources)).into_response(),
    }
}

async fn create_device<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    inbound::ScimJson(raw): inbound::ScimJson<serde_json::Value>,
) -> impl IntoResponse {
    let req = match inbound::parse_create_device(raw) {
        Ok(req) => req,
        Err(error) => return inbound::scim_validation_error(error),
    };
    let metadata = req.metadata.unwrap_or_default();
    let device = ScimDeviceRecord {
        id: req
            .id
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| ulid::Ulid::new().to_string()),
        realm_id: inbound::realm_opt(context.as_ref().map(|ext| &ext.0), req.realm)
            .unwrap_or_else(inbound::default_realm),
        active: req.active,
        external_id: req.external_id,
        display_name: req.display_name,
        mud_url: req.mud_url,
        manufacturer: metadata.manufacturer,
        model: metadata.model,
        os: metadata.os,
        os_version: metadata.os_version,
        last_seen: metadata.last_seen,
    };
    if let Err(error) = state.repo.create_scim_device(&device).await {
        return inbound::scim_create_error(error, "Device");
    }
    let location = resource_location(uri.path(), &device.id);
    let (etag, value) = scim_device_response(&device, &location);
    resource_response(StatusCode::CREATED, &location, etag, value)
}

async fn get_device<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> impl IntoResponse {
    let Some(id) = inbound::scim_path(path) else {
        return inbound::malformed_scim_path_response();
    };
    match state.repo.get_scim_device(&id).await {
        Ok(Some(device))
            if context
                .as_ref()
                .is_none_or(|ctx| ctx.realm_id == device.realm_id) =>
        {
            let location = resource_location(parent_path(uri.path()), &device.id);
            let (etag, value) = scim_device_response(&device, &location);
            if headers.contains_key(header::IF_NONE_MATCH) {
                match response::check_if_none_match(&headers, &etag) {
                    Ok(true) => return response::not_modified_response(&etag, &location),
                    Ok(false) => {}
                    Err(detail) => return response::scim_error(StatusCode::BAD_REQUEST, detail),
                }
            }
            resource_response(StatusCode::OK, &location, etag, value)
        }
        Ok(Some(_)) | Ok(None) => inbound::scim_not_found_error(),
        Err(error) => inbound::scim_resource_error(error),
    }
}

async fn delete_device<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> impl IntoResponse {
    let Some(id) = inbound::scim_path(path) else {
        return inbound::malformed_scim_path_response();
    };
    let realm = context.as_ref().map(|ext| ext.0.realm_id.as_str());
    if headers.contains_key(header::IF_MATCH) {
        let location = resource_location(parent_path(uri.path()), &id);
        let result = state
            .repo
            .delete_scim_device_if(
                &id,
                realm,
                Box::new(move |device| {
                    let etag = scim_device_response(device, &location).0;
                    response::check_if_match(&headers, &etag)
                }),
            )
            .await;
        return conditional_auxiliary_delete_response(result);
    }
    match state.repo.delete_scim_device(&id, realm).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => inbound::scim_not_found_error(),
        Err(error) => inbound::scim_resource_error(error),
    }
}

fn conditional_auxiliary_delete_response(
    result: qid_core::error::QidResult<ScimDeleteOutcome>,
) -> Response {
    match result {
        Ok(ScimDeleteOutcome::Deleted) => StatusCode::NO_CONTENT.into_response(),
        Ok(ScimDeleteOutcome::NotFound) => inbound::scim_not_found_error(),
        Ok(ScimDeleteOutcome::PreconditionFailed(detail)) => response::precondition_failed(detail),
        Err(error) => inbound::scim_resource_error(error),
    }
}

fn scim_device_response(device: &ScimDeviceRecord, location: &str) -> (String, serde_json::Value) {
    let mut schemas = vec![CORE_DEVICE_SCHEMA];
    let mut resource = serde_json::Map::from_iter([
        ("id".to_owned(), serde_json::json!(device.id)),
        ("active".to_owned(), serde_json::json!(device.active)),
    ]);
    for (name, value) in [
        ("externalId", device.external_id.as_ref()),
        ("displayName", device.display_name.as_ref()),
        ("mudUrl", device.mud_url.as_ref()),
    ] {
        if let Some(value) = value {
            resource.insert(name.to_owned(), serde_json::json!(value));
        }
    }

    let mut metadata = serde_json::Map::new();
    for (name, value) in [
        ("manufacturer", device.manufacturer.as_ref()),
        ("model", device.model.as_ref()),
        ("os", device.os.as_ref()),
        ("osVersion", device.os_version.as_ref()),
    ] {
        if let Some(value) = value {
            metadata.insert(name.to_owned(), serde_json::json!(value));
        }
    }
    if let Some(value) = device.last_seen {
        metadata.insert("lastSeen".to_owned(), serde_json::json!(value));
    }
    if !metadata.is_empty() {
        schemas.push(QID_DEVICE_METADATA_SCHEMA);
        resource.insert(
            QID_DEVICE_METADATA_SCHEMA.to_owned(),
            serde_json::Value::Object(metadata),
        );
    }
    resource.insert("schemas".to_owned(), serde_json::json!(schemas));
    versioned_scim_resource(serde_json::Value::Object(resource), "Device", location)
}

async fn list_event_subscriptions<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    query: Result<
        axum::extract::Query<inbound::AuxiliaryListQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> Response {
    let Some(query) = inbound::scim_query(query) else {
        return malformed_auxiliary_query_response();
    };
    let realm = scoped_realm(context.as_ref().map(|ext| &ext.0), query.realm.clone());
    let pagination = if query.is_cursor_mode() {
        let pagination_result: Result<_, inbound::PaginationError> =
            inbound::Pagination::new_auxiliary(&state, "EventSubscriptions", &realm, &query);
        match pagination_result {
            Ok(pagination) => Some(pagination),
            Err(error) => return inbound::pagination_error(error),
        }
    } else {
        None
    };
    let (offset, limit) = pagination
        .as_ref()
        .map_or_else(|| query.page(), |page| (page.start, page.count));
    let (total, subs) = match state
        .repo
        .list_scim_event_subscriptions_page(&RealmId(realm), offset, limit)
        .await
    {
        Ok(page) => page,
        Err(error) => return inbound::scim_backend_error(error),
    };
    let resources: Vec<_> = subs
        .into_iter()
        .map(|record| {
            let location = resource_location(uri.path(), &record.id);
            event_subscription_response(&record, &location).1
        })
        .collect();
    match pagination {
        Some(pagination) => pagination.response(total, resources),
        None => Json(response::list_response_body(total, offset, resources)).into_response(),
    }
}

async fn create_event_subscription<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    inbound::ScimJson(raw): inbound::ScimJson<serde_json::Value>,
) -> impl IntoResponse {
    let req = match inbound::parse_create_event_subscription(raw) {
        Ok(req) => req,
        Err(error) => return inbound::scim_validation_error(error),
    };
    let realm_id = inbound::realm_opt(context.as_ref().map(|ext| &ext.0), req.realm)
        .unwrap_or_else(inbound::default_realm);
    if let Err(error) = validate_realm_callback(&state.config, &realm_id, &req.callback_url) {
        return inbound::scim_validation_error(error);
    }
    let sub = ScimEventSubscriptionRecord {
        id: req
            .id
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| ulid::Ulid::new().to_string()),
        realm_id,
        callback_url: req.callback_url,
        event_types: req.event_types,
        enabled: req.enabled,
        // Server-owned: a client-supplied `createdAt` is ignored.
        created_at: qid_core::util::now_seconds(),
    };
    if let Err(error) = state.repo.create_scim_event_subscription(&sub).await {
        return inbound::scim_create_error(error, "EventSubscription");
    }
    let location = resource_location(uri.path(), &sub.id);
    let (etag, value) = event_subscription_response(&sub, &location);
    resource_response(StatusCode::CREATED, &location, etag, value)
}

async fn get_event_subscription<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> impl IntoResponse {
    let Some(id) = inbound::scim_path(path) else {
        return inbound::malformed_scim_path_response();
    };
    match state.repo.get_scim_event_subscription(&id).await {
        Ok(Some(sub))
            if context
                .as_ref()
                .is_none_or(|ctx| ctx.realm_id == sub.realm_id) =>
        {
            let location = resource_location(parent_path(uri.path()), &sub.id);
            let (etag, value) = event_subscription_response(&sub, &location);
            if headers.contains_key(header::IF_NONE_MATCH) {
                match response::check_if_none_match(&headers, &etag) {
                    Ok(true) => return response::not_modified_response(&etag, &location),
                    Ok(false) => {}
                    Err(detail) => return response::scim_error(StatusCode::BAD_REQUEST, detail),
                }
            }
            resource_response(StatusCode::OK, &location, etag, value)
        }
        Ok(Some(_)) | Ok(None) => inbound::scim_not_found_error(),
        Err(error) => inbound::scim_resource_error(error),
    }
}

async fn delete_event_subscription<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> impl IntoResponse {
    let Some(id) = inbound::scim_path(path) else {
        return inbound::malformed_scim_path_response();
    };
    let realm = context.as_ref().map(|ext| ext.0.realm_id.as_str());
    if headers.contains_key(header::IF_MATCH) {
        let location = resource_location(parent_path(uri.path()), &id);
        let result = state
            .repo
            .delete_scim_event_subscription_if(
                &id,
                realm,
                Box::new(move |subscription| {
                    let etag = event_subscription_response(subscription, &location).0;
                    response::check_if_match(&headers, &etag)
                }),
            )
            .await;
        return conditional_auxiliary_delete_response(result);
    }
    match state.repo.delete_scim_event_subscription(&id, realm).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => inbound::scim_not_found_error(),
        Err(error) => inbound::scim_resource_error(error),
    }
}

fn validate_realm_callback(
    config: &qid_core::config::QidConfig,
    realm_id: &str,
    callback_url: &str,
) -> qid_core::error::QidResult<()> {
    let realm = config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .ok_or_else(|| qid_core::error::QidError::Unauthorized {
            message: "SCIM token realm is not configured".to_string(),
        })?;
    validate_callback_url(
        callback_url,
        &realm.protocols.scim.event_callback_allowed_hosts,
    )
}

fn validate_callback_url(
    callback_url: &str,
    allowed_hosts: &[String],
) -> qid_core::error::QidResult<()> {
    let parsed =
        url::Url::parse(callback_url).map_err(|error| qid_core::error::QidError::BadRequest {
            message: format!("SCIM event subscription callback URL is invalid: {error}"),
        })?;
    if parsed.scheme() != "https" {
        return Err(qid_core::error::QidError::BadRequest {
            message: "SCIM event subscription callback URL must use https".to_string(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(qid_core::error::QidError::BadRequest {
            message: "SCIM event subscription callback URL must not contain userinfo or fragment"
                .to_string(),
        });
    }
    let Some(host) = parsed.host_str() else {
        return Err(qid_core::error::QidError::BadRequest {
            message: "SCIM event subscription callback URL must include a host".to_string(),
        });
    };
    if host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || match ip {
                    std::net::IpAddr::V4(v4) => {
                        v4.is_private() || v4.is_link_local() || v4.is_broadcast()
                    }
                    std::net::IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
                }
        })
    {
        return Err(qid_core::error::QidError::BadRequest {
            message: "SCIM event subscription callback URL host is not allowed".to_string(),
        });
    }
    if allowed_hosts.is_empty()
        || !allowed_hosts
            .iter()
            .any(|allowed| callback_host_matches(host, allowed))
    {
        return Err(qid_core::error::QidError::BadRequest {
            message: "SCIM event subscription callback URL host is not allowlisted".to_string(),
        });
    }
    Ok(())
}

fn callback_host_matches(host: &str, allowed: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let allowed = allowed.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = allowed.strip_prefix("*.") {
        host.ends_with(&format!(".{suffix}")) && host != suffix
    } else {
        host == allowed
    }
}

fn event_subscription_response(
    sub: &ScimEventSubscriptionRecord,
    location: &str,
) -> (String, serde_json::Value) {
    let value = serde_json::json!({
        "schemas": [QID_EVENT_SUBSCRIPTION_SCHEMA],
        "id": sub.id,
        "callback": sub.callback_url,
        "eventTypes": sub.event_types,
        "enabled": sub.enabled,
        "createdAt": sub.created_at,
    });
    versioned_scim_resource(value, "EventSubscription", location)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_url_requires_https_public_allowlisted_host() {
        let allowed = vec![
            "events.example.com".to_string(),
            "*.tenant.example.com".to_string(),
        ];
        assert!(validate_callback_url("https://events.example.com/scim/events", &allowed).is_ok());
        assert!(
            validate_callback_url("https://app.tenant.example.com/scim/events", &allowed).is_ok()
        );
        assert!(validate_callback_url("http://events.example.com/scim/events", &allowed).is_err());
        assert!(validate_callback_url("https://127.0.0.1/scim/events", &allowed).is_err());
        assert!(validate_callback_url("https://tenant.example.com/scim/events", &allowed).is_err());
        assert!(validate_callback_url("https://evil.example.net/scim/events", &allowed).is_err());
        assert!(
            validate_callback_url("https://events.example.com@evil.example.net/", &allowed)
                .is_err()
        );
    }
}
