use axum::{
    Json,
    body::to_bytes,
    extract::{Extension, OriginalUri, Request, State},
    http::StatusCode,
    response::IntoResponse,
};
use qid_core::{
    config::ScimProtocolConfig, error::QidError, state::SharedState, util::urn_lexically_eq,
    web::parse_strict_json_value,
};
use qid_storage::{
    ScimDeleteCondition, ScimDeleteOutcome, ScimDeviceRecord, ScimEventSubscriptionRecord,
    prelude::*,
};
use serde_json::Value;
use std::{error::Error, sync::Arc};

use super::auxiliary::{AuxiliaryResource, create_record, delete_record, mutate_record};
use super::custom::{self, Projection};
use super::groups::{
    create_group_record, delete_group_record, patch_group_record, replace_group_record,
};
use super::users::{
    create_user_record, delete_user_record, patch_user_record, replace_user_record, user_version,
};
use super::write::WriteError;
use crate::{
    ScimRequestContext,
    response::{self, parent_path, resource_location, scim_error, scim_error_body},
};

mod references;

pub(super) fn bulk_limits<R>(state: &SharedState<R>, realm: Option<&str>) -> (usize, usize) {
    let limits =
        |scim: &ScimProtocolConfig| (scim.max_bulk_operations, scim.max_bulk_payload_size_bytes);
    let default_realm = super::default_realm();
    let realm = realm.unwrap_or(&default_realm);
    state
        .config
        .realms
        .iter()
        .find(|configured| configured.id == realm)
        .map_or_else(
            || limits(&ScimProtocolConfig::default()),
            |configured| limits(&configured.protocols.scim),
        )
}

const BULK_REQUEST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";

pub(crate) struct BulkOperation {
    method: String,
    path: String,
    bulk_id: Option<String>,
    data: Option<Value>,
    version: Option<String>,
}

impl BulkOperation {
    fn parse(raw: Value, index: usize) -> Result<Self, String> {
        let invalid = |detail: &str| format!("Operations[{index}]: {detail}");
        let Value::Object(mut fields) = raw else {
            return Err(invalid("operation must be a JSON object"));
        };
        if let Some(field) = fields.keys().find(|field| {
            !matches!(
                field.as_str(),
                "method" | "path" | "bulkId" | "data" | "version"
            )
        }) {
            return Err(invalid(&format!("unknown field {field:?}")));
        }
        let mut string = |field: &str| match fields.remove(field) {
            None => Ok(None),
            Some(Value::String(value)) => Ok(Some(value)),
            Some(_) => Err(invalid(&format!("{field} must be a string"))),
        };
        let method = string("method")?
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("method must be a non-empty string"))?;
        let path = string("path")?
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("path must be a non-empty string"))?;
        let bulk_id = string("bulkId")?;
        let version = string("version")?;
        let post = method.eq_ignore_ascii_case("POST");
        if post && bulk_id.as_ref().is_none_or(|id| id.trim().is_empty()) {
            return Err(invalid("bulkId must be a nonblank string for POST"));
        }
        let requires_data =
            post || method.eq_ignore_ascii_case("PUT") || method.eq_ignore_ascii_case("PATCH");
        let data = fields.remove("data");
        if data
            .as_ref()
            .map_or(requires_data, |value| !value.is_object())
        {
            return Err(invalid("data must be a JSON object"));
        }
        Ok(Self {
            method,
            path,
            bulk_id,
            data,
            version,
        })
    }
}

fn parse_bulk_request(
    bytes: &[u8],
    max_operations: usize,
) -> Result<(Vec<Value>, usize), (StatusCode, String)> {
    let bad_request = |detail: &str| (StatusCode::BAD_REQUEST, detail.to_owned());
    let raw = parse_strict_json_value(bytes).map_err(|_| {
        bad_request("BulkRequest body must be valid JSON with unique object members")
    })?;
    let Value::Object(mut fields) = raw else {
        return Err(bad_request("BulkRequest body must be a JSON object"));
    };
    let Some(Value::Array(operations)) = fields.remove("Operations") else {
        return Err(bad_request("Operations must be an array"));
    };
    if operations.len() > max_operations {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("SCIM Bulk exceeds maxOperations ({max_operations})"),
        ));
    }
    if let Some(field) = fields
        .keys()
        .find(|field| !matches!(field.as_str(), "schemas" | "failOnErrors"))
    {
        return Err(bad_request(&format!(
            "BulkRequest contains unknown field {field:?}"
        )));
    }
    let schemas = fields
        .get("schemas")
        .and_then(Value::as_array)
        .map(Vec::as_slice);
    if !matches!(schemas, Some([Value::String(schema)]) if urn_lexically_eq(schema, BULK_REQUEST_SCHEMA))
    {
        return Err(bad_request(&format!(
            "schemas must contain only {BULK_REQUEST_SCHEMA}"
        )));
    }
    let fail_on_errors = match fields.get("failOnErrors") {
        None => 0,
        Some(value) => value
            .as_u64()
            .and_then(|count| usize::try_from(count).ok())
            .ok_or_else(|| bad_request("failOnErrors must be a non-negative integer in range"))?,
    };
    Ok((operations, fail_on_errors))
}

pub(crate) async fn bulk<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    context: Option<Extension<ScimRequestContext>>,
    OriginalUri(uri): OriginalUri,
    request: Request,
) -> impl IntoResponse {
    let context_realm = context.as_ref().map(|ext| ext.realm_id.as_str());
    let (max_operations, max_payload_size) = bulk_limits(&state, context_realm);
    // The SCIM router checks the media type. Bound the stream itself before
    // parsing JSON, regardless of whether it declares a Content-Length.
    let bytes = match to_bytes(request.into_body(), max_payload_size).await {
        Ok(bytes) => bytes,
        Err(error)
            if error
                .source()
                .is_some_and(|cause| cause.is::<http_body_util::LengthLimitError>()) =>
        {
            return scim_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!("SCIM Bulk exceeds maxPayloadSize ({max_payload_size} bytes)"),
            );
        }
        Err(_) => {
            return scim_error(
                StatusCode::BAD_REQUEST,
                "BulkRequest body could not be read",
            );
        }
    };
    metrics::counter!("qid_scim_operations_total", "operation" => "bulk").increment(1);
    let (request_operations, fail_on_errors) = match parse_bulk_request(&bytes, max_operations) {
        Ok(request) => request,
        Err((status, detail)) => return scim_error(status, &detail),
    };
    let operations = references::apply(
        &state,
        parent_path(uri.path()),
        context_realm,
        request_operations,
        fail_on_errors,
    )
    .await;
    Json(serde_json::json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkResponse"],
        "Operations": operations
    }))
    .into_response()
}

async fn apply_bulk_operation<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let (path, query) = normalize_bulk_path(&op.path);
    record_bulk_operation(&method, &path);
    if method == "POST" && is_collection_path(&path) && op.version.is_some() {
        return bulk_error(
            Some(&method),
            op.bulk_id,
            "400",
            "version is not applicable to create operations",
        );
    }
    match (method.as_str(), path.as_str()) {
        (verb, path)
            if (verb == "POST" && matches!(path, "/Users" | "Users"))
                || (verb == "PUT" && path.starts_with("/Users/")) =>
        {
            apply_user_create_or_replace(state, context_realm, op, base, verb, path).await
        }
        ("PATCH", path) if path.starts_with("/Users/") => {
            apply_user_patch(state, context_realm, op, base, path).await
        }
        (verb, path)
            if (verb == "POST" && matches!(path, "/Groups" | "Groups"))
                || (verb == "PUT" && path.starts_with("/Groups/")) =>
        {
            apply_group_create_or_replace(state, context_realm, op, base, verb, path).await
        }
        ("PATCH", path) if path.starts_with("/Groups/") => {
            apply_group_patch(state, context_realm, op, base, path).await
        }
        ("DELETE", path) if path.starts_with("/Users/") => {
            apply_user_delete(state, context_realm, op, base, path, query.as_deref()).await
        }
        ("DELETE", path) if path.starts_with("/Groups/") => {
            apply_group_delete(state, context_realm, op, base, path).await
        }
        ("POST", "/Devices" | "Devices") => {
            auxiliary_create::<R, ScimDeviceRecord>(state, context_realm, op, base).await
        }
        ("PUT" | "PATCH", path) if path.starts_with("/Devices/") => {
            auxiliary_update::<R, ScimDeviceRecord>(state, context_realm, op, path, base).await
        }
        ("DELETE", path) if path.starts_with("/Devices/") => {
            auxiliary_delete::<R, ScimDeviceRecord>(state, context_realm, op, path, base).await
        }
        ("POST", "/EventSubscriptions" | "EventSubscriptions") => {
            auxiliary_create::<R, ScimEventSubscriptionRecord>(state, context_realm, op, base).await
        }
        ("PUT" | "PATCH", path) if path.starts_with("/EventSubscriptions/") => {
            auxiliary_update::<R, ScimEventSubscriptionRecord>(state, context_realm, op, path, base)
                .await
        }
        ("DELETE", path) if path.starts_with("/EventSubscriptions/") => {
            auxiliary_delete::<R, ScimEventSubscriptionRecord>(state, context_realm, op, path, base)
                .await
        }
        _ => bulk_error(
            Some(&method),
            op.bulk_id,
            "400",
            "unsupported bulk operation",
        ),
    }
}

fn record_bulk_operation(method: &str, path: &str) {
    let operation_name = match (method, path) {
        ("POST", "/Users") | ("POST", "Users") => "create_user",
        ("PUT", p) if p.starts_with("/Users/") => "replace_user",
        ("PATCH", p) if p.starts_with("/Users/") => "patch_user",
        ("POST", "/Groups") | ("POST", "Groups") => "create_group",
        ("PUT", p) if p.starts_with("/Groups/") => "replace_group",
        ("PATCH", p) if p.starts_with("/Groups/") => "patch_group",
        ("DELETE", p) if p.starts_with("/Users/") => "delete_user",
        ("DELETE", p) if p.starts_with("/Groups/") => "delete_group",
        ("POST", "/Devices") | ("POST", "Devices") => "create_device",
        ("PUT", p) if p.starts_with("/Devices/") => "replace_device",
        ("PATCH", p) if p.starts_with("/Devices/") => "patch_device",
        ("DELETE", p) if p.starts_with("/Devices/") => "delete_device",
        ("POST", "/EventSubscriptions") | ("POST", "EventSubscriptions") => {
            "create_event_subscription"
        }
        ("PUT", p) if p.starts_with("/EventSubscriptions/") => "replace_event_subscription",
        ("PATCH", p) if p.starts_with("/EventSubscriptions/") => "patch_event_subscription",
        ("DELETE", p) if p.starts_with("/EventSubscriptions/") => "delete_event_subscription",
        _ => "unknown",
    }
    .to_string();
    metrics::counter!("qid_scim_operations_total", "operation" => operation_name.clone())
        .increment(1);
}

fn is_collection_path(path: &str) -> bool {
    matches!(
        path,
        "/Users"
            | "Users"
            | "/Groups"
            | "Groups"
            | "/Devices"
            | "Devices"
            | "/EventSubscriptions"
            | "EventSubscriptions"
    )
}

async fn apply_user_create_or_replace<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
    verb: &str,
    path: &str,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let version = op.version.as_deref();
    let Some(data) = op.data else {
        return bulk_error(Some(&method), op.bulk_id, "400", "data required");
    };
    let id = (verb == "PUT").then(|| path.trim_start_matches("/Users/"));
    let expected = if let Some(id) = id {
        match check_user_preconditions(state, id, context_realm, version, base).await {
            Ok(expected) => expected,
            Err((status, detail)) => {
                return bulk_error(Some(&method), op.bulk_id, &status.to_string(), &detail);
            }
        }
    } else {
        None
    };
    let mut req = match super::parse_create_user(data) {
        Ok(req) => req,
        Err(e) => {
            return bulk_error(
                Some(&method),
                op.bulk_id,
                &e.status_code().to_string(),
                &e.message(),
            );
        }
    };
    if let Some(realm_id) = context_realm {
        req.realm = Some(realm_id.to_string());
    }
    let projection = Projection::for_write(&req.custom);
    let result = if let Some(id) = id {
        replace_user_record(state, id, req, expected, context_realm).await
    } else {
        create_user_record(state, req)
            .await
            .map_err(WriteError::from)
    };
    let status = if id.is_some() { "200" } else { "201" };
    match result {
        Ok(user) => {
            let (location, response) = user_response(state, user, &projection, base);
            bulk_success(method, op.bulk_id, status, Some(location), Some(response))
        }
        Err(e) => bulk_write_error(Some(&method), op.bulk_id, e),
    }
}

async fn apply_user_patch<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
    path: &str,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let version = op.version.as_deref();
    let id = path.trim_start_matches("/Users/");
    let expected = match check_user_preconditions(state, id, context_realm, version, base).await {
        Ok(expected) => expected,
        Err((status, detail)) => {
            return bulk_error(Some(&method), op.bulk_id, &status.to_string(), &detail);
        }
    };
    let Some(data) = op.data else {
        return bulk_error(Some(&method), op.bulk_id, "400", "data required");
    };
    let req = match super::parse_user_patch(data) {
        Ok(req) => req,
        Err(e) => {
            return bulk_error(
                Some(&method),
                op.bulk_id,
                &e.status_code().to_string(),
                &e.message(),
            );
        }
    };
    let projection = Projection::for_patch(&req);
    match patch_user_record(state, id, req, expected, context_realm).await {
        Ok(user) => {
            let (location, response) = user_response(state, user, &projection, base);
            bulk_success(method, op.bulk_id, "200", Some(location), Some(response))
        }
        Err(e) => bulk_write_error(Some(&method), op.bulk_id, e),
    }
}

async fn apply_group_create_or_replace<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
    verb: &str,
    path: &str,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let version = op.version.as_deref();
    let id = (verb == "PUT").then(|| path.trim_start_matches("/Groups/"));
    let expected = if let Some(id) = id {
        match check_group_preconditions(state, id, context_realm, version, base).await {
            Ok(expected) => expected,
            Err((status, detail)) => {
                return bulk_error(Some(&method), op.bulk_id, &status.to_string(), &detail);
            }
        }
    } else {
        None
    };
    let Some(data) = op.data else {
        return bulk_error(Some(&method), op.bulk_id, "400", "data required");
    };
    let mut req = match super::parse_create_group(data) {
        Ok(req) => req,
        Err(e) => {
            return bulk_error(
                Some(&method),
                op.bulk_id,
                &e.status_code().to_string(),
                &e.message(),
            );
        }
    };
    if let Some(realm_id) = context_realm {
        req.realm = Some(realm_id.to_string());
    }
    let result = if let Some(id) = id {
        replace_group_record(state, id, req, expected, context_realm).await
    } else {
        create_group_record(state, req)
            .await
            .map_err(WriteError::from)
    };
    let status = if id.is_some() { "200" } else { "201" };
    match result {
        Ok(group) => {
            let (location, response) = group_response(group, base);
            bulk_success(method, op.bulk_id, status, Some(location), Some(response))
        }
        Err(e) => bulk_write_error(Some(&method), op.bulk_id, e),
    }
}

async fn apply_group_patch<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
    path: &str,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let version = op.version.as_deref();
    let id = path.trim_start_matches("/Groups/");
    let expected = match check_group_preconditions(state, id, context_realm, version, base).await {
        Ok(expected) => expected,
        Err((status, detail)) => {
            return bulk_error(Some(&method), op.bulk_id, &status.to_string(), &detail);
        }
    };
    let Some(data) = op.data else {
        return bulk_error(Some(&method), op.bulk_id, "400", "data required");
    };
    let req = match super::parse_patch(data, "group patch") {
        Ok(req) => req,
        Err(e) => {
            return bulk_error(
                Some(&method),
                op.bulk_id,
                &e.status_code().to_string(),
                &e.message(),
            );
        }
    };
    match patch_group_record(state, id, req, expected, context_realm).await {
        Ok(group) => {
            let (location, response) = group_response(group, base);
            bulk_success(method, op.bulk_id, "200", Some(location), Some(response))
        }
        Err(e) => bulk_write_error(Some(&method), op.bulk_id, e),
    }
}

async fn apply_user_delete<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
    path: &str,
    query: Option<&str>,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let version = op.version.as_deref();
    let hard_delete = match super::parse_hard_delete_query(query) {
        Ok(value) => value,
        Err(error) => {
            return bulk_error(Some(&method), op.bulk_id, "400", &error.message());
        }
    };
    let id = path.trim_start_matches("/Users/");
    let expected = match check_user_preconditions(state, id, context_realm, version, base).await {
        Ok(expected) => expected,
        Err((status, detail)) => {
            return bulk_error(Some(&method), op.bulk_id, &status.to_string(), &detail);
        }
    };
    match delete_user_record(state, id, hard_delete, expected, context_realm).await {
        Ok(()) => bulk_success(method, op.bulk_id, "204", None, None),
        Err(e) => bulk_write_error(Some(&method), op.bulk_id, e),
    }
}

async fn apply_group_delete<R: Repository>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
    path: &str,
) -> serde_json::Value {
    let method = op.method.to_ascii_uppercase();
    let version = op.version.as_deref();
    let id = path.trim_start_matches("/Groups/");
    let expected = match check_group_preconditions(state, id, context_realm, version, base).await {
        Ok(expected) => expected,
        Err((status, detail)) => {
            return bulk_error(Some(&method), op.bulk_id, &status.to_string(), &detail);
        }
    };
    match delete_group_record(state, id, expected, context_realm).await {
        Ok(()) => bulk_success(method, op.bulk_id, "204", None, None),
        Err(e) => bulk_write_error(Some(&method), op.bulk_id, e),
    }
}

fn user_response<R: Repository>(
    state: &SharedState<R>,
    user: qid_core::models::ScimUser,
    projection: &Projection,
    base: &str,
) -> (String, Value) {
    let protocol = custom::protocol(state, &user.realm_id);
    let location = resource_location(&format!("{base}/Users"), &user.id);
    let value = response::scim_user(user, protocol, projection, &location).1;
    (location, value)
}

fn group_response(group: qid_core::models::ScimGroup, base: &str) -> (String, Value) {
    let location = resource_location(&format!("{base}/Groups"), &group.id);
    let value = response::scim_group(group, &location).1;
    (location, value)
}

async fn check_user_preconditions<R: Repository>(
    state: &SharedState<R>,
    id: &str,
    context_realm: Option<&str>,
    version: Option<&str>,
    base: &str,
) -> Result<Option<super::write::Condition>, (u16, String)> {
    if context_realm.is_none() && version.is_none() {
        return Ok(None);
    }
    let user = state
        .repo
        .get_scim_user(id)
        .await
        .map_err(|error| (error.status_code(), bulk_error_detail(&error)))?
        .ok_or_else(|| (404, "scim user not found".to_string()))?;
    if context_realm.is_some_and(|realm_id| user.realm_id != realm_id) {
        return Err((404, "scim user not found".to_string()));
    }
    let Some(version) = version else {
        return Ok(None);
    };
    let location = resource_location(&format!("{base}/Users"), &user.id);
    crate::response::check_resource_version(version, &user_version(state, &user, &location))
        .map_err(|detail| (412, detail.to_string()))?;
    Ok(Some(super::write::Condition::new(
        user.realm_id,
        version,
        &location,
    )))
}

async fn check_group_preconditions<R: Repository>(
    state: &SharedState<R>,
    id: &str,
    context_realm: Option<&str>,
    version: Option<&str>,
    base: &str,
) -> Result<Option<super::write::Condition>, (u16, String)> {
    if context_realm.is_none() && version.is_none() {
        return Ok(None);
    }
    let group = state
        .repo
        .get_scim_group(id)
        .await
        .map_err(|error| (error.status_code(), bulk_error_detail(&error)))?
        .ok_or_else(|| (404, "scim group not found".to_string()))?;
    if context_realm.is_some_and(|realm_id| group.realm_id != realm_id) {
        return Err((404, "scim group not found".to_string()));
    }
    let Some(version) = version else {
        return Ok(None);
    };
    let location = resource_location(&format!("{base}/Groups"), &group.id);
    crate::response::check_resource_version(
        version,
        &crate::response::scim_group_version(&group, &location),
    )
    .map_err(|detail| (412, detail.to_string()))?;
    Ok(Some(super::write::Condition::new(
        group.realm_id,
        version,
        &location,
    )))
}

fn auxiliary_id(path: &str) -> &str {
    path.strip_prefix('/')
        .and_then(|rest| rest.split_once('/'))
        .map(|(_, id)| id)
        .unwrap_or_default()
}

async fn auxiliary_create<R: Repository, T: AuxiliaryResource>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    base: &str,
) -> Value {
    let method = op.method.to_ascii_uppercase();
    let Some(data) = op.data else {
        return bulk_error(Some(&method), op.bulk_id, "400", "data required");
    };
    match create_record::<R, T>(state, data, context_realm).await {
        Ok(record) => {
            let location = resource_location(&format!("{base}/{}", T::COLLECTION), record.id());
            let (_, response) = record.render(&location);
            bulk_success(method, op.bulk_id, "201", Some(location), Some(response))
        }
        Err(error) => bulk_write_error(Some(&method), op.bulk_id, error),
    }
}

async fn auxiliary_update<R: Repository, T: AuxiliaryResource>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    path: &str,
    base: &str,
) -> Value {
    let method = op.method.to_ascii_uppercase();
    let id = auxiliary_id(path);
    let Some(data) = op.data else {
        return bulk_error(Some(&method), op.bulk_id, "400", "data required");
    };
    let location = resource_location(&format!("{base}/{}", T::COLLECTION), id);
    match mutate_record::<R, T>(
        state,
        id,
        method == "PUT",
        data,
        context_realm,
        op.version.as_deref(),
        &location,
    )
    .await
    {
        Ok(result) => {
            let (_, response) = result.resource.render(&location);
            bulk_success(method, op.bulk_id, "200", Some(location), Some(response))
        }
        Err(error) => bulk_write_error(Some(&method), op.bulk_id, error),
    }
}

async fn auxiliary_delete<R: Repository, T: AuxiliaryResource>(
    state: &SharedState<R>,
    context_realm: Option<&str>,
    op: BulkOperation,
    path: &str,
    base: &str,
) -> Value {
    let method = op.method.to_ascii_uppercase();
    let id = auxiliary_id(path);
    let location = resource_location(&format!("{base}/{}", T::COLLECTION), id);
    let condition = op.version.map(|version| {
        Box::new(move |current: &T| {
            response::check_resource_version(&version, &current.render(&location).0)
        }) as ScimDeleteCondition<'_, T>
    });
    match delete_record::<R, T>(state, id, context_realm, condition).await {
        Ok(ScimDeleteOutcome::Deleted) => bulk_success(method, op.bulk_id, "204", None, None),
        Ok(ScimDeleteOutcome::NotFound) => {
            bulk_error(Some(&method), op.bulk_id, "404", "SCIM resource not found")
        }
        Ok(ScimDeleteOutcome::PreconditionFailed(detail)) => {
            bulk_error(Some(&method), op.bulk_id, "412", detail)
        }
        Err(error) => {
            let status = error.status_code().to_string();
            bulk_error(
                Some(&method),
                op.bulk_id,
                &status,
                &bulk_error_detail(&error),
            )
        }
    }
}

fn normalize_bulk_path(path: &str) -> (String, Option<String>) {
    let path = path.strip_prefix("/scim/v2").unwrap_or(path);
    let (path, query) = path
        .split_once('?')
        .map(|(path, query)| (path, Some(query.to_string())))
        .unwrap_or((path, None));
    (path.to_string(), query)
}

fn bulk_success(
    method: String,
    bulk_id: Option<String>,
    status: &str,
    location: Option<String>,
    response: Option<Value>,
) -> serde_json::Value {
    let mut item = serde_json::json!({ "method": method, "status": status });
    if let Some(bulk_id) = bulk_id {
        item["bulkId"] = serde_json::Value::String(bulk_id);
    }
    if let Some(location) = location {
        item["location"] = serde_json::Value::String(location);
    }
    if let Some(response) = response {
        item["response"] = response;
    }
    item
}

fn bulk_error(
    method: Option<&str>,
    bulk_id: Option<String>,
    status: &str,
    detail: &str,
) -> serde_json::Value {
    bulk_error_item(
        method,
        bulk_id,
        status,
        scim_error_body(status, detail, None),
    )
}

fn bulk_write_error(
    method: Option<&str>,
    bulk_id: Option<String>,
    error: WriteError,
) -> serde_json::Value {
    let status = error.status_code().to_string();
    let detail = match &error {
        WriteError::Other(error) => bulk_error_detail(error),
        _ => error.message(),
    };
    bulk_error_item(
        method,
        bulk_id,
        &status,
        scim_error_body(&status, &detail, error.scim_type()),
    )
}

fn bulk_error_detail(error: &QidError) -> String {
    match error {
        QidError::UniqueViolation { .. } => "SCIM resource name already exists".to_string(),
        error => super::scim_backend_failure(error)
            .map(|(_, detail)| detail.to_string())
            .unwrap_or_else(|| error.message()),
    }
}

fn bulk_error_item(
    method: Option<&str>,
    bulk_id: Option<String>,
    status: &str,
    response: serde_json::Value,
) -> serde_json::Value {
    let mut item = serde_json::json!({ "status": status, "response": response });
    if let Some(method) = method {
        item["method"] = serde_json::Value::String(method.to_ascii_uppercase());
    }
    if let Some(bulk_id) = bulk_id {
        item["bulkId"] = serde_json::Value::String(bulk_id);
    }
    item
}

#[cfg(test)]
#[path = "conditional_tests.rs"]
mod conditional_tests;

#[cfg(test)]
mod response_tests {
    use super::*;

    #[test]
    fn bulk_operation_location_does_not_depend_on_projected_metadata() {
        let body = serde_json::json!({"id": "resource"});
        let response = bulk_success(
            "POST".into(),
            Some("create".into()),
            "201",
            Some("/custom/Users/resource".into()),
            Some(body.clone()),
        );
        assert_eq!(response["location"], "/custom/Users/resource");
        assert_eq!(response["response"], body);
    }
}

#[cfg(test)]
mod backend_error_tests {
    use super::*;
    use qid_core::error::QidError;

    #[test]
    fn bulk_backend_errors_keep_status_and_redact_internal_details() {
        let cases = [
            (
                WriteError::Other(QidError::Storage {
                    message: "private database endpoint".to_string(),
                }),
                "503",
                "SCIM service temporarily unavailable",
            ),
            (
                WriteError::Other(QidError::Internal {
                    message: "private signing state".to_string(),
                }),
                "500",
                "SCIM request could not be completed",
            ),
        ];

        for (error, status, detail) in cases {
            let result = bulk_write_error(Some("PATCH"), Some("entry-1".to_string()), error);
            assert_eq!(result["status"], status);
            assert_eq!(result["bulkId"], "entry-1");
            assert_eq!(result["response"]["status"], status);
            assert_eq!(
                result["response"]["schemas"],
                serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
            );
            assert_eq!(result["response"]["detail"], detail);
            assert!(!result.to_string().contains("private"));
        }
    }

    #[test]
    fn bulk_protocol_errors_keep_their_detail_and_scim_type() {
        let result = bulk_write_error(Some("PATCH"), None, WriteError::NoTarget);
        assert_eq!(result["status"], "400");
        assert_eq!(
            result["response"]["detail"],
            "SCIM PATCH value path matched no records"
        );
        assert_eq!(result["response"]["scimType"], "noTarget");
    }
}
