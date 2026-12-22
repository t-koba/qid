use super::custom::{self, Projection};
use super::list::{
    Pagination, SearchQuery, SearchRequest, SortQuery, validate_collection_query_keys,
};
use super::write::{self, Condition, WriteError, WriteResult};
use super::{enterprise, patch_path};
use axum::{
    extract::{
        Extension, OriginalUri, Path, Query, RawQuery, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode, header::IF_NONE_MATCH},
    response::{IntoResponse, Response},
};
use qid_core::{
    error::{QidError, QidResult},
    event::{Event, EventBus, EventKind, GLOBAL_EVENT_BUS},
    models::ScimUser,
    state::SharedState,
    tenant::RealmId,
};
use qid_storage::{ScimMutation, ScimMutationResult, prelude::*};
use serde_json::Value;
use std::{collections::BTreeSet, sync::Arc};

use crate::{
    ENTERPRISE_USER_SCHEMA, ScimRequestContext, filter,
    response::{self, parent_path, resource_location},
    scoped_realm,
};

use super::{
    CreateUser, ListQuery, PatchOperation, PatchRequest, ScimJson, bool_value,
    malformed_scim_query_response, reject_unsupported_user_extensions, require_patch_value,
    scim_query, string_value, unsupported_schema_error,
};

pub(crate) async fn list_users<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    query: Result<Query<ListQuery>, QueryRejection>,
    sort: Result<Query<SortQuery>, QueryRejection>,
    RawQuery(raw): RawQuery,
) -> Response {
    let Some(query) = scim_query(query) else {
        return malformed_scim_query_response();
    };
    let Some(sort) = scim_query(sort) else {
        return malformed_scim_query_response();
    };
    if let Err(error) = validate_collection_query_keys(raw.as_deref()) {
        return super::scim_validation_error(error);
    }
    let projection = match Projection::from_query(raw.as_deref()) {
        Ok(projection) => projection,
        Err(error) => return super::scim_validation_error(error),
    };
    users(&state, uri.path(), context, query, sort, projection).await
}

pub(crate) async fn search_users<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    query: Result<Query<SearchQuery>, QueryRejection>,
    ScimJson(body): ScimJson<SearchRequest>,
) -> Response {
    let Some(query) = scim_query(query) else {
        return malformed_scim_query_response();
    };
    let (query, sort, projection) = match body.into_list(query) {
        Ok(query) => query,
        Err(error) => return super::scim_validation_error(error),
    };
    users(
        &state,
        parent_path(uri.path()),
        context,
        query,
        sort,
        projection,
    )
    .await
}

async fn users<R: Repository>(
    state: &SharedState<R>,
    collection: &str,
    context: Option<Extension<ScimRequestContext>>,
    query: ListQuery,
    sort: SortQuery,
    projection: Projection,
) -> Response {
    metrics::counter!("qid_scim_operations_total", "operation" => "list_users").increment(1);
    let sort = match sort.user_sort() {
        Ok(sort) => sort,
        Err(error) => return super::scim_validation_error(error),
    };
    let realm = scoped_realm(context.as_ref().map(|ext| &ext.0), query.realm.clone());
    let realm_id = RealmId(realm.clone());
    let protocol = custom::protocol(state, &realm_id.0);
    let schemas = protocol.map_or(&[][..], |scim| scim.custom_schemas.as_slice());
    if let Err(error) = projection.validate_selection(schemas) {
        return super::scim_validation_error(error);
    }
    let pagination = match Pagination::new(state, "Users", &realm, &query, sort.scope) {
        Ok(value) => value,
        Err(error) => return super::list::pagination_error(error),
    };
    let filter = match query
        .filter
        .as_deref()
        .map(|filter| filter::parse_user_filter(filter, schemas))
        .transpose()
    {
        Ok(Some(qid_storage::ScimListFilter::False)) => return pagination.response(0, Vec::new()),
        Ok(filter) => filter,
        Err(error) => return super::filter_error(error),
    };
    let (total, page) = match state
        .repo
        .query_scim_users(
            &realm_id,
            filter.as_ref(),
            sort.order,
            pagination.start,
            pagination.count,
        )
        .await
    {
        Ok(result) => result,
        Err(error) => return super::scim_backend_error(error),
    };
    let resources = page
        .into_iter()
        .map(|user| {
            let location = resource_location(collection, &user.id);
            response::scim_user(user, protocol, &projection, &location).1
        })
        .collect();
    pagination.response(total, resources)
}

pub(crate) fn scim_cursor_secret<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
) -> QidResult<String> {
    let realm = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .ok_or_else(|| QidError::BadRequest {
            message: "SCIM realm is not configured".to_string(),
        })?;
    realm
        .protocols
        .scim
        .cursor_secret
        .clone()
        .ok_or_else(|| QidError::Config {
            message: "SCIM cursor_secret is not configured".to_string(),
        })
}

pub(crate) async fn create_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    ScimJson(raw): ScimJson<serde_json::Value>,
) -> impl IntoResponse {
    metrics::counter!("qid_scim_operations_total", "operation" => "create_user").increment(1);
    let mut req = parse_body!(raw, super::parse_create_user);
    req.realm = super::realm_opt(context.as_ref().map(|ext| &ext.0), req.realm);
    let projection = match Projection::user_write(
        uri.query(),
        custom::configured(&state, req.realm.get_or_insert_with(super::default_realm)),
        || Projection::for_write(&req.custom),
    ) {
        Ok(projection) => projection,
        Err(error) => return super::scim_validation_error(error),
    };
    match create_user_record(&state, req).await {
        Ok(user) => {
            let location = resource_location(uri.path(), &user.id);
            user_response(&state, StatusCode::CREATED, user, &projection, &location)
        }
        Err(e) => super::scim_create_error(e, "User"),
    }
}

pub(crate) async fn create_user_record<R: Repository>(
    state: &SharedState<R>,
    req: CreateUser,
) -> QidResult<ScimUser> {
    let user = build_user(state, ulid::Ulid::new().to_string(), req)?;
    state.repo.create_scim_user(&user).await?;
    publish_user_write(&user, "created");
    Ok(user)
}

pub(super) fn build_user<R: Repository>(
    state: &SharedState<R>,
    id: String,
    mut req: CreateUser,
) -> QidResult<ScimUser> {
    super::complex::validate_user_complex(req.name.as_mut(), req.emails.as_mut())?;
    let mut enterprise_json = enterprise::prepare_write(req.enterprise, None)?;
    // The authoritative timestamp is server-owned: strip any client-supplied
    // marker so storage never persists a forged value. SCIM create never
    // stamps a deprovision.
    crate::response::strip_stored_enterprise_marker(&mut enterprise_json);
    let realm_id = req.realm.unwrap_or_else(super::default_realm);
    let mut custom_attributes = Default::default();
    req.custom
        .write(custom::configured(state, &realm_id), &mut custom_attributes)?;
    let mut emails_json = req.emails.unwrap_or_else(|| serde_json::json!([]));
    normalize_duplicate_email_primary(&mut emails_json);
    Ok(ScimUser {
        id,
        realm_id,
        external_id: req.external_id,
        user_name: req.user_name,
        name_json: req.name.unwrap_or_else(|| serde_json::json!({})),
        emails_json,
        enterprise_json,
        custom_attributes,
        // Server-owned: SCIM clients can neither set nor clear ownership.
        directory_provider_id: None,
        deprovisioned_at: None,
        active: req.active.unwrap_or(true),
    })
}

pub(crate) async fn get_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Response {
    let Some(id) = super::scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    let location = resource_location(parent_path(uri.path()), &id);
    let projection = match Projection::from_query(raw.as_deref()) {
        Ok(projection) => projection,
        Err(error) => return super::scim_validation_error(error),
    };
    metrics::counter!("qid_scim_operations_total", "operation" => "get_user").increment(1);
    match super::write::checked_resource(
        state.repo.get_scim_user(&id).await,
        context.as_ref().map(|ctx| ctx.realm_id.as_str()),
        None,
        |value| &value.realm_id,
        |user| user_version(&state, user, &location),
    ) {
        Ok(value) => {
            if let Err(error) =
                projection.validate_selection(custom::configured(&state, &value.realm_id))
            {
                return super::scim_validation_error(error);
            }
            if headers.contains_key(IF_NONE_MATCH) {
                let version = user_version(&state, &value, &location);
                match crate::response::check_if_none_match(&headers, &version) {
                    Ok(true) => return crate::response::not_modified_response(&version, &location),
                    Ok(false) => {}
                    Err(detail) => {
                        return crate::response::scim_error(StatusCode::BAD_REQUEST, detail);
                    }
                }
            }
            user_response(&state, StatusCode::OK, value, &projection, &location)
        }
        Err(response) => *response,
    }
}

pub(crate) async fn replace_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    ScimJson(raw): ScimJson<serde_json::Value>,
) -> impl IntoResponse {
    let Some(id) = super::scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    let location = resource_location(parent_path(uri.path()), &id);
    metrics::counter!("qid_scim_operations_total", "operation" => "replace_user").increment(1);
    let existing = match super::write::checked_resource(
        state.repo.get_scim_user(&id).await,
        context.as_ref().map(|ctx| ctx.realm_id.as_str()),
        Some(&headers),
        |value| &value.realm_id,
        |user| user_version(&state, user, &location),
    ) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let mut req = parse_body!(raw, super::parse_create_user);
    req.realm = super::realm_opt(context.as_ref().map(|ext| &ext.0), req.realm);
    let expected = match Condition::from_headers(existing.realm_id.clone(), &headers, &location) {
        Ok(expected) => expected,
        Err(error) => return error.into_response(),
    };
    let projection = match Projection::user_write(
        uri.query(),
        custom::configured(&state, &existing.realm_id),
        || Projection::for_write(&req.custom),
    ) {
        Ok(projection) => projection,
        Err(error) => return super::scim_validation_error(error),
    };
    match replace_user_record(&state, &id, req, expected, Some(&existing.realm_id)).await {
        Ok(user) => user_response(&state, StatusCode::OK, user, &projection, &location),
        Err(e) => e.into_response(),
    }
}

fn replace_user_value<R: Repository>(
    state: &SharedState<R>,
    existing: ScimUser,
    mut req: CreateUser,
) -> QidResult<ScimUser> {
    // PUT preserves provider-owned raw-DN externalId; only identical round-trips are allowed.
    if existing.directory_provider_id.is_some()
        && let Some(supplied) = req.external_id.as_deref()
        && existing.external_id.as_deref() != Some(supplied)
    {
        return Err(owned_external_id_conflict("changed"));
    }
    let external_id = if existing.directory_provider_id.is_some() {
        existing.external_id.clone()
    } else {
        req.external_id.or(existing.external_id)
    };
    super::complex::validate_user_complex(req.name.as_mut(), req.emails.as_mut())?;
    let mut emails_json = req.emails.unwrap_or(existing.emails_json);
    normalize_duplicate_email_primary(&mut emails_json);
    let mut enterprise_json =
        enterprise::prepare_write(req.enterprise, Some(existing.enterprise_json))?;
    // Preserve the authoritative lifecycle timestamp, stripping any client-supplied marker.
    crate::response::strip_stored_enterprise_marker(&mut enterprise_json);
    let mut custom_attributes = existing.custom_attributes;
    req.custom.write(
        custom::configured(state, &existing.realm_id),
        &mut custom_attributes,
    )?;
    Ok(ScimUser {
        id: existing.id.clone(),
        realm_id: req.realm.unwrap_or_else(super::default_realm),
        external_id,
        user_name: req.user_name,
        name_json: req.name.unwrap_or(existing.name_json),
        emails_json,
        enterprise_json,
        custom_attributes,
        // PUT cannot forge or clear directory ownership.
        directory_provider_id: existing.directory_provider_id,
        deprovisioned_at: existing.deprovisioned_at,
        active: req.active.unwrap_or(existing.active),
    })
}

pub(crate) async fn replace_user_record<R: Repository>(
    state: &SharedState<R>,
    id: &str,
    req: CreateUser,
    expected: Option<Condition>,
    realm: Option<&str>,
) -> WriteResult<ScimUser> {
    let result = write_user(state, id, expected, realm, move |current, conditional| {
        let mut req = req;
        if conditional {
            req.realm.get_or_insert(current.realm_id.clone());
        }
        Ok(ScimMutation::Replace(replace_user_value(
            state,
            current.clone(),
            req,
        )?))
    })
    .await?;
    publish_user_write(&result.resource, "replaced");
    Ok(result.resource)
}

pub(crate) async fn patch_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    ScimJson(raw): ScimJson<serde_json::Value>,
) -> impl IntoResponse {
    let Some(id) = super::scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    let location = resource_location(parent_path(uri.path()), &id);
    metrics::counter!("qid_scim_operations_total", "operation" => "patch_user").increment(1);
    let req = parse_body!(raw, super::parse_user_patch);
    let user = match super::write::checked_resource(
        state.repo.get_scim_user(&id).await,
        context.as_ref().map(|ctx| ctx.realm_id.as_str()),
        Some(&headers),
        |value| &value.realm_id,
        |user| user_version(&state, user, &location),
    ) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let expected = match Condition::from_headers(user.realm_id.clone(), &headers, &location) {
        Ok(expected) => expected,
        Err(error) => return error.into_response(),
    };
    let projection = match Projection::user_write(
        uri.query(),
        custom::configured(&state, &user.realm_id),
        || Projection::for_patch(&req),
    ) {
        Ok(projection) => projection,
        Err(error) => return super::scim_validation_error(error),
    };
    match patch_user_record(&state, &id, req, expected, Some(&user.realm_id)).await {
        Ok(user) => user_response(&state, StatusCode::OK, user, &projection, &location),
        Err(e) => e.into_response(),
    }
}

pub(crate) async fn patch_user_record<R: Repository>(
    state: &SharedState<R>,
    id: &str,
    req: PatchRequest,
    expected: Option<Condition>,
    realm: Option<&str>,
) -> WriteResult<ScimUser> {
    // PATCH preserves stored directory ownership; enterprise edits stay informational.
    let result = write_user(state, id, expected, realm, move |current, _| {
        let mut user = current.clone();
        enterprise::normalize_stored(&mut user.enterprise_json);
        let trusted_deprovisioned_at = user.deprovisioned_at;
        let schemas = custom::configured(state, &user.realm_id);
        let mut written = BTreeSet::new();
        for op in req.operations {
            apply_user_patch(&mut user, op, schemas, &mut written)?;
        }
        custom::finish_write(schemas, &mut user.custom_attributes, &written)?;
        // SCIM PATCH keeps the authoritative timestamp while applying other attributes.
        user.deprovisioned_at = trusted_deprovisioned_at;
        crate::response::strip_stored_enterprise_marker(&mut user.enterprise_json);
        Ok(write::patch_outcome(current, user))
    })
    .await?;
    if result.changed {
        publish_user_write(&result.resource, "patched");
    }
    Ok(result.resource)
}

/// 409 when SCIM mutates the provider-owned raw-DN `external_id`; directory sync owns it.
fn owned_external_id_conflict(action: &str) -> QidError {
    QidError::Conflict {
        message: format!("externalId is managed by directory sync and cannot be {action} via SCIM"),
    }
}

pub(crate) async fn delete_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> impl IntoResponse {
    let Some(id) = super::scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    let location = resource_location(parent_path(uri.path()), &id);
    let hard = match super::parse_hard_delete_query(raw.as_deref()) {
        Ok(value) => value,
        Err(error) => return super::scim_validation_error(error),
    };
    metrics::counter!("qid_scim_operations_total", "operation" => "delete_user").increment(1);
    let user = match super::write::checked_resource(
        state.repo.get_scim_user(&id).await,
        context.as_ref().map(|ctx| ctx.realm_id.as_str()),
        Some(&headers),
        |value| &value.realm_id,
        |user| user_version(&state, user, &location),
    ) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let expected = match Condition::from_headers(user.realm_id.clone(), &headers, &location) {
        Ok(expected) => expected,
        Err(error) => return error.into_response(),
    };
    match delete_user_record(&state, &id, hard, expected, Some(&user.realm_id)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => e.into_response(),
    }
}

pub(crate) async fn delete_user_record<R: Repository>(
    state: &SharedState<R>,
    id: &str,
    hard_delete: bool,
    expected: Option<Condition>,
    realm: Option<&str>,
) -> WriteResult<()> {
    let realm_id = if let Some(condition) = expected {
        let user = state
            .repo
            .mutate_scim_user(
                id,
                Box::new(move |current| {
                    if !condition
                        .matches_user(current, |location| user_version(state, current, location))
                    {
                        return Ok(ScimMutation::Reject);
                    }
                    Ok(if hard_delete {
                        ScimMutation::Delete
                    } else {
                        let mut user = current.clone();
                        user.active = false;
                        ScimMutation::Replace(user)
                    })
                }),
            )
            .await?
            .ok_or(WriteError::PreconditionFailed)?;
        Some(user.resource.realm_id)
    } else if hard_delete {
        let user = state.repo.delete_scim_user(id, realm).await?;
        user.map(|u| u.realm_id)
    } else {
        let user = write_user(state, id, None, realm, |current, _| {
            let mut user = current.clone();
            user.active = false;
            Ok(ScimMutation::Replace(user))
        })
        .await?;
        Some(user.resource.realm_id)
    };
    GLOBAL_EVENT_BUS.publish(Event {
        kind: EventKind::ScimProvisioned,
        realm_id,
        tenant_id: None,
        payload: serde_json::json!({
            "scim_user_id": id,
            "operation": if hard_delete { "hard_deleted" } else { "soft_deleted" },
        }),
        timestamp: qid_core::util::now_seconds(),
    });
    Ok(())
}

/// Transform the locked row, retaining the realm pinned by request validation.
async fn write_user<R: Repository>(
    state: &SharedState<R>,
    id: &str,
    expected: Option<Condition>,
    realm: Option<&str>,
    transform: impl FnOnce(&ScimUser, bool) -> WriteResult<ScimMutation<ScimUser>> + Send,
) -> WriteResult<ScimMutationResult<ScimUser>> {
    let conditional = expected.is_some();
    let mut rejected = None;
    let rejection = &mut rejected;
    let result = state
        .repo
        .mutate_scim_user(
            id,
            Box::new(move |current| {
                if expected.as_ref().is_some_and(|c| {
                    !c.matches_user(current, |location| user_version(state, current, location))
                }) || (!conditional && realm.is_some_and(|r| r != current.realm_id))
                {
                    return Ok(ScimMutation::Reject);
                }
                write::mutation_or_reject(transform(current, conditional), rejection)
            }),
        )
        .await?;
    write::resolve_mutation(result, rejected, conditional, "scim user")
}

pub(super) fn user_version<R: Repository>(
    state: &SharedState<R>,
    user: &ScimUser,
    location: &str,
) -> String {
    response::scim_user_version(user, custom::protocol(state, &user.realm_id), location)
}

fn user_response<R: Repository>(
    state: &SharedState<R>,
    status: StatusCode,
    user: ScimUser,
    projection: &Projection,
    location: &str,
) -> axum::response::Response {
    let protocol = custom::protocol(state, &user.realm_id);
    let (etag, value) = response::scim_user(user, protocol, projection, location);
    response::resource_response(status, location, etag, value)
}

pub(super) fn publish_user_write(user: &ScimUser, operation: &str) {
    GLOBAL_EVENT_BUS.publish(Event {
        kind: EventKind::ScimProvisioned,
        realm_id: Some(user.realm_id.clone()),
        tenant_id: None,
        payload: serde_json::json!({
            "scim_user_id": user.id,
            "user_name": user.user_name,
            "operation": operation,
        }),
        timestamp: qid_core::util::now_seconds(),
    });
}

mod patch;
use patch::*;
