use super::custom::Projection;
use super::list::{
    Pagination, SearchQuery, SearchRequest, SortQuery, validate_collection_query_keys,
};
use super::write::{self, Condition, WriteError, WriteResult};
use axum::{
    extract::{
        Extension, Path, Query, RawQuery, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use qid_core::{
    error::{QidError, QidResult},
    models::ScimGroup,
    state::SharedState,
    tenant::RealmId,
    web::JsonObject,
};
use qid_storage::{ScimMutation, ScimMutationResult, ScimUserSort, prelude::*};
use std::sync::Arc;

use crate::{ScimRequestContext, filter, scoped_realm};

use super::{
    CreateGroup, ListQuery, PatchOperation, PatchRequest, malformed_scim_query_response,
    require_patch_value, scim_query, string_value,
};

pub(crate) async fn list_groups<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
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
        return qid_http::error_response(error);
    }
    let projection = match Projection::from_query(raw.as_deref()) {
        Ok(projection) => projection,
        Err(error) => return qid_http::error_response(error),
    };
    groups(&state, context, query, sort, projection).await
}

pub(crate) async fn search_groups<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    context: Option<Extension<ScimRequestContext>>,
    query: Result<Query<SearchQuery>, QueryRejection>,
    JsonObject(body): JsonObject<SearchRequest>,
) -> Response {
    let Some(query) = scim_query(query) else {
        return malformed_scim_query_response();
    };
    let (query, sort, projection) = match body.into_list(query) {
        Ok(query) => query,
        Err(error) => return qid_http::error_response(error),
    };
    groups(&state, context, query, sort, projection).await
}

async fn groups<R: Repository>(
    state: &SharedState<R>,
    context: Option<Extension<ScimRequestContext>>,
    query: ListQuery,
    sort: SortQuery,
    projection: Projection,
) -> Response {
    metrics::counter!("qid_scim_operations_total", "operation" => "list_groups").increment(1);
    if sort.has_sort() {
        return qid_http::error_response(QidError::BadRequest {
            message: "sorting is not supported for Groups".into(),
        });
    }
    if let Err(error) = projection.validate_group_selection() {
        return qid_http::error_response(error);
    }
    let realm = scoped_realm(context.as_ref().map(|ext| &ext.0), query.realm.clone());
    let pagination = match Pagination::new(state, "Groups", &realm, &query, ScimUserSort::Id) {
        Ok(value) => value,
        Err(error) => return qid_http::error_response(error),
    };
    let (start, count) = (pagination.start, pagination.count);
    let realm_id = RealmId(realm);
    let (total, page) = if let Some(filter) = query.filter.as_deref() {
        let filter = match filter::parse_group_filter(filter) {
            Ok(qid_storage::ScimListFilter::False) => return pagination.response(0, Vec::new()),
            Ok(filter) => filter,
            Err(e) => return qid_http::error_response(e),
        };
        match state
            .repo
            .list_filtered_scim_groups(&realm_id, &filter, start, count)
            .await
        {
            Ok(result) => result,
            Err(e) => return qid_http::error_response(e),
        }
    } else {
        let total = match state.repo.count_scim_groups(&realm_id).await {
            Ok(total) => total,
            Err(e) => return qid_http::error_response(e),
        };
        let page = match state
            .repo
            .list_scim_groups_page(&realm_id, start, count)
            .await
        {
            Ok(groups) => groups,
            Err(e) => return qid_http::error_response(e),
        };
        (total, page)
    };
    let resources = page
        .into_iter()
        .map(|group| projection.project_group(crate::response::scim_group(group)))
        .collect();
    pagination.response(total, resources)
}

pub(crate) async fn create_group<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    context: Option<Extension<ScimRequestContext>>,
    JsonObject(raw): JsonObject<serde_json::Value>,
) -> impl IntoResponse {
    metrics::counter!("qid_scim_operations_total", "operation" => "create_group").increment(1);
    let mut req = parse_body!(raw, super::parse_create_group);
    req.realm = super::realm_opt(context.as_ref().map(|ext| &ext.0), req.realm);
    match create_group_record(&state, req).await {
        Ok(group) => crate::response::scim_group_response(StatusCode::CREATED, group),
        Err(e) => qid_http::error_response(e),
    }
}

pub(crate) async fn create_group_record<R: Repository>(
    state: &SharedState<R>,
    req: CreateGroup,
) -> QidResult<ScimGroup> {
    let group = build_group(ulid::Ulid::new().to_string(), req)?;
    state.repo.create_scim_group(&group).await?;
    Ok(group)
}

pub(super) fn build_group(id: String, mut req: CreateGroup) -> QidResult<ScimGroup> {
    super::complex::validate_group_complex(req.members.as_mut())?;
    Ok(ScimGroup {
        external_id: req.external_id,
        id,
        realm_id: req.realm.unwrap_or_else(super::default_realm),
        display_name: req.display_name,
        members_json: req.members.unwrap_or_else(|| serde_json::json!([])),
    })
}

pub(crate) async fn get_group<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    context: Option<Extension<ScimRequestContext>>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Response {
    let Some(id) = super::scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    metrics::counter!("qid_scim_operations_total", "operation" => "get_group").increment(1);
    let projection = match Projection::from_query(raw.as_deref()).and_then(|projection| {
        projection.validate_group_selection()?;
        Ok(projection)
    }) {
        Ok(projection) => projection,
        Err(error) => return qid_http::error_response(error),
    };
    match super::write::checked_resource(
        state.repo.get_scim_group(&id).await,
        context.as_ref().map(|ctx| ctx.realm_id.as_str()),
        None,
        "scim group",
        |value| &value.realm_id,
        crate::response::scim_group_version,
    ) {
        Ok(value) => {
            crate::response::scim_group_projected_response(StatusCode::OK, value, &projection)
        }
        Err(response) => *response,
    }
}

pub(crate) async fn replace_group<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    JsonObject(raw): JsonObject<serde_json::Value>,
) -> impl IntoResponse {
    let Some(id) = super::scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    metrics::counter!("qid_scim_operations_total", "operation" => "replace_group").increment(1);
    let mut req = parse_body!(raw, super::parse_create_group);
    let existing = match super::write::checked_resource(
        state.repo.get_scim_group(&id).await,
        context.as_ref().map(|ctx| ctx.realm_id.as_str()),
        Some(&headers),
        "scim group",
        |value| &value.realm_id,
        crate::response::scim_group_version,
    ) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    req.realm = super::realm_opt(context.as_ref().map(|ext| &ext.0), req.realm);
    let expected = match Condition::from_headers(existing.realm_id.clone(), &headers) {
        Ok(expected) => expected,
        Err(error) => return error.into_response(),
    };
    match replace_group_record(&state, &id, req, expected, Some(&existing.realm_id)).await {
        Ok(group) => crate::response::scim_group_response(StatusCode::OK, group),
        Err(e) => e.into_response(),
    }
}

fn replace_group_value(existing: ScimGroup, mut req: CreateGroup) -> QidResult<ScimGroup> {
    super::complex::validate_group_complex(req.members.as_mut())?;
    Ok(ScimGroup {
        external_id: req.external_id,
        id: existing.id.clone(),
        realm_id: req.realm.unwrap_or_else(super::default_realm),
        display_name: req.display_name,
        members_json: req.members.unwrap_or(existing.members_json),
    })
}

pub(crate) async fn replace_group_record<R: Repository>(
    state: &SharedState<R>,
    id: &str,
    req: CreateGroup,
    expected: Option<Condition>,
    realm: Option<&str>,
) -> WriteResult<ScimGroup> {
    write_group(state, id, expected, realm, move |current, conditional| {
        let mut req = req;
        if conditional {
            req.realm.get_or_insert(current.realm_id.clone());
        }
        Ok(ScimMutation::Replace(replace_group_value(
            current.clone(),
            req,
        )?))
    })
    .await
    .map(|result| result.resource)
}

pub(crate) async fn patch_group<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    JsonObject(raw): JsonObject<serde_json::Value>,
) -> impl IntoResponse {
    let Some(id) = super::scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    metrics::counter!("qid_scim_operations_total", "operation" => "patch_group").increment(1);
    let req = parse_body!(raw, |body| super::parse_patch(body, "patch request"));
    let group = match super::write::checked_resource(
        state.repo.get_scim_group(&id).await,
        context.as_ref().map(|ctx| ctx.realm_id.as_str()),
        Some(&headers),
        "scim group",
        |value| &value.realm_id,
        crate::response::scim_group_version,
    ) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let expected = match Condition::from_headers(group.realm_id.clone(), &headers) {
        Ok(expected) => expected,
        Err(error) => return error.into_response(),
    };
    match patch_group_record(&state, &id, req, expected, Some(&group.realm_id)).await {
        Ok(group) => crate::response::scim_group_response(StatusCode::OK, group),
        Err(e) => e.into_response(),
    }
}

pub(crate) async fn patch_group_record<R: Repository>(
    state: &SharedState<R>,
    id: &str,
    req: PatchRequest,
    expected: Option<Condition>,
    realm: Option<&str>,
) -> WriteResult<ScimGroup> {
    write_group(state, id, expected, realm, move |current, _| {
        let mut group = current.clone();
        for op in req.operations {
            apply_group_patch(&mut group, op)?;
        }
        Ok(write::patch_outcome(current, group))
    })
    .await
    .map(|result| result.resource)
}

fn apply_group_patch(group: &mut ScimGroup, op: PatchOperation) -> WriteResult<()> {
    let op_name = op.op.to_ascii_lowercase();
    let path = op.path.as_deref().unwrap_or_default();
    if op_name == "add" && path.contains(['[', ']']) {
        return Err(WriteError::InvalidPath(
            "SCIM PATCH add value paths are not supported for Groups",
        ));
    }
    require_patch_value(&op)?;
    let value = op.value.into_option();
    let attribute = super::patch_path::canonical(path, &["displayName", "externalId", "members"])
        .unwrap_or(path);
    match (op_name.as_str(), attribute) {
        ("add" | "replace", "displayName") => {
            group.display_name = string_value(value, "displayName")?
        }
        ("add" | "replace", "externalId") => {
            group.external_id = Some(string_value(value, "externalId")?);
        }
        ("remove", "externalId") => group.external_id = None,
        ("add", "members") => {
            let mut members = group.members_json.as_array().cloned().unwrap_or_default();
            match value {
                Some(serde_json::Value::Array(mut values)) => {
                    for value in &mut values {
                        super::complex::validate_member(value)?;
                    }
                    members.extend(values);
                }
                Some(mut value) => {
                    super::complex::validate_member(&mut value)?;
                    members.push(value);
                }
                None => {}
            }
            group.members_json = serde_json::Value::Array(members);
        }
        ("replace", "members") => {
            let mut value = value.unwrap_or(serde_json::json!([]));
            super::complex::validate_members(&mut value)?;
            group.members_json = value;
        }
        ("remove", "members") => group.members_json = serde_json::json!([]),
        ("replace", path) if path.contains('[') => {
            let selection =
                filter::parse_value_path(path, "members", &super::schemas::MEMBER_SUBATTRIBUTES)?;
            let matched = group
                .members_json
                .as_array()
                .is_some_and(|members| members.iter().any(|member| selection.matches(member)));
            if !matched {
                return Err(WriteError::NoTarget);
            }
            if selection
                .subattribute
                .is_some_and(|(name, _)| name.eq_ignore_ascii_case("value"))
            {
                return Err(WriteError::Mutability(
                    "SCIM Group member value is immutable",
                ));
            }
            return Err(super::unsupported_patch(&op.op, path).into());
        }
        ("remove", path) if path.contains('[') => {
            let selection =
                filter::parse_value_path(path, "members", &super::schemas::MEMBER_SUBATTRIBUTES)?;
            if selection.subattribute.is_some() {
                return Err(super::unsupported_patch(&op.op, path).into());
            }
            if let Some(members) = group.members_json.as_array_mut() {
                members.retain(|item| !selection.matches(item));
            }
        }
        _ => return Err(super::unsupported_patch(&op.op, path).into()),
    }
    Ok(())
}

pub(crate) async fn delete_group<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> impl IntoResponse {
    let Some(id) = super::scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    metrics::counter!("qid_scim_operations_total", "operation" => "delete_group").increment(1);
    let group = match super::write::checked_resource(
        state.repo.get_scim_group(&id).await,
        context.as_ref().map(|ctx| ctx.realm_id.as_str()),
        Some(&headers),
        "scim group",
        |value| &value.realm_id,
        crate::response::scim_group_version,
    ) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let expected = match Condition::from_headers(group.realm_id.clone(), &headers) {
        Ok(expected) => expected,
        Err(error) => return error.into_response(),
    };
    match delete_group_record(&state, &id, expected, Some(&group.realm_id)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => e.into_response(),
    }
}

pub(crate) async fn delete_group_record<R: Repository>(
    state: &SharedState<R>,
    id: &str,
    expected: Option<Condition>,
    realm: Option<&str>,
) -> WriteResult<()> {
    if let Some(condition) = expected {
        state
            .repo
            .mutate_scim_group(
                id,
                Box::new(move |current| {
                    Ok(if condition.matches_group(current) {
                        ScimMutation::Delete
                    } else {
                        ScimMutation::Reject
                    })
                }),
            )
            .await?
            .ok_or(WriteError::PreconditionFailed)?;
    } else {
        state.repo.delete_scim_group(id, realm).await?;
    }
    Ok(())
}

/// Transform the locked row, retaining the realm pinned by request validation.
async fn write_group<R: Repository>(
    state: &SharedState<R>,
    id: &str,
    expected: Option<Condition>,
    realm: Option<&str>,
    transform: impl FnOnce(&ScimGroup, bool) -> WriteResult<ScimMutation<ScimGroup>> + Send,
) -> WriteResult<ScimMutationResult<ScimGroup>> {
    let conditional = expected.is_some();
    let mut rejected = None;
    let rejection = &mut rejected;
    let result = state
        .repo
        .mutate_scim_group(
            id,
            Box::new(move |current| {
                if expected.as_ref().is_some_and(|c| !c.matches_group(current))
                    || (!conditional && realm.is_some_and(|r| r != current.realm_id))
                {
                    return Ok(ScimMutation::Reject);
                }
                write::mutation_or_reject(transform(current, conditional), rejection)
            }),
        )
        .await?;
    write::resolve_mutation(result, rejected, conditional, "scim group")
}
