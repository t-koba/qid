use super::custom::Projection;
use super::list::{
    Pagination, SearchQuery, SearchRequest, SortQuery, validate_collection_query_keys,
};
use super::write::{self, Condition, WriteError, WriteResult};
use axum::{
    extract::{
        Extension, OriginalUri, Path, Query, RawQuery, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode, header::IF_NONE_MATCH},
    response::{IntoResponse, Response},
};
use qid_core::{error::QidResult, models::ScimGroup, state::SharedState, tenant::RealmId};
use qid_storage::{ScimMutation, ScimMutationResult, prelude::*};
use std::sync::Arc;

use crate::{
    ScimRequestContext, filter,
    response::{self, parent_path, resource_location},
    scoped_realm,
};

use super::{
    CreateGroup, ListQuery, PatchOperation, PatchRequest, ScimJson, malformed_scim_query_response,
    require_patch_value, scim_query, string_value,
};

pub(crate) async fn list_groups<R: Repository>(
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
    groups(&state, uri.path(), context, query, sort, projection).await
}

pub(crate) async fn search_groups<R: Repository>(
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
    groups(
        &state,
        parent_path(uri.path()),
        context,
        query,
        sort,
        projection,
    )
    .await
}

async fn groups<R: Repository>(
    state: &SharedState<R>,
    collection: &str,
    context: Option<Extension<ScimRequestContext>>,
    query: ListQuery,
    sort: SortQuery,
    projection: Projection,
) -> Response {
    metrics::counter!("qid_scim_operations_total", "operation" => "list_groups").increment(1);
    let sort = match sort.group_sort() {
        Ok(sort) => sort,
        Err(error) => return super::scim_validation_error(error),
    };
    if let Err(error) = projection.validate_group_selection() {
        return super::scim_validation_error(error);
    }
    let realm = scoped_realm(context.as_ref().map(|ext| &ext.0), query.realm.clone());
    let pagination = match Pagination::new(state, "Groups", &realm, &query, sort.scope) {
        Ok(value) => value,
        Err(error) => return super::list::pagination_error(error),
    };
    let filter = match query
        .filter
        .as_deref()
        .map(filter::parse_group_filter)
        .transpose()
    {
        Ok(Some(qid_storage::ScimListFilter::False)) => return pagination.response(0, Vec::new()),
        Ok(filter) => filter,
        Err(error) => return super::filter_error(error),
    };
    let (total, page) = match state
        .repo
        .query_scim_groups(
            &RealmId(realm),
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
        .map(|group| {
            let location = resource_location(collection, &group.id);
            projection.project_group(response::scim_group(group, &location).1)
        })
        .collect();
    pagination.response(total, resources)
}

pub(crate) async fn create_group<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    ScimJson(raw): ScimJson<serde_json::Value>,
) -> impl IntoResponse {
    metrics::counter!("qid_scim_operations_total", "operation" => "create_group").increment(1);
    let projection = match Projection::group_item(uri.query()) {
        Ok(projection) => projection,
        Err(error) => return super::scim_validation_error(error),
    };
    let mut req = parse_body!(raw, super::parse_create_group);
    req.realm = super::realm_opt(context.as_ref().map(|ext| &ext.0), req.realm);
    match create_group_record(&state, req).await {
        Ok(group) => {
            let location = resource_location(uri.path(), &group.id);
            response::scim_group_response(StatusCode::CREATED, group, &location, &projection)
        }
        Err(e) => super::scim_create_error(e, "Group"),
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
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Some(id) = super::scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    let location = resource_location(parent_path(uri.path()), &id);
    metrics::counter!("qid_scim_operations_total", "operation" => "get_group").increment(1);
    let projection = match Projection::group_item(uri.query()) {
        Ok(projection) => projection,
        Err(error) => return super::scim_validation_error(error),
    };
    match super::write::checked_resource(
        state.repo.get_scim_group(&id).await,
        context.as_ref().map(|ctx| ctx.realm_id.as_str()),
        None,
        |value| &value.realm_id,
        |group| response::scim_group_version(group, &location),
    ) {
        Ok(value) => {
            if headers.contains_key(IF_NONE_MATCH) {
                let version = response::scim_group_version(&value, &location);
                match crate::response::check_if_none_match(&headers, &version) {
                    Ok(true) => return crate::response::not_modified_response(&version, &location),
                    Ok(false) => {}
                    Err(detail) => {
                        return crate::response::scim_error(StatusCode::BAD_REQUEST, detail);
                    }
                }
            }
            response::scim_group_response(StatusCode::OK, value, &location, &projection)
        }
        Err(response) => *response,
    }
}

pub(crate) async fn replace_group<R: Repository>(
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
    metrics::counter!("qid_scim_operations_total", "operation" => "replace_group").increment(1);
    let projection = match Projection::group_item(uri.query()) {
        Ok(projection) => projection,
        Err(error) => return super::scim_validation_error(error),
    };
    let mut req = parse_body!(raw, super::parse_create_group);
    let existing = match super::write::checked_resource(
        state.repo.get_scim_group(&id).await,
        context.as_ref().map(|ctx| ctx.realm_id.as_str()),
        Some(&headers),
        |value| &value.realm_id,
        |group| response::scim_group_version(group, &location),
    ) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    req.realm = super::realm_opt(context.as_ref().map(|ext| &ext.0), req.realm);
    let expected = match Condition::from_headers(existing.realm_id.clone(), &headers, &location) {
        Ok(expected) => expected,
        Err(error) => return error.into_response(),
    };
    match replace_group_record(&state, &id, req, expected, Some(&existing.realm_id)).await {
        Ok(group) => response::scim_group_response(StatusCode::OK, group, &location, &projection),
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
    metrics::counter!("qid_scim_operations_total", "operation" => "patch_group").increment(1);
    let projection = match Projection::group_item(uri.query()) {
        Ok(projection) => projection,
        Err(error) => return super::scim_validation_error(error),
    };
    let req = parse_body!(raw, |body| super::parse_patch(body, "patch request"));
    let group = match super::write::checked_resource(
        state.repo.get_scim_group(&id).await,
        context.as_ref().map(|ctx| ctx.realm_id.as_str()),
        Some(&headers),
        |value| &value.realm_id,
        |group| response::scim_group_version(group, &location),
    ) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let expected = match Condition::from_headers(group.realm_id.clone(), &headers, &location) {
        Ok(expected) => expected,
        Err(error) => return error.into_response(),
    };
    match patch_group_record(&state, &id, req, expected, Some(&group.realm_id)).await {
        Ok(group) => response::scim_group_response(StatusCode::OK, group, &location, &projection),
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

const IMMUTABLE_MEMBER_VALUE: &str = "SCIM Group member value is immutable";

fn apply_group_patch(group: &mut ScimGroup, mut op: PatchOperation) -> WriteResult<()> {
    if let Some(path) = op
        .path
        .as_deref()
        .and_then(|path| {
            super::patch_path::qualified_core_attribute(
                path,
                super::schemas::CORE_GROUP_SCHEMA,
                &["displayName", "externalId", "members"],
            )
        })
        .map(str::to_owned)
    {
        op.path = Some(path);
    }
    let op_name = op.op.to_ascii_lowercase();
    let path = op.path.as_deref().unwrap_or_default();
    if matches!(op_name.as_str(), "add" | "replace") && path.contains(['[', ']']) {
        return patch_member_type(group, op, op_name == "add");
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
        ("remove", path) if path.contains(['[', ']']) => remove_member_selection(group, path)?,
        _ => return Err(super::unsupported_patch(&op.op, path).into()),
    }
    Ok(())
}

fn remove_member_selection(group: &mut ScimGroup, path: &str) -> WriteResult<()> {
    let invalid_path = || WriteError::InvalidPath("unsupported SCIM Group PATCH remove value path");
    let selection =
        filter::parse_value_path(path, "members", &super::schemas::MEMBER_SUBATTRIBUTES)
            .map_err(|_| invalid_path())?;
    let Some(members) = group.members_json.as_array_mut() else {
        return Ok(());
    };
    match selection.subattribute {
        None => members.retain(|member| !selection.matches(member)),
        Some(("type", _)) => {
            for member in members
                .iter_mut()
                .filter(|member| selection.matches(member))
            {
                if let Some(record) = member.as_object_mut() {
                    record.remove("type");
                }
            }
        }
        Some(("value", _)) => {
            if members.iter().any(|member| selection.matches(member)) {
                return Err(WriteError::Mutability(IMMUTABLE_MEMBER_VALUE));
            }
        }
        _ => return Err(invalid_path()),
    }
    Ok(())
}

fn patch_member_type(group: &mut ScimGroup, op: PatchOperation, add: bool) -> WriteResult<()> {
    let invalid_path = |add_detail| {
        WriteError::InvalidPath(if add {
            add_detail
        } else {
            "SCIM Group PATCH replace value path must select by member value and name members.type"
        })
    };
    let selection = filter::parse_value_path(
        op.path.as_deref().unwrap_or_default(),
        "members",
        &super::schemas::MEMBER_SUBATTRIBUTES,
    )
    .map_err(|_| invalid_path("unsupported SCIM Group PATCH add value path"))?;
    if selection.selector_attribute() != "value" {
        return Err(invalid_path(
            "SCIM Group PATCH add value path must select by member value",
        ));
    }
    let replace_value = match selection.subattribute {
        Some(("type", _)) => {
            require_patch_value(&op).map_err(WriteError::InvalidValue)?;
            false
        }
        Some(("value", _)) if add => {
            return Err(WriteError::Mutability(IMMUTABLE_MEMBER_VALUE));
        }
        Some(("value", _)) => {
            require_patch_value(&op)?;
            true
        }
        _ => {
            return Err(invalid_path(
                "SCIM Group PATCH add value path must name members.type",
            ));
        }
    };

    let members = group
        .members_json
        .as_array_mut()
        .ok_or(WriteError::NoTarget)?;
    let mut matched = members
        .iter_mut()
        .filter(|member| selection.matches(member));
    let first = matched.next().ok_or(WriteError::NoTarget)?;
    // Preserve replace's noTarget precedence for the immutable subattribute.
    if replace_value {
        return Err(WriteError::Mutability(IMMUTABLE_MEMBER_VALUE));
    }
    if add && matched.next().is_some() {
        return Err(WriteError::InvalidPath(
            "SCIM Group PATCH add value path matched more than one member",
        ));
    }
    let mut value = op.value.into_option().unwrap_or_default();
    super::complex::validate_member_type(&mut value).map_err(WriteError::InvalidValue)?;
    for member in matched {
        member["type"] = value.clone();
    }
    first["type"] = value;
    Ok(())
}

pub(crate) async fn delete_group<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> impl IntoResponse {
    let Some(id) = super::scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    let location = resource_location(parent_path(uri.path()), &id);
    metrics::counter!("qid_scim_operations_total", "operation" => "delete_group").increment(1);
    let group = match super::write::checked_resource(
        state.repo.get_scim_group(&id).await,
        context.as_ref().map(|ctx| ctx.realm_id.as_str()),
        Some(&headers),
        |value| &value.realm_id,
        |group| response::scim_group_version(group, &location),
    ) {
        Ok(value) => value,
        Err(response) => return *response,
    };
    let expected = match Condition::from_headers(group.realm_id.clone(), &headers, &location) {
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
