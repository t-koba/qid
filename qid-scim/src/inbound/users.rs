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

fn apply_user_patch<'a>(
    user: &mut ScimUser,
    mut op: PatchOperation,
    schemas: &'a custom::Schemas,
    written: &mut BTreeSet<&'a str>,
) -> WriteResult<()> {
    if let Some(path) = op
        .path
        .as_deref()
        .and_then(|path| {
            patch_path::qualified_core_attribute(
                path,
                super::CORE_USER_SCHEMA,
                &["userName", "externalId", "active", "name", "emails"],
            )
        })
        .map(str::to_owned)
    {
        op.path = Some(path);
    }
    let op_name = op.op.to_ascii_lowercase();
    let path = op.path.as_deref().unwrap_or_default();
    let filtered_add = op_name == "add" && path.contains(['[', ']']);
    // Validate a filtered-add target before its value so unsupported paths keep
    // the SCIM invalidPath response even when the request omits value.
    let add_selection = if filtered_add {
        let selection =
            filter::parse_value_path(path, "emails", &super::schemas::EMAIL_SUBATTRIBUTES)
                .map_err(|_| WriteError::InvalidPath("unsupported SCIM PATCH add value path"))?;
        if selection.subattribute.is_none() {
            return Err(WriteError::InvalidPath(
                "SCIM PATCH add value path must name an email subattribute",
            ));
        }
        Some(selection)
    } else {
        None
    };
    require_patch_value(&op).map_err(|err| {
        if filtered_add {
            WriteError::InvalidValue(err)
        } else {
            err.into()
        }
    })?;
    let mut value = op.value.into_option();
    if path.is_empty() && matches!(op_name.as_str(), "add" | "replace") {
        let Some(serde_json::Value::Object(mut object)) = value else {
            return Err(QidError::BadRequest {
                message: "pathless SCIM PATCH value must be an object".into(),
            }
            .into());
        };
        custom::patch_object(
            schemas,
            &mut user.custom_attributes,
            written,
            &op_name,
            &mut object,
        )?;
        for (attribute, value) in object {
            apply_user_attribute(user, &op_name, &attribute, Some(value), false)?;
        }
        return Ok(());
    }
    if !filtered_add
        && custom::patch(
            schemas,
            &mut user.custom_attributes,
            written,
            &op_name,
            path,
            &mut value,
        )?
    {
        return Ok(());
    }
    if filtered_add || path.contains('[') {
        return patch_email_selection(&mut user.emails_json, &op_name, path, add_selection, value);
    }
    apply_user_attribute(user, &op_name, path, value, true)
}

fn apply_user_attribute(
    user: &mut ScimUser,
    op_name: &str,
    path: &str,
    mut value: Option<serde_json::Value>,
    explicit_path: bool,
) -> WriteResult<()> {
    if explicit_path && let Some((key, ty)) = patch_path::name_subattribute(path) {
        let value = match (op_name, value) {
            ("add" | "replace", Some(value)) => {
                super::complex::validate_subattribute(ty, &value, "name", key)?;
                Some(value)
            }
            ("remove", _) => None,
            _ => return Err(super::unsupported_patch(op_name, path).into()),
        };
        if let Some(name) = user.name_json.as_object_mut() {
            name.retain(|stored, _| !stored.eq_ignore_ascii_case(key));
            if let Some(value) = value {
                name.insert(key.to_owned(), value);
            }
        } else if value.is_some() {
            return Err(QidError::BadRequest {
                message: "name must be an object".into(),
            }
            .into());
        }
        return Ok(());
    }
    let attribute = if explicit_path {
        if patch_path::enterprise_container(path) {
            ENTERPRISE_USER_SCHEMA
        } else {
            patch_path::canonical(
                path,
                &["userName", "externalId", "active", "name", "emails"],
            )
            .unwrap_or(path)
        }
    } else {
        path
    };
    // Canonicalize the advertised complex containers before storing them.
    match (attribute, value.as_mut()) {
        ("name", Some(value)) => super::complex::validate_name(value)?,
        ("emails", Some(value)) => super::complex::validate_emails(value)?,
        _ => {}
    }
    let exact_schema = |schema| {
        path == schema
            || path
                .strip_prefix(schema)
                .is_some_and(|rest| rest.starts_with(':'))
    };
    let unsupported_urn_path = super::has_urn_scheme(path)
        && attribute != ENTERPRISE_USER_SCHEMA
        && !(if explicit_path {
            patch_path::qualified_attribute(path, ENTERPRISE_USER_SCHEMA).is_some()
        } else {
            exact_schema(ENTERPRISE_USER_SCHEMA)
        })
        && !exact_schema(super::CORE_USER_SCHEMA);
    let bad = matches!(value.as_ref(), Some(v) if reject_unsupported_user_extensions(v).is_err());
    if unsupported_urn_path || bad {
        return Err(unsupported_schema_error().into());
    }
    match (op_name, attribute) {
        ("add" | "replace", "userName") => user.user_name = string_value(value, "userName")?,
        ("add" | "replace", "externalId") => {
            let new_value = string_value(value, "externalId")?;
            if user.directory_provider_id.is_some() {
                if user.external_id.as_deref() != Some(new_value.as_str()) {
                    return Err(owned_external_id_conflict("changed").into());
                }
            } else {
                user.external_id = Some(new_value);
            }
        }
        ("add" | "replace", "active") => user.active = bool_value(value, "active")?,
        ("replace", "name") => {
            let value = value.unwrap_or(serde_json::json!({}));
            merge_complex_replace(&mut user.name_json, value, "name")?;
        }
        ("add", "name") => merge_complex_add(&mut user.name_json, value, "name")?,
        ("add", "emails") => {
            let sets_primary = patch_sets_primary(value.as_ref());
            merge_complex_add(&mut user.emails_json, value, "emails")?;
            if sets_primary {
                enforce_email_primary(&mut user.emails_json);
            }
        }
        ("replace", "emails") => {
            let sets_primary = patch_sets_primary(value.as_ref());
            user.emails_json = value.unwrap_or(serde_json::json!([]));
            if sets_primary {
                enforce_email_primary(&mut user.emails_json);
            }
        }
        ("add" | "replace", ENTERPRISE_USER_SCHEMA | "enterprise") => {
            let mut updates = enterprise::validate_extension_patch(value.unwrap_or(Value::Null))?;
            if let Some(Value::Object(manager)) = updates.remove(enterprise::MANAGER) {
                let target = user
                    .enterprise_json
                    .as_object_mut()
                    .ok_or_else(|| super::complex::invalid("enterprise", "an object"))?;
                enterprise::merge_manager(target, manager);
            }
            let updates = Value::Object(updates);
            if op_name == "replace" {
                merge_complex_replace(&mut user.enterprise_json, updates, "enterprise")?;
            } else {
                merge_complex_add(&mut user.enterprise_json, Some(updates), "enterprise")?;
            }
        }
        ("remove", "externalId") => {
            if user.directory_provider_id.is_some() {
                return Err(owned_external_id_conflict("removed").into());
            }
            user.external_id = None;
        }
        ("remove", "active") => user.active = false,
        ("remove", "name") => user.name_json = serde_json::json!({}),
        ("remove", "emails") => user.emails_json = serde_json::json!([]),
        ("remove", ENTERPRISE_USER_SCHEMA) | ("remove", "enterprise") => {
            if enterprise::has_display_name(&user.enterprise_json) {
                return Err(enterprise::READ_ONLY);
            }
            user.enterprise_json = serde_json::json!({});
        }
        _ if explicit_path => apply_enterprise_patch(user, op_name, path, value)?,
        _ => return Err(super::unsupported_patch(op_name, path).into()),
    }
    Ok(())
}

fn patch_email_selection(
    emails: &mut Value,
    op: &str,
    path: &str,
    parsed_selection: Option<filter::ValuePath<'_>>,
    value: Option<Value>,
) -> WriteResult<()> {
    if !matches!(op, "add" | "remove" | "replace") {
        return Err(super::unsupported_patch(op, path).into());
    }
    let add = op == "add";
    let selection = match parsed_selection {
        Some(selection) => selection,
        None => filter::parse_value_path(path, "emails", &super::schemas::EMAIL_SUBATTRIBUTES)
            .map_err(|err| {
                if add {
                    WriteError::InvalidPath("unsupported SCIM PATCH add value path")
                } else {
                    err.into()
                }
            })?,
    };
    if add && selection.subattribute.is_none() {
        return Err(WriteError::InvalidPath(
            "SCIM PATCH add value path must name an email subattribute",
        ));
    }
    if op == "remove" {
        if let Some(items) = emails.as_array_mut() {
            if let Some((key, _)) = selection.subattribute {
                for item in items.iter_mut().filter(|item| selection.matches(item)) {
                    if let Some(record) = item.as_object_mut() {
                        record.remove(key);
                    }
                }
            } else {
                items.retain(|item| !selection.matches(item));
            }
        }
        return Ok(());
    }

    let items = emails.as_array_mut().ok_or(WriteError::NoTarget)?;
    let mut selected = items
        .iter_mut()
        .enumerate()
        .filter(|(_, item)| selection.matches(item));
    let first = selected.next().ok_or(WriteError::NoTarget)?;
    if add && selected.next().is_some() {
        return Err(WriteError::InvalidPath(
            "SCIM PATCH add value path matched more than one email record",
        ));
    }
    let mut value = value.unwrap_or(Value::Null);
    let sets_primary = if let Some((key, ty)) = selection.subattribute {
        super::complex::validate_subattribute(ty, &value, "emails", key).map_err(|err| {
            if add {
                WriteError::InvalidValue(err)
            } else {
                err.into()
            }
        })?;
        key == "primary" && value.as_bool() == Some(true)
    } else {
        super::complex::validate_email(&mut value)?;
        email_is_primary(&value)
    };
    let mut last_match = first.0;
    for (index, item) in std::iter::once(first).chain(selected) {
        if let Some((key, _)) = selection.subattribute {
            if let Some(record) = item.as_object_mut() {
                record.insert(key.into(), value.clone());
            }
        } else {
            *item = value.clone();
        }
        last_match = index;
    }
    if sets_primary {
        set_email_primary(items, last_match);
    }
    Ok(())
}

fn email_is_primary(item: &Value) -> bool {
    item.get("primary").and_then(Value::as_bool) == Some(true)
}

fn patch_sets_primary(value: Option<&serde_json::Value>) -> bool {
    value
        .and_then(serde_json::Value::as_array)
        .is_some_and(|items| items.iter().any(email_is_primary))
}

/// Repair duplicate primary flags on create/PUT; leave valid arrays unchanged.
fn normalize_duplicate_email_primary(emails: &mut serde_json::Value) {
    let Some(items) = emails.as_array() else {
        return;
    };
    if items
        .iter()
        .filter(|item| email_is_primary(item))
        .take(2)
        .count()
        == 2
    {
        enforce_email_primary(emails);
    }
}

/// Keep at most one primary email; the last `true` entry in array order wins.
fn enforce_email_primary(emails: &mut serde_json::Value) {
    let Some(items) = emails.as_array_mut() else {
        return;
    };
    if let Some(primary) = items.iter().rposition(email_is_primary) {
        set_email_primary(items, primary);
    }
}

fn set_email_primary(items: &mut [Value], primary: usize) {
    for (index, item) in items.iter_mut().enumerate() {
        if index != primary
            && let Some(object) = item.as_object_mut()
        {
            object.insert("primary".into(), serde_json::Value::Bool(false));
        }
    }
}

fn merge_complex_add(
    target: &mut serde_json::Value,
    value: Option<serde_json::Value>,
    attribute: &str,
) -> Result<(), QidError> {
    let bad = |expected: &str| QidError::BadRequest {
        message: format!("{attribute} must be {expected}"),
    };
    if target.is_array() || value.as_ref().is_some_and(|v| v.is_array()) {
        let (Some(stored), Some(serde_json::Value::Array(added))) = (target.as_array_mut(), value)
        else {
            return Err(bad("an array"));
        };
        stored.extend(added);
        return Ok(());
    }
    let (Some(serde_json::Value::Object(added)), Some(stored)) = (value, target.as_object_mut())
    else {
        return Err(bad("an object"));
    };
    stored.extend(added);
    Ok(())
}

/// Replace the supplied subattributes of a complex object, preserving omitted ones.
fn merge_complex_replace(
    target: &mut serde_json::Value,
    value: serde_json::Value,
    attribute: &str,
) -> Result<(), QidError> {
    let bad = || QidError::BadRequest {
        message: format!("{attribute} must be an object"),
    };
    let (Some(target), Some(updates)) = (target.as_object_mut(), value.as_object()) else {
        return Err(bad());
    };
    merge_object_attributes(target, updates, attribute)
}

fn merge_object_attributes(
    target: &mut serde_json::Map<String, serde_json::Value>,
    updates: &serde_json::Map<String, serde_json::Value>,
    attribute: &str,
) -> Result<(), QidError> {
    let mut merged = target.clone();
    merge_object_attributes_into(&mut merged, updates, attribute)?;
    *target = merged;
    Ok(())
}

fn merge_object_attributes_into(
    target: &mut serde_json::Map<String, serde_json::Value>,
    updates: &serde_json::Map<String, serde_json::Value>,
    attribute: &str,
) -> Result<(), QidError> {
    let mut seen = BTreeSet::new();
    for (key, update) in updates {
        if !seen.insert(key.to_ascii_lowercase()) {
            return Err(QidError::BadRequest {
                message: format!("{attribute} attribute names must be unique ignoring case"),
            });
        }
        let existing_key = {
            let mut matches = target
                .keys()
                .filter(|existing| existing.eq_ignore_ascii_case(key));
            let first = matches.next().cloned();
            if matches.next().is_some() {
                return Err(QidError::Conflict {
                    message: format!(
                        "stored {attribute} attribute names are ambiguous ignoring case"
                    ),
                });
            }
            first
        };
        let target_key = existing_key.unwrap_or_else(|| key.clone());
        if let Some(updates) = update.as_object() {
            let mut nested = match target.get(&target_key) {
                Some(serde_json::Value::Object(existing)) => existing.clone(),
                _ => serde_json::Map::new(),
            };
            merge_object_attributes_into(&mut nested, updates, attribute)?;
            target.insert(target_key, serde_json::Value::Object(nested));
            continue;
        }
        target.insert(target_key, update.clone());
    }
    Ok(())
}

fn apply_enterprise_patch(
    user: &mut ScimUser,
    op_name: &str,
    path: &str,
    value: Option<serde_json::Value>,
) -> WriteResult<()> {
    let Some(attribute) = patch_path::enterprise_attribute(path) else {
        return Err(super::unsupported_patch(op_name, path).into());
    };
    let Some(object) = user.enterprise_json.as_object_mut() else {
        user.enterprise_json = serde_json::json!({});
        return apply_enterprise_patch(user, op_name, path, value);
    };
    if attribute.eq_ignore_ascii_case(enterprise::MANAGER)
        || enterprise::manager_suffix(attribute).is_some()
    {
        return enterprise::patch_manager(object, op_name, attribute, value);
    }
    let canonical = patch_path::canonical(
        attribute,
        &[
            "employeeNumber",
            "costCenter",
            "organization",
            "division",
            "department",
        ],
    );
    let preferred = canonical.unwrap_or(attribute);
    let existing = if object.contains_key(preferred) {
        preferred.to_owned()
    } else if object.contains_key(attribute) {
        attribute.to_owned()
    } else {
        object
            .keys()
            .find(|key| key.eq_ignore_ascii_case(attribute))
            .map_or_else(|| preferred.to_owned(), String::clone)
    };
    match op_name {
        "add" | "replace" => {
            let value = value.ok_or_else(|| QidError::BadRequest {
                message: format!("{attribute} value is required"),
            })?;
            if preferred != existing && canonical.is_some() {
                object.remove(&existing);
            }
            object.insert(canonical.map_or(existing, str::to_owned), value);
        }
        "remove" => {
            object.remove(&existing);
        }
        _ => return Err(super::unsupported_patch(op_name, path).into()),
    }
    Ok(())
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
