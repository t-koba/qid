use axum::{
    extract::{Extension, OriginalUri, Path, State, rejection::PathRejection},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use qid_core::{config::QidConfig, error::QidResult, state::SharedState};
use qid_storage::{
    Repository, ScimDeleteCondition, ScimDeleteOutcome, ScimMutation, ScimMutationResult,
};
use serde_json::Value;
use std::sync::Arc;

use super::super::{ScimJson, normalize_scim_attributes, scim_path};
use super::patch::apply_patch;
use super::resource::AuxiliaryResource;
use crate::ScimRequestContext;
use crate::inbound::write::{
    WriteError, WriteResult, mutation_or_reject, patch_outcome, resolve_mutation,
};
use crate::response::{self, parent_path, resource_location};

pub(crate) async fn update<R: Repository, T: AuxiliaryResource>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    method: Method,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    ScimJson(raw): ScimJson<Value>,
) -> Response {
    let Some(id) = scim_path(path) else {
        return super::super::malformed_scim_path_response();
    };
    let projection = match T::selection(uri.query()) {
        Ok(value) => value,
        Err(error) => return super::super::scim_validation_error(error),
    };
    let location = resource_location(parent_path(uri.path()), &id);
    let version = match qid_http::combined_header_value(&headers, &header::IF_MATCH, ", ") {
        Ok(value) => value,
        Err(_) => return WriteError::PreconditionFailed.into_response(),
    };
    let realm = context.as_ref().map(|ext| ext.realm_id.as_str());
    match mutate_record::<R, T>(
        &state,
        &id,
        method == Method::PUT,
        raw,
        realm,
        version.as_deref(),
        &location,
    )
    .await
    {
        Ok(result) => result
            .resource
            .write_response(StatusCode::OK, &location, projection),
        Err(error) => error.into_response(),
    }
}

/// Apply a replace or patch to one record under the storage lock. `version`,
/// when present, is the client's complete precondition, rechecked against the
/// row that is actually written.
pub(crate) async fn mutate_record<R: Repository, T: AuxiliaryResource>(
    state: &SharedState<R>,
    id: &str,
    put: bool,
    raw: Value,
    context_realm: Option<&str>,
    version: Option<&str>,
    location: &str,
) -> WriteResult<ScimMutationResult<T>> {
    let mut rejection = None;
    let result = T::mutate(
        state.repo.as_ref(),
        id,
        Box::new(|current| {
            if context_realm.is_some_and(|realm| realm != current.realm()) {
                return Ok(ScimMutation::Reject);
            }
            let decide = write_mutation(current, put, raw, &state.config, location, version);
            mutation_or_reject(decide, &mut rejection)
        }),
    )
    .await;
    match result {
        Ok(row) => resolve_mutation(row, rejection, false, "SCIM resource"),
        Err(error) => Err(WriteError::from(error)),
    }
}

fn write_mutation<T: AuxiliaryResource>(
    current: &T,
    put: bool,
    raw: Value,
    config: &QidConfig,
    location: &str,
    version: Option<&str>,
) -> WriteResult<ScimMutation<T>> {
    if let Some(version) = version {
        crate::response::check_resource_version(version, &current.render(location).0)
            .map_err(|_| WriteError::PreconditionFailed)?;
    }
    let mut next = current.clone();
    if put {
        next.replace(put_attributes::<T>(raw)?)?;
    } else {
        apply_patch(&mut next, raw)?;
    }
    next.validate(config)?;
    Ok(patch_outcome(current, next))
}

pub(crate) async fn create<R: Repository, T: AuxiliaryResource>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    ScimJson(raw): ScimJson<Value>,
) -> Response {
    let projection = match T::selection(uri.query()) {
        Ok(value) => value,
        Err(error) => return super::super::scim_validation_error(error),
    };
    let realm = context.as_ref().map(|ext| ext.realm_id.as_str());
    match create_record::<R, T>(&state, raw, realm).await {
        Ok(record) => {
            let location = resource_location(uri.path(), record.id());
            record.write_response(StatusCode::CREATED, &location, projection)
        }
        Err(WriteError::Other(error)) => super::super::scim_create_error(error, T::RESOURCE_TYPE),
        Err(error) => error.into_response(),
    }
}

/// Build, validate and store one auxiliary resource. The realm comes from the
/// authenticated context, then the body, then the default realm.
pub(crate) async fn create_record<R: Repository, T: AuxiliaryResource>(
    state: &SharedState<R>,
    raw: Value,
    context_realm: Option<&str>,
) -> WriteResult<T> {
    let record = T::from_create(raw, context_realm)?;
    record.validate(&state.config)?;
    T::insert(state.repo.as_ref(), &record).await?;
    Ok(record)
}

pub(crate) async fn delete<R: Repository, T: AuxiliaryResource>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Some(id) = scim_path(path) else {
        return super::super::malformed_scim_path_response();
    };
    let realm = context.as_ref().map(|ext| ext.realm_id.as_str());
    let condition = if headers.contains_key(header::IF_MATCH) {
        let location = resource_location(parent_path(uri.path()), &id);
        Some(Box::new(move |current: &T| {
            response::check_if_match(&headers, &current.render(&location).0)
        }) as ScimDeleteCondition<'_, T>)
    } else {
        None
    };
    match delete_record::<R, T>(&state, &id, realm, condition).await {
        Ok(ScimDeleteOutcome::Deleted) => StatusCode::NO_CONTENT.into_response(),
        Ok(ScimDeleteOutcome::NotFound) => super::super::scim_not_found_error(),
        Ok(ScimDeleteOutcome::PreconditionFailed(detail)) => {
            crate::response::precondition_failed(detail)
        }
        Err(error) => super::super::scim_resource_error(error),
    }
}

pub(crate) async fn delete_record<R: Repository, T: AuxiliaryResource>(
    state: &SharedState<R>,
    id: &str,
    context_realm: Option<&str>,
    condition: Option<ScimDeleteCondition<'_, T>>,
) -> QidResult<ScimDeleteOutcome> {
    match condition {
        Some(condition) => T::remove_if(state.repo.as_ref(), id, context_realm, condition).await,
        None => match T::remove(state.repo.as_ref(), id, context_realm).await? {
            true => Ok(ScimDeleteOutcome::Deleted),
            false => Ok(ScimDeleteOutcome::NotFound),
        },
    }
}

fn put_attributes<T: AuxiliaryResource>(mut raw: Value) -> QidResult<Value> {
    normalize_scim_attributes(&mut raw, T::ATTRIBUTES, "SCIM PUT")?;
    if let Some(object) = raw.as_object_mut() {
        object.retain(|key, _| {
            key == "schemas"
                || !T::READ_ONLY
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(key))
        });
    }
    Ok(raw)
}
