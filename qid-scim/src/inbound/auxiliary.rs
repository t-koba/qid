//! Reads and non-creating writes for Device and EventSubscription.
use super::{
    custom::Projection,
    list::{Pagination, SearchQuery, SearchRequest, SortQuery, index_page, pagination_error},
};
use axum::{
    extract::{Extension, OriginalUri, Path, State, rejection::PathRejection},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use qid_core::tenant::RealmId;
use qid_core::{
    config::QidConfig,
    error::{QidError, QidResult},
    state::SharedState,
};
use qid_storage::{
    Repository, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimMutation, ScimMutationResult,
    ScimMutator, ScimResource, ScimResourceFilter, ScimResourceSort,
};
use serde_json::Value;
use std::{collections::HashSet, sync::Arc};

use super::{
    DEVICE_METADATA_FIELDS, ScimJson, normalize_scim_attributes, parse_create_device,
    parse_create_event_subscription, parse_patch, patch_path, require_patch_value, scim_path,
    write::{WriteError, WriteResult, mutation_or_reject, patch_outcome, resolve_mutation},
};
use crate::{
    CORE_DEVICE_SCHEMA, QID_DEVICE_METADATA_SCHEMA, QID_EVENT_SUBSCRIPTION_SCHEMA,
    ScimRequestContext, event_subscription_response, filter,
    response::{self, check_if_match, parent_path, resource_location, resource_response},
    scim_device_response, validate_realm_callback,
};

#[axum::async_trait]
pub(crate) trait AuxiliaryResource: Clone + PartialEq + Send + Sync + 'static {
    const COLLECTION: &'static str;
    const SCHEMA: &'static str;
    const RESOURCE_TYPE: &'static str;
    fn from_resource(resource: ScimResource) -> Option<Self>;
    fn id(&self) -> &str;
    async fn find<R: Repository>(repo: &R, id: &str) -> QidResult<Option<Self>>;
    async fn page<R: Repository>(
        repo: &R,
        realm: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<Self>)>;
    fn selection(query: Option<&str>) -> QidResult<Projection> {
        Projection::auxiliary(query, Self::SCHEMA, |_| true)
    }

    fn write_response(
        &self,
        status: StatusCode,
        location: &str,
        projection: Projection,
    ) -> Response {
        let (etag, value) = self.render(location);
        resource_response(
            status,
            location,
            etag,
            projection.project_auxiliary(Self::SCHEMA, value),
        )
    }

    fn projected(&self, collection: &str, projection: &Projection) -> Value {
        let location = resource_location(collection, self.id());
        projection.project_auxiliary(Self::SCHEMA, self.render(&location).1)
    }

    const ATTRIBUTES: &'static [&'static str];
    const READ_ONLY: &'static [&'static str];

    fn realm(&self) -> &str;
    fn render(&self, location: &str) -> (String, Value);
    fn replace(&mut self, body: Value) -> QidResult<()>;
    fn apply(&mut self, path: &str, op: Op, value: Option<Value>) -> WriteResult<()>;
    fn validate(&self, _: &QidConfig) -> QidResult<()> {
        Ok(())
    }
    async fn mutate<R: Repository>(
        repo: &R,
        id: &str,
        mutation: ScimMutator<'_, Self>,
    ) -> QidResult<Option<ScimMutationResult<Self>>>;
}

fn collection_filter<T: AuxiliaryResource>(raw: &str) -> QidResult<ScimResourceFilter> {
    let (attribute, value) = filter::parse_eq_filter_with(raw, |path| {
        let name = super::qualified_attribute(path, T::SCHEMA).unwrap_or(path);
        (name.eq_ignore_ascii_case("id")
            || (T::SCHEMA == CORE_DEVICE_SCHEMA && name.eq_ignore_ascii_case("externalId")))
        .then_some(name)
    })?;
    let filter::EqFilterValue::String(value) = value else {
        return Err(QidError::BadRequest {
            message: "SCIM filter value must be a quoted string".into(),
        });
    };
    let resource_type = T::RESOURCE_TYPE.to_owned();
    Ok(if attribute.eq_ignore_ascii_case("id") {
        ScimResourceFilter::TypedId {
            resource_type,
            id: value,
        }
    } else {
        ScimResourceFilter::TypedExternalId {
            resource_type,
            external_id: value,
        }
    })
}

async fn collection_page<R: Repository, T: AuxiliaryResource>(
    repo: &R,
    realm: &RealmId,
    filter: Option<ScimResourceFilter>,
    order: ScimResourceSort,
    offset: usize,
    limit: usize,
) -> QidResult<(usize, Vec<T>)> {
    let filter = match filter {
        Some(filter) => filter,
        None if order == ScimResourceSort::TypeThenId => {
            return T::page(repo, realm, offset, limit).await;
        }
        None => ScimResourceFilter::ResourceType(T::RESOURCE_TYPE.to_owned()),
    };
    let (total, rows) = repo
        .query_scim_resources_page(realm, order, Some(&filter), offset, limit)
        .await?;
    let records = rows
        .into_iter()
        .map(T::from_resource)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| QidError::Storage {
            message: "unexpected resource type in typed SCIM search".into(),
        })?;
    Ok((total, records))
}

pub(crate) async fn list<R: Repository, T: AuxiliaryResource>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    sort: Result<axum::extract::Query<SortQuery>, axum::extract::rejection::QueryRejection>,
    query: Result<axum::extract::Query<super::ListQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Some(query) = super::scim_query(query) else {
        return super::malformed_scim_query_response();
    };
    let Some(sort) = super::scim_query(sort) else {
        return super::malformed_scim_query_response();
    };
    let projection = match Projection::auxiliary(uri.query(), T::SCHEMA, |key| {
        matches!(
            key,
            "realm" | "startIndex" | "count" | "cursor" | "filter" | "sortBy" | "sortOrder"
        )
    }) {
        Ok(value) => value,
        Err(error) => return super::scim_validation_error(error),
    };
    list_response::<R, T>(state, uri.path(), context, query, sort, projection).await
}

pub(crate) async fn search<R: Repository, T: AuxiliaryResource>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    query: Result<axum::extract::Query<SearchQuery>, axum::extract::rejection::QueryRejection>,
    ScimJson(body): ScimJson<SearchRequest>,
) -> Response {
    let Some(query) = super::scim_query(query) else {
        return super::malformed_scim_query_response();
    };
    let (query, sort, projection) = match body.into_list(query) {
        Ok(parts) => parts,
        Err(error) => return super::scim_validation_error(error),
    };
    if let Err(error) = projection.validate_auxiliary(T::SCHEMA) {
        return super::scim_validation_error(error);
    }
    list_response::<R, T>(
        state,
        parent_path(uri.path()),
        context,
        query,
        sort,
        projection,
    )
    .await
}

async fn list_response<R: Repository, T: AuxiliaryResource>(
    state: Arc<SharedState<R>>,
    collection: &str,
    context: Option<Extension<ScimRequestContext>>,
    query: super::ListQuery,
    sort: SortQuery,
    projection: Projection,
) -> Response {
    let sort = match sort.resource_sort(Some(T::SCHEMA)) {
        Ok(sort) => sort,
        Err(error) => return super::scim_validation_error(error),
    };
    let filter = match query
        .filter
        .as_deref()
        .map(collection_filter::<T>)
        .transpose()
    {
        Ok(filter) => filter,
        Err(error) => return super::filter_error(error),
    };
    let realm = crate::scoped_realm(context.as_ref().map(|ext| &ext.0), query.realm.clone());
    let pagination = if query.cursor.is_some()
        || query
            .count
            .is_some_and(|count| count > super::MAX_LIST_RESULTS)
    {
        let scope = projection.auxiliary_scope();
        let sorted;
        let collection_scope = match sort.scope {
            None => T::COLLECTION,
            Some([field, direction]) => {
                sorted = format!("{}:{field}:{direction}", T::COLLECTION);
                &sorted
            }
        };
        match Pagination::new(
            &state,
            collection_scope,
            &realm,
            &query,
            scope
                .as_ref()
                .map(|pair| pair.each_ref().map(String::as_str)),
        ) {
            Ok(page) => Some(page),
            Err(error) => return pagination_error(error),
        }
    } else {
        None
    };
    let (offset, limit) = pagination.as_ref().map_or_else(
        || index_page(query.start_index, query.count),
        |page| (page.start, page.count),
    );
    let (total, records) = match collection_page::<_, T>(
        state.repo.as_ref(),
        &RealmId(realm),
        filter,
        sort.order,
        offset,
        limit,
    )
    .await
    {
        Ok(page) => page,
        Err(error) => return super::scim_backend_error(error),
    };
    let resources = records
        .iter()
        .map(|record| record.projected(collection, &projection))
        .collect();
    match pagination {
        Some(page) => page.response(total, resources),
        None => axum::Json(crate::response::list_response_body(
            total, offset, resources,
        ))
        .into_response(),
    }
}

pub(crate) async fn get<R: Repository, T: AuxiliaryResource>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Some(id) = scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    let projection = match T::selection(uri.query()) {
        Ok(value) => value,
        Err(error) => return super::scim_validation_error(error),
    };
    let record = match T::find(state.repo.as_ref(), &id).await {
        Ok(Some(record))
            if context
                .as_ref()
                .is_none_or(|ctx| ctx.realm_id == record.realm()) =>
        {
            record
        }
        Ok(_) => return super::scim_not_found_error(),
        Err(error) => return super::scim_resource_error(error),
    };
    let location = resource_location(parent_path(uri.path()), record.id());
    let (etag, value) = record.render(&location);
    match response::check_if_none_match(&headers, &etag) {
        Ok(true) => response::not_modified_response(&etag, &location),
        Ok(false) => resource_response(
            StatusCode::OK,
            &location,
            etag,
            projection.project_auxiliary(T::SCHEMA, value),
        ),
        Err(detail) => response::scim_error(StatusCode::BAD_REQUEST, detail),
    }
}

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
        return super::malformed_scim_path_response();
    };
    let projection = match T::selection(uri.query()) {
        Ok(value) => value,
        Err(error) => return super::scim_validation_error(error),
    };
    let location = resource_location(parent_path(uri.path()), &id);
    let mut rejection = None;
    let result = T::mutate(
        state.repo.as_ref(),
        &id,
        Box::new(|current| {
            if context
                .as_ref()
                .is_some_and(|ctx| ctx.realm_id != current.realm())
            {
                return Ok(ScimMutation::Reject);
            }
            let decide = || {
                if headers.contains_key(header::IF_MATCH) {
                    check_if_match(&headers, &current.render(&location).0)
                        .map_err(|_| WriteError::PreconditionFailed)?;
                }
                let mut next = current.clone();
                if method == Method::PUT {
                    next.replace(put_attributes::<T>(raw)?)?;
                } else {
                    apply_patch(&mut next, raw)?;
                }
                next.validate(&state.config)?;
                Ok(patch_outcome(current, next))
            };
            mutation_or_reject(decide(), &mut rejection)
        }),
    )
    .await;
    let resource = match result {
        Ok(row) => match resolve_mutation(
            row.map(|row| row.resource),
            rejection,
            false,
            "SCIM resource",
        ) {
            Ok(resource) => resource,
            Err(error) => return error.into_response(),
        },
        Err(error) => return WriteError::from(error).into_response(),
    };
    resource.write_response(StatusCode::OK, &location, projection)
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    Add,
    Replace,
    Remove,
}

fn apply_patch<T: AuxiliaryResource>(next: &mut T, raw: Value) -> WriteResult<()> {
    for operation in parse_patch(raw, "SCIM patch")?.operations {
        require_patch_value(&operation).map_err(WriteError::InvalidValue)?;
        let op = match operation.op.to_ascii_lowercase().as_str() {
            "add" => Op::Add,
            "replace" => Op::Replace,
            "remove" => Op::Remove,
            _ => {
                return Err(super::unsupported_patch(
                    &operation.op,
                    operation.path.as_deref().unwrap_or_default(),
                )
                .into());
            }
        };
        let value = operation.value.into_option();
        if let Some(path) = operation.path {
            next.apply(&path, op, if op == Op::Remove { None } else { value })?;
        } else if op == Op::Remove {
            return Err(WriteError::NoTarget);
        } else {
            let mut value = value.unwrap_or_default();
            normalize_scim_attributes(&mut value, T::ATTRIBUTES, "SCIM PATCH")
                .map_err(WriteError::InvalidValue)?;
            let Value::Object(fields) = value else {
                return Err(invalid_value(
                    "SCIM PATCH without a path requires an object",
                ));
            };
            for (key, value) in fields {
                check_read_only::<T>(&key)?;
                if !T::ATTRIBUTES.contains(&key.as_str()) {
                    return Err(invalid_path());
                }
                next.apply(&key, op, Some(value))?;
            }
        }
    }
    Ok(())
}

const COMMON_READ_ONLY: &[&str] = &["id", "meta", "schemas", "realm"];

fn check_read_only<T: AuxiliaryResource>(path: &str) -> WriteResult<()> {
    let root = path.split(['.', '[']).next().unwrap_or(path);
    if patch_path::canonical(root, T::READ_ONLY).is_some() {
        return Err(WriteError::Mutability(
            "SCIM PATCH cannot modify server-owned attributes",
        ));
    }
    Ok(())
}

fn invalid_path() -> WriteError {
    WriteError::InvalidPath("unsupported SCIM PATCH path")
}

fn invalid_value(message: &str) -> WriteError {
    WriteError::InvalidValue(QidError::BadRequest {
        message: message.into(),
    })
}

fn decode_patch<T: serde::de::DeserializeOwned>(value: Value, field: &str) -> WriteResult<T> {
    super::decode(value, field).map_err(WriteError::InvalidValue)
}

fn required<T: serde::de::DeserializeOwned>(value: Option<Value>, field: &str) -> WriteResult<T> {
    let value = value.ok_or(WriteError::Mutability(
        "SCIM PATCH cannot remove required attributes",
    ))?;
    decode_patch(value, field)
}

fn device_field(
    device: &mut ScimDeviceRecord,
    field: &str,
    value: Option<Value>,
) -> WriteResult<()> {
    let value = value.unwrap_or_default();
    match patch_path::canonical(field, DEVICE_METADATA_FIELDS) {
        Some("manufacturer") => device.manufacturer = decode_patch(value, field)?,
        Some("model") => device.model = decode_patch(value, field)?,
        Some("os") => device.os = decode_patch(value, field)?,
        Some("osVersion") => device.os_version = decode_patch(value, field)?,
        Some("lastSeen") => device.last_seen = decode_patch(value, field)?,
        _ => return Err(invalid_path()),
    }
    Ok(())
}

#[axum::async_trait]
impl AuxiliaryResource for ScimDeviceRecord {
    const COLLECTION: &'static str = "Devices";
    const RESOURCE_TYPE: &'static str = "Device";
    fn from_resource(resource: ScimResource) -> Option<Self> {
        match resource {
            ScimResource::Device(record) => Some(record),
            _ => None,
        }
    }
    const SCHEMA: &'static str = CORE_DEVICE_SCHEMA;
    fn id(&self) -> &str {
        &self.id
    }
    async fn find<R: Repository>(repo: &R, id: &str) -> QidResult<Option<Self>> {
        repo.get_scim_device(id).await
    }
    async fn page<R: Repository>(
        repo: &R,
        realm: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<Self>)> {
        repo.list_scim_devices_page(realm, offset, limit).await
    }

    const ATTRIBUTES: &'static [&'static str] = &[
        "schemas",
        "active",
        "externalId",
        "displayName",
        "mudUrl",
        QID_DEVICE_METADATA_SCHEMA,
    ];
    const READ_ONLY: &'static [&'static str] = COMMON_READ_ONLY;

    fn realm(&self) -> &str {
        &self.realm_id
    }
    fn render(&self, location: &str) -> (String, Value) {
        scim_device_response(self, location)
    }

    fn replace(&mut self, body: Value) -> QidResult<()> {
        let req = parse_create_device(body)?;
        let metadata = req.metadata.unwrap_or_default();
        self.active = req.active;
        self.external_id = req.external_id;
        self.display_name = req.display_name;
        self.mud_url = req.mud_url;
        self.manufacturer = metadata.manufacturer;
        self.model = metadata.model;
        self.os = metadata.os;
        self.os_version = metadata.os_version;
        self.last_seen = metadata.last_seen;
        Ok(())
    }

    fn apply(&mut self, path: &str, op: Op, value: Option<Value>) -> WriteResult<()> {
        if let Some(field) = patch_path::qualified_attribute(path, QID_DEVICE_METADATA_SCHEMA) {
            return device_field(self, field, value);
        }
        if path.eq_ignore_ascii_case(QID_DEVICE_METADATA_SCHEMA) {
            match op {
                Op::Remove => {
                    for field in DEVICE_METADATA_FIELDS {
                        device_field(self, field, None)?;
                    }
                    return Ok(());
                }
                Op::Add | Op::Replace => {
                    let Some(mut value) = value else {
                        return Err(invalid_value(
                            "device metadata extension must be a JSON object",
                        ));
                    };
                    normalize_scim_attributes(
                        &mut value,
                        DEVICE_METADATA_FIELDS,
                        "device metadata",
                    )
                    .map_err(WriteError::InvalidValue)?;
                    let Value::Object(fields) = value else {
                        return Err(invalid_value(
                            "device metadata extension must be a JSON object",
                        ));
                    };
                    if op == Op::Replace {
                        // Replacing the whole extension clears omitted optional fields;
                        // `add` merges the supplied object.
                        self.manufacturer = None;
                        self.model = None;
                        self.os = None;
                        self.os_version = None;
                        self.last_seen = None;
                    }
                    for (field, value) in fields {
                        device_field(self, &field, Some(value))?;
                    }
                    return Ok(());
                }
            }
        }
        let path = patch_path::qualified_attribute(path, CORE_DEVICE_SCHEMA).unwrap_or(path);
        let path = patch_path::canonical(path, super::DEVICE_ATTRIBUTES).unwrap_or(path);
        check_read_only::<Self>(path)?;
        match path {
            "active" => self.active = required(value, "active")?,
            "externalId" => {
                self.external_id = decode_patch(value.unwrap_or_default(), "externalId")?
            }
            "displayName" => {
                self.display_name = decode_patch(value.unwrap_or_default(), "displayName")?
            }
            "mudUrl" => self.mud_url = decode_patch(value.unwrap_or_default(), "mudUrl")?,
            _ => return Err(invalid_path()),
        }
        Ok(())
    }

    async fn mutate<R: Repository>(
        repo: &R,
        id: &str,
        mutation: ScimMutator<'_, Self>,
    ) -> QidResult<Option<ScimMutationResult<Self>>> {
        repo.mutate_scim_device(id, mutation).await
    }
}

#[axum::async_trait]
impl AuxiliaryResource for ScimEventSubscriptionRecord {
    const COLLECTION: &'static str = "EventSubscriptions";
    const RESOURCE_TYPE: &'static str = "EventSubscription";
    fn from_resource(resource: ScimResource) -> Option<Self> {
        match resource {
            ScimResource::EventSubscription(record) => Some(record),
            _ => None,
        }
    }
    const SCHEMA: &'static str = QID_EVENT_SUBSCRIPTION_SCHEMA;
    fn id(&self) -> &str {
        &self.id
    }
    async fn find<R: Repository>(repo: &R, id: &str) -> QidResult<Option<Self>> {
        repo.get_scim_event_subscription(id).await
    }
    async fn page<R: Repository>(
        repo: &R,
        realm: &RealmId,
        offset: usize,
        limit: usize,
    ) -> QidResult<(usize, Vec<Self>)> {
        repo.list_scim_event_subscriptions_page(realm, offset, limit)
            .await
    }

    const ATTRIBUTES: &'static [&'static str] = &["schemas", "callback", "eventTypes", "enabled"];
    const READ_ONLY: &'static [&'static str] = &["id", "meta", "schemas", "realm", "createdAt"];

    fn realm(&self) -> &str {
        &self.realm_id
    }
    fn render(&self, location: &str) -> (String, Value) {
        event_subscription_response(self, location)
    }

    fn replace(&mut self, body: Value) -> QidResult<()> {
        let req = parse_create_event_subscription(body)?;
        self.callback_url = req.callback_url;
        self.event_types = req.event_types;
        self.enabled = req.enabled;
        Ok(())
    }

    fn apply(&mut self, path: &str, op: Op, value: Option<Value>) -> WriteResult<()> {
        let path =
            patch_path::qualified_attribute(path, QID_EVENT_SUBSCRIPTION_SCHEMA).unwrap_or(path);
        check_read_only::<Self>(path)?;
        match patch_path::canonical(path, Self::ATTRIBUTES) {
            Some("callback") => self.callback_url = required(value, "callback")?,
            Some("enabled") => {
                self.enabled = if op == Op::Remove {
                    // Match the create default because the stored representation
                    // always carries the optional attribute.
                    true
                } else {
                    required(value, "enabled")?
                };
            }
            Some("eventTypes") => {
                // `eventTypes` is a multi-valued string, not a complex attribute, so
                // RFC 7644 §3.5.2 value-path selectors do not apply. Any path with
                // a selector falls through to `invalidPath` below.
                if op == Op::Remove {
                    return Err(WriteError::Mutability(
                        "SCIM PATCH cannot remove required attributes",
                    ));
                }
                let value = value.ok_or(WriteError::Mutability(
                    "SCIM PATCH cannot remove required attributes",
                ))?;
                let types = decode_event_types(value)?;
                if op == Op::Add {
                    add_event_types(&mut self.event_types, types);
                } else {
                    self.event_types = types;
                }
            }
            // RFC 7644 §3.5.2 reserves `valuePath` for values of a complex
            // multi-valued attribute. `eventTypes` holds plain strings, so a
            // selector such as `eventTypes[value eq "x"]` is `invalidPath`.
            _ => return Err(invalid_path()),
        }
        Ok(())
    }

    fn validate(&self, config: &QidConfig) -> QidResult<()> {
        if self.event_types.is_empty() {
            return Err(QidError::BadRequest {
                message: "eventTypes must not be empty".into(),
            });
        }
        validate_realm_callback(config, &self.realm_id, &self.callback_url)
    }

    async fn mutate<R: Repository>(
        repo: &R,
        id: &str,
        mutation: ScimMutator<'_, Self>,
    ) -> QidResult<Option<ScimMutationResult<Self>>> {
        repo.mutate_scim_event_subscription(id, mutation).await
    }
}

fn add_event_types(current: &mut Vec<String>, added: Vec<String>) {
    let mut existing: HashSet<_> = current.iter().cloned().collect();
    current.extend(
        added
            .into_iter()
            .filter(|event| existing.insert(event.clone())),
    );
}

/// PATCH `eventTypes` accepts one string or an array of strings. Any other
/// shape is `invalidValue`; an empty result is rejected by validation.
fn decode_event_types(value: Value) -> WriteResult<Vec<String>> {
    match value {
        Value::String(single) => Ok(vec![single]),
        Value::Array(items) => items
            .into_iter()
            .map(|item| {
                item.as_str().map(str::to_owned).ok_or_else(|| {
                    invalid_value("eventTypes must be a string or an array of strings")
                })
            })
            .collect(),
        _ => Err(invalid_value(
            "eventTypes must be a string or an array of strings",
        )),
    }
}
