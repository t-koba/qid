use axum::{
    extract::{Extension, OriginalUri, Path, State, rejection::PathRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use qid_core::{
    error::{QidError, QidResult},
    state::SharedState,
    tenant::RealmId,
};
use qid_storage::{Repository, ScimResourceFilter, ScimResourceSort};
use std::sync::Arc;

use super::super::{
    ScimJson,
    custom::Projection,
    list::{Pagination, SearchQuery, SearchRequest, SortQuery, index_page, pagination_error},
    scim_path,
};
use super::resource::AuxiliaryResource;
use crate::{
    CORE_DEVICE_SCHEMA, ScimRequestContext, filter,
    response::{self, parent_path, resource_location, resource_response},
};

fn collection_filter<T: AuxiliaryResource>(raw: &str) -> QidResult<ScimResourceFilter> {
    let (attribute, value) = filter::parse_eq_filter_with(raw, |path| {
        let name = super::super::qualified_attribute(path, T::SCHEMA).unwrap_or(path);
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
    query: Result<
        axum::extract::Query<super::super::ListQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> Response {
    let Some(query) = super::super::scim_query(query) else {
        return super::super::malformed_scim_query_response();
    };
    let Some(sort) = super::super::scim_query(sort) else {
        return super::super::malformed_scim_query_response();
    };
    let projection = match Projection::auxiliary(uri.query(), T::SCHEMA, |key| {
        matches!(
            key,
            "realm" | "startIndex" | "count" | "cursor" | "filter" | "sortBy" | "sortOrder"
        )
    }) {
        Ok(value) => value,
        Err(error) => return super::super::scim_validation_error(error),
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
    let Some(query) = super::super::scim_query(query) else {
        return super::super::malformed_scim_query_response();
    };
    let (query, sort, projection) = match body.into_list(query) {
        Ok(parts) => parts,
        Err(error) => return super::super::scim_validation_error(error),
    };
    if let Err(error) = projection.validate_auxiliary(T::SCHEMA) {
        return super::super::scim_validation_error(error);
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
    query: super::super::ListQuery,
    sort: SortQuery,
    projection: Projection,
) -> Response {
    let sort = match sort.resource_sort(Some(T::SCHEMA)) {
        Ok(sort) => sort,
        Err(error) => return super::super::scim_validation_error(error),
    };
    let filter = match query
        .filter
        .as_deref()
        .map(collection_filter::<T>)
        .transpose()
    {
        Ok(filter) => filter,
        Err(error) => return super::super::filter_error(error),
    };
    let realm = crate::scoped_realm(context.as_ref().map(|ext| &ext.0), query.realm.clone());
    let pagination = if query.cursor.is_some()
        || query
            .count
            .is_some_and(|count| count > super::super::MAX_LIST_RESULTS)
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
        Err(error) => return super::super::scim_backend_error(error),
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
        return super::super::malformed_scim_path_response();
    };
    let projection = match T::selection(uri.query()) {
        Ok(value) => value,
        Err(error) => return super::super::scim_validation_error(error),
    };
    let record = match T::find(state.repo.as_ref(), &id).await {
        Ok(Some(record))
            if context
                .as_ref()
                .is_none_or(|ctx| ctx.realm_id == record.realm()) =>
        {
            record
        }
        Ok(_) => return super::super::scim_not_found_error(),
        Err(error) => return super::super::scim_resource_error(error),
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
