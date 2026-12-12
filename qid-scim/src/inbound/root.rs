//! Cross-resource SCIM Search (`POST <base>/.search`).
//!
//! Deliberately documented subset: no filter, exact `id eq`, exact
//! `externalId eq`, optionally restricted by `meta.resourceType eq`, or
//! the type alone. No `sortBy`
//! (type-then-ID) or `sortBy=id` with either global ID direction, bounded
//! index/cursor pagination bound to the resolved realm, raw filter, and
//! normalized sort.

use super::custom::{self, Projection};
use super::list::{Pagination, SearchQuery, SearchRequest};
use axum::{
    extract::{Extension, OriginalUri, Query, State, rejection::QueryRejection},
    response::Response,
};
use qid_core::{
    error::{QidError, QidResult},
    state::SharedState,
    tenant::RealmId,
};
use qid_storage::{Repository, ScimResource, ScimResourceCursor, ScimResourceFilter};
use std::sync::Arc;

use crate::{ScimRequestContext, filter, response};

pub(crate) async fn search_root<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
    context: Option<Extension<ScimRequestContext>>,
    query: Result<Query<SearchQuery>, QueryRejection>,
    super::ScimJson(body): super::ScimJson<SearchRequest>,
) -> Response {
    metrics::counter!("qid_scim_operations_total", "operation" => "search_root").increment(1);
    let Some(query) = super::scim_query(query) else {
        return super::malformed_scim_query_response();
    };
    let (query, sort, projection) = match body.into_list(query) {
        Ok(query) => query,
        Err(error) => return super::scim_validation_error(error),
    };
    let sort = match sort.root_sort() {
        Ok(sort) => sort,
        Err(error) => return super::scim_validation_error(error),
    };
    let realm = crate::scoped_realm(context.as_ref().map(|ext| &ext.0), query.realm.clone());
    let protocol = custom::protocol(&state, &realm);
    let schemas = protocol.map_or(&[][..], |scim| scim.custom_schemas.as_slice());
    if let Err(error) = projection.validate_root_selection(schemas) {
        return super::scim_validation_error(error);
    }
    let pagination = match Pagination::new_root(&state, "Root", &realm, &query, sort.scope) {
        Ok(value) => value,
        Err(error) => return super::list::pagination_error(error),
    };
    let filter = match parse_root_search_filter(query.filter.as_deref()) {
        Ok(filter) => filter,
        Err(error) => return super::scim_validation_error(error),
    };
    let continuing = pagination.after.is_some();
    let page_limit = if continuing && pagination.count > 0 {
        pagination.count.saturating_add(1)
    } else {
        pagination.count
    };
    let page_result = if let Some(after) = pagination.after.as_ref() {
        state
            .repo
            .query_scim_resources_page_after(
                &RealmId(realm.clone()),
                sort.order,
                filter.as_ref(),
                after,
                page_limit,
            )
            .await
    } else {
        state
            .repo
            .query_scim_resources_page(
                &RealmId(realm.clone()),
                sort.order,
                filter.as_ref(),
                pagination.start,
                pagination.count,
            )
            .await
    };
    let (total, mut page) = match page_result {
        Ok(result) => result,
        Err(error) => return super::scim_backend_error(error),
    };
    let has_more = if continuing {
        page.len() > pagination.count
    } else {
        pagination.count > 0
            && page.len() == pagination.count
            && pagination
                .start
                .checked_add(pagination.count)
                .is_some_and(|next| next < total)
    };
    page.truncate(pagination.count);
    let after = page.last().map(|resource| ScimResourceCursor {
        id: resource.id().to_owned(),
        type_rank: resource.resource_type_rank(),
    });
    let base = response::parent_path(uri.path());
    let resources = page
        .into_iter()
        .map(|resource| render_root_resource(base, resource, protocol, &projection))
        .collect();
    pagination.response_root(total, resources, after, has_more)
}

fn parse_root_search_filter(filter_value: Option<&str>) -> QidResult<Option<ScimResourceFilter>> {
    let Some(raw) = filter_value else {
        return Ok(None);
    };
    use ScimResourceFilter::*;
    let (left, right) = filter::root_terms(raw)?;
    let left = parse_root_term(left)?;
    let Some(right) = right else {
        return Ok(Some(left));
    };
    let combined = match (left, parse_root_term(right)?) {
        (ResourceType(resource_type), Id(id)) | (Id(id), ResourceType(resource_type)) => {
            TypedId { resource_type, id }
        }
        (ResourceType(resource_type), ExternalId(external_id))
        | (ExternalId(external_id), ResourceType(resource_type)) => TypedExternalId {
            resource_type,
            external_id,
        },
        _ => {
            return Err(QidError::BadRequest {
                message: "SCIM root conjunction requires resource type and id or externalId".into(),
            });
        }
    };
    Ok(Some(combined))
}

fn parse_root_term(raw: &str) -> QidResult<ScimResourceFilter> {
    let parsed = filter::parse_eq_filter(raw, &["id", "externalId", "meta.resourceType"])?;
    let filter = match parsed.value {
        filter::EqFilterValue::String(value) if parsed.attribute.eq_ignore_ascii_case("id") => {
            ScimResourceFilter::Id(value)
        }
        filter::EqFilterValue::String(value)
            if parsed.attribute.eq_ignore_ascii_case("externalId") =>
        {
            ScimResourceFilter::ExternalId(value)
        }
        filter::EqFilterValue::String(value) => ScimResourceFilter::ResourceType(value),
        filter::EqFilterValue::Bool(_) => {
            return Err(QidError::BadRequest {
                message: "SCIM filter value must be a quoted string".to_string(),
            });
        }
    };
    Ok(filter)
}

fn render_root_resource(
    base: &str,
    resource: ScimResource,
    protocol: Option<&qid_core::config::ScimProtocolConfig>,
    projection: &Projection,
) -> serde_json::Value {
    match resource {
        ScimResource::User(user) => {
            let collection = format!("{base}/Users");
            let location = response::resource_location(&collection, &user.id);
            response::scim_user(user, protocol, projection, &location).1
        }
        ScimResource::Group(group) => {
            let collection = format!("{base}/Groups");
            let location = response::resource_location(&collection, &group.id);
            projection.project_group(response::scim_group(group, &location).1)
        }
        ScimResource::Device(device) => {
            let collection = format!("{base}/Devices");
            let location = response::resource_location(&collection, &device.id);
            projection.project_device(crate::scim_device_response(&device, &location).1)
        }
        ScimResource::EventSubscription(subscription) => {
            let collection = format!("{base}/EventSubscriptions");
            let location = response::resource_location(&collection, &subscription.id);
            projection.project_event_subscription(
                crate::event_subscription_response(&subscription, &location).1,
            )
        }
    }
}
