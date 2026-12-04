//! Shared SearchRequest, pagination, and list responses for Users and Groups.
use super::custom::Projection;
use super::{ListQuery, MAX_LIST_RESULTS, default_realm, users::scim_cursor_secret};
use crate::response::{cursor_scope_fingerprint, decode_cursor, encode_cursor};
use axum::Json;
use axum::response::{IntoResponse, Response};
use qid_core::{
    error::{QidError, QidResult},
    state::SharedState,
};
use qid_storage::Repository;
use serde::{Deserialize, Deserializer};

const SEARCH_REQUEST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:SearchRequest";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SearchQuery {
    #[serde(default = "default_realm")]
    realm: String,
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct SearchRequest {
    schemas: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    filter: Option<String>,
    #[serde(default, deserialize_with = "present")]
    attributes: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    excluded_attributes: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    start_index: Option<usize>,
    #[serde(default, deserialize_with = "present")]
    count: Option<usize>,
}

// Optional fields may be omitted, but a supplied value must have the declared type.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    value: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(value).map(Some)
}

impl SearchRequest {
    pub(super) fn into_list(self, query: SearchQuery) -> QidResult<(ListQuery, Projection)> {
        if self.schemas != [SEARCH_REQUEST_SCHEMA] {
            return Err(QidError::BadRequest {
                message: format!("schemas must contain exactly {SEARCH_REQUEST_SCHEMA}"),
            });
        }
        Ok((
            ListQuery {
                realm: query.realm,
                cursor: query.cursor,
                filter: self.filter,
                start_index: self.start_index,
                count: self.count,
            },
            Projection::for_search(self.attributes, self.excluded_attributes),
        ))
    }
}

pub(super) struct Pagination {
    pub start: usize,
    pub count: usize,
    secret: String,
    scope: String,
}

impl Pagination {
    pub fn new<R: Repository>(
        state: &SharedState<R>,
        collection: &str,
        realm: &str,
        query: &ListQuery,
    ) -> QidResult<Self> {
        let secret = scim_cursor_secret(state, realm)?;
        let scope = cursor_scope_fingerprint(collection, realm, query.filter.as_deref());
        // RFC 9865 §4.2: cursors take precedence over startIndex/count.
        let (start, count) = if let Some(cursor) = query.cursor.as_deref() {
            let cursor = decode_cursor(secret.as_bytes(), cursor, &scope).ok_or_else(|| {
                QidError::BadRequest {
                    message: "invalid or expired SCIM pagination cursor".to_string(),
                }
            })?;
            (cursor.start, cursor.count.min(MAX_LIST_RESULTS))
        } else {
            (
                query.start_index.unwrap_or(1).saturating_sub(1),
                query.count.unwrap_or(100).min(MAX_LIST_RESULTS),
            )
        };
        Ok(Self {
            start,
            count,
            secret,
            scope,
        })
    }

    pub fn response(self, total: usize, resources: Vec<serde_json::Value>) -> Response {
        let mut body = serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": total,
            "startIndex": self.start + 1,
            "itemsPerPage": resources.len(),
            "Resources": resources
        });
        let next = self.start.checked_add(self.count);
        if self.count > 0
            && let Some(next) = next
            && next < total
        {
            let cursor = match encode_cursor(self.secret.as_bytes(), next, self.count, &self.scope)
            {
                Ok(cursor) => cursor,
                Err(error) => return qid_http::error_response(error),
            };
            body["nextCursor"] = serde_json::Value::String(cursor);
        }
        Json(body).into_response()
    }
}

#[cfg(test)]
#[path = "list_tests.rs"]
mod tests;
