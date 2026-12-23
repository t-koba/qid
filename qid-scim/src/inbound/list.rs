//! SCIM index pagination and Users/Groups search, sorting, and cursors.
use super::custom::Projection;
use super::{
    DEFAULT_LIST_RESULTS, ListQuery, MAX_LIST_RESULTS, default_realm, users::scim_cursor_secret,
};
use crate::response::{
    cursor_scope_fingerprint, decode_cursor, encode_cursor, encode_cursor_after, list_response_body,
};
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use qid_core::{
    error::{QidError, QidResult},
    state::SharedState,
    util::urn_lexically_eq,
    web::deserialize_preserved_value,
};
use qid_storage::{Repository, ScimGroupSort, ScimResourceCursor, ScimResourceSort, ScimUserSort};
use serde::{Deserialize, Deserializer, de};
use serde_json::Value;
use std::collections::BTreeMap;

const SEARCH_REQUEST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:SearchRequest";

#[derive(Deserialize)]
pub(crate) struct SortQuery {
    #[serde(rename = "sortBy")]
    sort_by: Option<String>,
    #[serde(rename = "sortOrder")]
    sort_order: Option<String>,
    // Ignore unrelated query parameters without silently accepting malformed sort keys.
    #[serde(flatten)]
    other: BTreeMap<String, de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SearchQuery {
    #[serde(default = "default_realm")]
    realm: String,
    cursor: Option<String>,
}

/// Reject structured aliases that would silently fall back to default query behavior.
pub(super) fn validate_collection_query_keys(query: Option<&str>) -> QidResult<()> {
    const KEYS: [&str; 6] = [
        "filter",
        "startIndex",
        "start_index",
        "count",
        "cursor",
        "realm",
    ];
    let malformed =
        url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()).find_map(|(name, _)| {
            let base = super::structured_query_key_base(&name);
            KEYS.iter()
                .copied()
                .find(|key| base == *key && name.as_ref() != *key)
        });
    if let Some(key) = malformed {
        return Err(QidError::BadRequest {
            message: format!("malformed {key} query parameter"),
        });
    }
    Ok(())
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
    sort_by: Option<String>,
    #[serde(default, deserialize_with = "present")]
    sort_order: Option<String>,
    #[serde(default, deserialize_with = "json_page_integer")]
    start_index: Option<usize>,
    #[serde(default, deserialize_with = "json_page_integer")]
    count: Option<usize>,
    #[serde(default, deserialize_with = "present")]
    cursor: Option<String>,
}

// Optional fields may be omitted, but a supplied value must have the declared type.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    value: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(value).map(Some)
}

pub(super) fn query_page_integer<'de, D: Deserializer<'de>>(
    value: D,
) -> Result<Option<usize>, D::Error> {
    parse_page_integer(&String::deserialize(value)?)
}

fn json_page_integer<'de, D: Deserializer<'de>>(value: D) -> Result<Option<usize>, D::Error> {
    let Value::Number(number) = deserialize_preserved_value(value)? else {
        return Err(de::Error::custom("expected a pagination integer"));
    };
    parse_page_integer(number.as_str())
}

fn parse_page_integer<E: de::Error>(value: &str) -> Result<Option<usize>, E> {
    // RFC 7644 §3.4.2.4: negatives are equivalent to zero (which selects
    // the first result for startIndex). Their magnitude need not fit in usize.
    if let Some(digits) = value.strip_prefix('-')
        && !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Ok(Some(0));
    }
    value.parse().map(Some).map_err(E::custom)
}

impl SearchRequest {
    pub(super) fn into_list(
        self,
        query: SearchQuery,
    ) -> QidResult<(ListQuery, SortQuery, Projection)> {
        if !matches!(self.schemas.as_slice(), [schema] if urn_lexically_eq(schema, SEARCH_REQUEST_SCHEMA))
        {
            return Err(QidError::BadRequest {
                message: format!("schemas must contain exactly {SEARCH_REQUEST_SCHEMA}"),
            });
        }
        let cursor = match (query.cursor, self.cursor) {
            (Some(url), Some(body)) if url != body => {
                return Err(QidError::BadRequest {
                    message: "mismatched SCIM SearchRequest cursors".to_string(),
                });
            }
            (Some(url), Some(_)) => Some(url),
            (Some(url), None) => Some(url),
            (None, Some(body)) => Some(body),
            (None, None) => None,
        };
        Ok((
            ListQuery {
                realm: query.realm,
                cursor,
                filter: self.filter,
                start_index: self.start_index,
                count: self.count,
            },
            SortQuery {
                sort_by: self.sort_by,
                sort_order: self.sort_order,
                other: BTreeMap::new(),
            },
            Projection::for_search(self.attributes, self.excluded_attributes),
        ))
    }
}

pub(super) struct ListSort<T> {
    pub order: T,
    pub scope: Option<[&'static str; 2]>,
}

type SortField<T> = (&'static str, fn(bool) -> T);

impl SortQuery {
    pub(super) fn user_sort(&self) -> QidResult<ListSort<ScimUserSort>> {
        self.parse(
            (ScimUserSort::Id, ScimUserSort::IdDescending),
            &[
                ("userName", |descending| {
                    if descending {
                        ScimUserSort::UserNameDescending
                    } else {
                        ScimUserSort::UserNameAscending
                    }
                }),
                ("externalId", |descending| ScimUserSort::ExternalId {
                    descending,
                }),
            ],
            super::CORE_USER_SCHEMA,
            "User sortBy must be id, userName or externalId",
        )
    }

    pub(super) fn group_sort(&self) -> QidResult<ListSort<ScimGroupSort>> {
        self.parse(
            (ScimGroupSort::Id, ScimGroupSort::IdDescending),
            &[
                ("displayName", |descending| ScimGroupSort::DisplayName {
                    descending,
                }),
                ("externalId", |descending| ScimGroupSort::ExternalId {
                    descending,
                }),
            ],
            super::schemas::CORE_GROUP_SCHEMA,
            "Group sortBy must be id, displayName or externalId",
        )
    }

    pub(super) fn resource_sort(
        &self,
        schema: Option<&str>,
    ) -> QidResult<ListSort<ScimResourceSort>> {
        let bad_request = |message: &str| QidError::BadRequest {
            message: message.into(),
        };
        let Some(field) = self.sort_by.as_deref() else {
            if self.sort_order.is_some() {
                return Err(bad_request("sortOrder requires sortBy"));
            }
            return Ok(ListSort {
                order: ScimResourceSort::TypeThenId,
                scope: None,
            });
        };
        let field = schema
            .and_then(|schema| super::qualified_attribute(field, schema))
            .unwrap_or(field);
        if !field.eq_ignore_ascii_case("id") {
            return Err(bad_request("sortBy must be id"));
        }
        let (direction, descending) = self.direction()?;
        Ok(ListSort {
            order: if descending {
                ScimResourceSort::IdDescending
            } else {
                ScimResourceSort::Id
            },
            scope: Some(["id", direction]),
        })
    }

    fn direction(&self) -> QidResult<(&'static str, bool)> {
        let order = self.sort_order.as_deref().unwrap_or("ascending");
        if order.eq_ignore_ascii_case("ascending") {
            Ok(("ascending", false))
        } else if order.eq_ignore_ascii_case("descending") {
            Ok(("descending", true))
        } else {
            Err(QidError::BadRequest {
                message: "sortOrder must be ascending or descending".into(),
            })
        }
    }

    fn parse<T>(
        &self,
        (default, id_descending): (T, T),
        fields: &[SortField<T>],
        schema: &str,
        unsupported_field: &str,
    ) -> QidResult<ListSort<T>> {
        let bad_request = |message: &str| QidError::BadRequest {
            message: message.into(),
        };
        if self.other.keys().any(|key| {
            let name = super::structured_query_key_base(key);
            ["sortBy", "sortOrder", "sort_by", "sort_order"]
                .iter()
                .any(|canonical| canonical.eq_ignore_ascii_case(name))
        }) {
            return Err(bad_request(
                "sortBy and sortOrder must be single query parameters",
            ));
        }
        let Some(field) = self.sort_by.as_deref() else {
            if self.sort_order.is_some() {
                return Err(bad_request("sortOrder requires sortBy"));
            }
            return Ok(ListSort {
                order: default,
                scope: None,
            });
        };
        let field = super::patch_path::qualified_attribute(field, schema).unwrap_or(field);
        let (direction, descending) = self.direction()?;
        if field.eq_ignore_ascii_case("id") {
            return Ok(ListSort {
                order: if descending { id_descending } else { default },
                scope: descending.then_some(["id", direction]),
            });
        }
        let Some(&(field, order)) = fields
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(field))
        else {
            return Err(bad_request(unsupported_field));
        };
        Ok(ListSort {
            order: order(descending),
            scope: Some([field, direction]),
        })
    }
}

/// Resolve the protocol's one-based index to a storage offset and bounded limit.
pub(super) fn index_page(start_index: Option<usize>, count: Option<usize>) -> (usize, usize) {
    (
        start_index.unwrap_or(1).saturating_sub(1),
        count.unwrap_or(DEFAULT_LIST_RESULTS).min(MAX_LIST_RESULTS),
    )
}

const INVALID_CURSOR_DETAIL: &str = "invalid or expired SCIM pagination cursor";
const INVALID_COUNT_DETAIL: &str = "invalid SCIM pagination count";

pub(crate) enum PaginationError {
    InvalidCursor,
    InvalidCount,
    Query(QidError),
}

impl From<QidError> for PaginationError {
    fn from(error: QidError) -> Self {
        Self::Query(error)
    }
}

/// Map cursor pagination failures to SCIM errors with `scimType`.
/// Other query failures keep the existing validation envelope.
pub(crate) fn pagination_error(error: PaginationError) -> Response {
    match error {
        PaginationError::InvalidCursor => crate::response::scim_error_with_type(
            StatusCode::BAD_REQUEST,
            INVALID_CURSOR_DETAIL,
            Some("invalidCursor"),
        ),
        PaginationError::InvalidCount => crate::response::scim_error_with_type(
            StatusCode::BAD_REQUEST,
            INVALID_COUNT_DETAIL,
            Some("invalidCount"),
        ),
        PaginationError::Query(error) => super::scim_validation_error(error),
    }
}

pub(crate) struct Pagination {
    pub(crate) start: usize,
    pub(crate) count: usize,
    /// Count a client must repeat when following `nextCursor`. For an
    /// over-cap index request this is the original requested count; the
    /// effective page size is capped separately.
    requested_count: usize,
    pub(crate) after: Option<ScimResourceCursor>,
    secret: String,
    scope: String,
}

impl Pagination {
    pub(super) fn new<R: Repository>(
        state: &SharedState<R>,
        collection: &str,
        realm: &str,
        query: &ListQuery,
        scope_fields: Option<[&str; 2]>,
    ) -> Result<Self, PaginationError> {
        let secret = scim_cursor_secret(state, realm)?;
        let scope =
            cursor_scope_fingerprint(collection, realm, query.filter.as_deref(), scope_fields);
        // RFC 9865 §4: cursors take precedence over startIndex; an empty
        // cursor starts cursor pagination. A nonempty cursor requires the
        // repeated count to equal the count encoded in the cursor. An initial
        // index query may exceed the page cap; its cursor repeats the
        // requested count and the page is capped again on continuation.
        let (start, count, requested_count, after) = match query.cursor.as_deref() {
            Some("") => {
                let requested = query.count.unwrap_or(DEFAULT_LIST_RESULTS);
                if requested > MAX_LIST_RESULTS {
                    return Err(PaginationError::InvalidCount);
                }
                (0, requested, requested, None)
            }
            Some(cursor) => {
                let requested = query.count.unwrap_or(DEFAULT_LIST_RESULTS);
                let cursor = decode_cursor(secret.as_bytes(), cursor, &scope)
                    .ok_or(PaginationError::InvalidCursor)?;
                if requested != cursor.count {
                    return Err(PaginationError::InvalidCount);
                }
                (
                    cursor.start,
                    cursor.count.min(MAX_LIST_RESULTS),
                    requested,
                    cursor.after,
                )
            }
            None => {
                let (start, count) = index_page(query.start_index, query.count);
                (
                    start,
                    count,
                    query.count.unwrap_or(DEFAULT_LIST_RESULTS),
                    None,
                )
            }
        };
        Ok(Self {
            start,
            count,
            requested_count,
            after,
            secret,
            scope,
        })
    }

    pub(super) fn new_root<R: Repository>(
        state: &SharedState<R>,
        collection: &str,
        realm: &str,
        query: &ListQuery,
        sort: Option<[&str; 2]>,
    ) -> Result<Self, PaginationError> {
        let pagination = Self::new(state, collection, realm, query, sort)?;
        if query
            .cursor
            .as_deref()
            .is_some_and(|cursor| !cursor.is_empty())
            && pagination.after.is_none()
        {
            return Err(PaginationError::InvalidCursor);
        }
        Ok(pagination)
    }

    pub(crate) fn response(self, total: usize, resources: Vec<Value>) -> Response {
        self.response_inner(total, resources, None)
    }

    pub(crate) fn response_root(
        self,
        total: usize,
        resources: Vec<Value>,
        after: Option<ScimResourceCursor>,
        has_more: bool,
    ) -> Response {
        self.response_inner(total, resources, Some((after, has_more)))
    }

    fn response_inner(
        self,
        total: usize,
        resources: Vec<Value>,
        root_cursor: Option<(Option<ScimResourceCursor>, bool)>,
    ) -> Response {
        let has_resources = !resources.is_empty();
        let mut body = list_response_body(total, self.start, resources);
        let next = self.start.checked_add(self.count);
        let has_more = root_cursor.as_ref().map_or_else(
            || has_resources && next.is_some_and(|next| next < total),
            |(_, has_more)| *has_more,
        );
        if self.count > 0
            && has_more
            && let Some(next) = next
        {
            let encoded = match root_cursor.as_ref() {
                Some((Some(after), _)) => encode_cursor_after(
                    self.secret.as_bytes(),
                    next,
                    self.requested_count,
                    &self.scope,
                    after,
                ),
                Some((None, _)) => Err(qid_core::error::QidError::Internal {
                    message: "cross-resource page is missing its cursor key".into(),
                }),
                None => encode_cursor(
                    self.secret.as_bytes(),
                    next,
                    self.requested_count,
                    &self.scope,
                ),
            };
            let cursor = match encoded {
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

/// The query, sort and projection of a GET collection request; a malformed
/// one is answered the same way for every SCIM resource.
pub(crate) fn list_query_parts(
    query: Result<axum::extract::Query<ListQuery>, axum::extract::rejection::QueryRejection>,
    sort: Result<axum::extract::Query<SortQuery>, axum::extract::rejection::QueryRejection>,
    raw: Option<&str>,
) -> Result<(ListQuery, SortQuery, Projection), Box<Response>> {
    let Some(query) = super::scim_query(query) else {
        return Err(Box::new(super::malformed_scim_query_response()));
    };
    let Some(sort) = super::scim_query(sort) else {
        return Err(Box::new(super::malformed_scim_query_response()));
    };
    validate_collection_query_keys(raw)
        .map_err(|error| Box::new(super::scim_validation_error(error)))?;
    Projection::from_query(raw)
        .map(|projection| (query, sort, projection))
        .map_err(|error| Box::new(super::scim_validation_error(error)))
}

/// The query, sort and projection of a POST `.search` request.
pub(crate) fn search_query_parts(
    query: Result<axum::extract::Query<SearchQuery>, axum::extract::rejection::QueryRejection>,
    body: SearchRequest,
) -> Result<(ListQuery, SortQuery, Projection), Box<Response>> {
    let Some(query) = super::scim_query(query) else {
        return Err(Box::new(super::malformed_scim_query_response()));
    };
    body.into_list(query)
        .map_err(|error| Box::new(super::scim_validation_error(error)))
}
