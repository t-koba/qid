//! Inbound SCIM 2.0 endpoint handlers.

/// Parse a request body that must be a JSON object, answering the client
/// when it is not.
macro_rules! parse_body {
    ($raw:expr, $parse:expr) => {
        match $parse($raw) {
            Ok(body) => body,
            Err(error) => return super::scim_validation_error(error),
        }
    };
}

pub(crate) mod auxiliary;
mod bulk;
mod complex;
pub(crate) mod custom;
pub(crate) mod enterprise;
mod groups;
mod list;
mod patch_path;
mod root;
mod schemas;
mod users;

pub(crate) use list::{Pagination, PaginationError, pagination_error};
pub(crate) use root::search_root;
mod write;

pub(crate) use bulk::bulk;
pub(crate) use groups::{
    create_group, delete_group, get_group, list_groups, patch_group, replace_group, search_groups,
};
pub(crate) use patch_path::{enterprise_attribute, qualified_attribute};
pub(crate) use schemas::{
    CORE_GROUP_SCHEMA, get_resource_type, get_schema, resource_types, schemas,
    service_provider_config,
};
pub(crate) use users::{
    create_user, delete_user, get_user, list_users, patch_user, replace_user, search_users,
};

use axum::{
    extract::{
        FromRequest, Path, Query, Request,
        rejection::{PathRejection, QueryRejection},
    },
    http::StatusCode,
    response::Response,
};
use qid_core::{error::QidError, util::urn_lexically_eq};
use serde::Deserialize;
use serde_json::Value;

pub(crate) const DEFAULT_LIST_RESULTS: usize = 100;
pub(crate) const MAX_LIST_RESULTS: usize = 200;

/// Extract a parsed SCIM query, discarding Axum's non-SCIM rejection body.
pub(crate) fn scim_query<T>(query: Result<Query<T>, QueryRejection>) -> Option<T> {
    query.ok().map(|Query(query)| query)
}

pub(crate) fn malformed_scim_query_response() -> Response {
    crate::response::scim_error(StatusCode::BAD_REQUEST, "Malformed SCIM query parameter")
}

/// Keep post-extraction validation failures in the SCIM Error envelope.
pub(crate) fn scim_validation_error(error: QidError) -> Response {
    match error {
        QidError::BadRequest { message } => {
            crate::response::scim_error(StatusCode::BAD_REQUEST, &message)
        }
        error => scim_backend_error(error),
    }
}

/// Return the protocol-safe status and detail for backend failures.
pub(crate) fn scim_backend_failure(error: &QidError) -> Option<(StatusCode, &'static str)> {
    match error {
        QidError::Storage { .. } => Some((
            StatusCode::SERVICE_UNAVAILABLE,
            "SCIM service temporarily unavailable",
        )),
        QidError::Internal { .. } => Some((
            StatusCode::INTERNAL_SERVER_ERROR,
            "SCIM request could not be completed",
        )),
        _ => None,
    }
}

/// Keep backend failures in the SCIM Error envelope without exposing internals.
pub(crate) fn scim_backend_error(error: QidError) -> Response {
    match error {
        QidError::UniqueViolation { .. } => crate::response::scim_error_with_type(
            StatusCode::CONFLICT,
            "SCIM resource name already exists",
            Some("uniqueness"),
        ),
        error => match scim_backend_failure(&error) {
            Some((status, detail)) => crate::response::scim_error(status, detail),
            None => qid_http::error_response(error),
        },
    }
}

/// Keep resource-identity conflicts from direct SCIM creates in the protocol envelope.
pub(crate) fn scim_create_error(error: QidError, resource: &str) -> Response {
    match error {
        QidError::Conflict { .. } => crate::response::scim_error_with_type(
            StatusCode::CONFLICT,
            &format!("SCIM {resource} identifier already exists"),
            Some("uniqueness"),
        ),
        error => scim_validation_error(error),
    }
}

/// Return one non-identifying not-found response for missing or realm-hidden resources.
pub(crate) fn scim_not_found_error() -> Response {
    crate::response::scim_error(StatusCode::NOT_FOUND, "SCIM resource not found")
}

/// Keep storage-level not-found failures in the SCIM protocol envelope.
pub(crate) fn scim_resource_error(error: QidError) -> Response {
    match error {
        QidError::NotFound { .. } => scim_not_found_error(),
        error => scim_backend_error(error),
    }
}

/// Extract a JSON SCIM body while keeping parser failures in the SCIM envelope.
pub(crate) struct ScimJson<T>(pub(crate) T);

#[axum::async_trait]
impl<S, T> FromRequest<S> for ScimJson<T>
where
    S: Send + Sync,
    T: serde::de::DeserializeOwned + 'static,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        <qid_core::web::JsonObject<T> as FromRequest<S>>::from_request(req, state)
            .await
            .map(|qid_core::web::JsonObject(body)| Self(body))
            .map_err(scim_validation_error)
    }
}

/// Extract a decoded SCIM path parameter without exposing Axum's plain-text rejection.
pub(crate) fn scim_path<T>(path: Result<Path<T>, PathRejection>) -> Option<T> {
    path.ok().map(|Path(path)| path)
}

pub(crate) fn malformed_scim_path_response() -> Response {
    crate::response::scim_error(StatusCode::BAD_REQUEST, "Malformed SCIM path parameter")
}

pub(crate) fn default_realm() -> String {
    "corp".to_string()
}

pub(crate) fn realm_opt(
    c: Option<&crate::ScimRequestContext>,
    r: Option<String>,
) -> Option<String> {
    c.map(|c| c.realm_id.clone()).or(r)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuxiliaryListQuery {
    #[serde(default = "default_realm")]
    pub(crate) realm: String,
    #[serde(
        default,
        rename = "startIndex",
        deserialize_with = "list::query_page_integer"
    )]
    start_index: Option<usize>,
    #[serde(default, deserialize_with = "list::query_page_integer")]
    count: Option<usize>,
    /// RFC 9865 §4.2 cursor; when present, `startIndex` is ignored.
    #[serde(default)]
    cursor: Option<String>,
}

impl AuxiliaryListQuery {
    pub(crate) fn is_cursor_mode(&self) -> bool {
        self.cursor.is_some()
    }

    pub(crate) fn uses_signed_pagination(&self) -> bool {
        self.is_cursor_mode() || self.count.is_some_and(|count| count > MAX_LIST_RESULTS)
    }

    pub(crate) fn page(&self) -> (usize, usize) {
        list::index_page(self.start_index, self.count)
    }

    fn to_list_query(&self, realm: String) -> ListQuery {
        ListQuery {
            realm,
            start_index: self.start_index,
            count: self.count,
            filter: None,
            cursor: self.cursor.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListQuery {
    #[serde(default = "default_realm")]
    pub(crate) realm: String,
    /// RFC 7644 §3.4.2.4: `startIndex` is the contract; the former
    /// snake-case spelling stays accepted so no client is silently re-paged.
    #[serde(
        default,
        rename = "startIndex",
        alias = "start_index",
        deserialize_with = "list::query_page_integer"
    )]
    pub(crate) start_index: Option<usize>,
    #[serde(default, deserialize_with = "list::query_page_integer")]
    pub(crate) count: Option<usize>,
    #[serde(default)]
    pub(crate) filter: Option<String>,
    /// RFC 9865 §4.2: opaque pagination cursor returned by a previous
    /// call to the same endpoint. When present, `startIndex` is ignored.
    #[serde(default)]
    pub(crate) cursor: Option<String>,
}

/// Return the canonical-looking base of a malformed structured query key.
pub(super) fn structured_query_key_base(name: &str) -> &str {
    name.split(['[', '.', ']'])
        .next()
        .unwrap_or_default()
        .trim()
}

/// Parse the optional hard-delete flag without silently ignoring malformed aliases.
/// Absent means hard-delete: the SCIM resource is removed.
pub(crate) fn parse_hard_delete_query(query: Option<&str>) -> Result<bool, QidError> {
    let mut hard_delete = None;
    for (name, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        if structured_query_key_base(&name) == "hard_delete" && name.as_ref() != "hard_delete" {
            return Err(QidError::BadRequest {
                message: "malformed hard_delete query parameter".into(),
            });
        }
        if name.as_ref() == "hard_delete" {
            if hard_delete.is_some() {
                return Err(QidError::BadRequest {
                    message: "hard_delete query parameter must appear once".into(),
                });
            }
            hard_delete = Some(match value.as_ref() {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(QidError::BadRequest {
                        message: "hard_delete query parameter must be true or false".into(),
                    });
                }
            });
        }
    }
    Ok(hard_delete.unwrap_or(true))
}

#[derive(Debug)]
pub(crate) struct PatchRequest {
    pub(crate) operations: Vec<PatchOperation>,
}

#[derive(Debug, Default)]
pub(crate) enum PatchValue {
    #[default]
    Missing,
    Present(serde_json::Value),
}

impl<'de> Deserialize<'de> for PatchValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        qid_core::web::PreservedValue::deserialize(deserializer).map(|value| Self::Present(value.0))
    }
}

impl PatchValue {
    pub(crate) fn as_ref(&self) -> Option<&serde_json::Value> {
        match self {
            Self::Missing => None,
            Self::Present(value) => Some(value),
        }
    }

    pub(crate) fn into_option(self) -> Option<serde_json::Value> {
        match self {
            Self::Missing => None,
            Self::Present(value) => Some(value),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchOperation {
    pub(crate) op: String,
    #[serde(default)]
    pub(crate) path: Option<String>,
    #[serde(default)]
    pub(crate) value: PatchValue,
}

/// RFC 7644 §3.5.2.1 and §3.5.2.3 require values for Add and Replace.
pub(crate) fn require_patch_value(operation: &PatchOperation) -> Result<(), QidError> {
    if matches!(
        operation.op.to_ascii_lowercase().as_str(),
        "add" | "replace"
    ) && matches!(&operation.value, PatchValue::Missing)
    {
        return Err(QidError::BadRequest {
            message: "SCIM PATCH add and replace operations require a value".into(),
        });
    }
    Ok(())
}

/// SCIM user create/replace payload. There is intentionally no
/// `directory_provider_id` field: ownership is server-owned and never
/// accepted from clients (including inside `enterprise`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateUser {
    #[serde(default)]
    pub(crate) realm: Option<String>,
    #[serde(rename = "externalId")]
    #[serde(default)]
    pub(crate) external_id: Option<String>,
    #[serde(rename = "userName")]
    pub(crate) user_name: String,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_optional_preserved_value"
    )]
    pub(crate) name: Option<serde_json::Value>,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_optional_preserved_value"
    )]
    pub(crate) emails: Option<serde_json::Value>,
    #[serde(
        default,
        rename = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
        deserialize_with = "qid_core::web::deserialize_optional_preserved_value"
    )]
    pub(crate) enterprise: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) active: Option<bool>,
    #[serde(skip)]
    custom: custom::Input,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateGroup {
    #[serde(default, rename = "externalId")]
    pub(crate) external_id: Option<String>,
    #[serde(default)]
    pub(crate) realm: Option<String>,
    #[serde(rename = "displayName")]
    pub(crate) display_name: String,
    #[serde(
        default,
        deserialize_with = "qid_core::web::deserialize_optional_preserved_value"
    )]
    pub(crate) members: Option<serde_json::Value>,
}

pub(super) const DEVICE_METADATA_FIELDS: &[&str] =
    &["manufacturer", "model", "os", "osVersion", "lastSeen"];
const DEVICE_ATTRIBUTES: &[&str] = &[
    "id",
    "realm",
    "schemas",
    "active",
    "externalId",
    "displayName",
    "mudUrl",
    crate::QID_DEVICE_METADATA_SCHEMA,
];

/// SCIM Device create payload. The attribute names are the ones the schema
/// discovery advertises, and an unknown name is rejected instead of dropped.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateDevice {
    #[serde(default)]
    pub(crate) realm: Option<String>,
    /// Optional client-chosen id; the server assigns one when it is absent.
    #[serde(default)]
    pub(crate) id: Option<String>,
    #[serde(default, rename = "schemas")]
    pub(crate) schemas: Option<Vec<String>>,
    pub(crate) active: bool,
    #[serde(default, rename = "externalId")]
    pub(crate) external_id: Option<String>,
    #[serde(default, rename = "displayName")]
    pub(crate) display_name: Option<String>,
    #[serde(default, rename = "mudUrl")]
    pub(crate) mud_url: Option<String>,
    #[serde(
        default,
        rename = "https://github.com/t-koba/qid/scim/schemas/DeviceMetadata"
    )]
    pub(crate) metadata: Option<DeviceMetadata>,
}

/// QID-defined optional Device metadata, distinct from RFC 9944 extensions.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeviceMetadata {
    #[serde(default)]
    pub(crate) manufacturer: Option<String>,
    #[serde(default)]
    pub(crate) model: Option<String>,
    #[serde(default)]
    pub(crate) os: Option<String>,
    #[serde(default, rename = "osVersion")]
    pub(crate) os_version: Option<String>,
    #[serde(default, rename = "lastSeen")]
    pub(crate) last_seen: Option<u64>,
}

/// SCIM EventSubscription create payload. `createdAt` is server-owned, so a
/// supplied value is accepted and ignored.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateEventSubscription {
    #[serde(default)]
    pub(crate) realm: Option<String>,
    /// Optional client-chosen id; the server assigns one when it is absent.
    #[serde(default)]
    pub(crate) id: Option<String>,
    #[serde(default, rename = "schemas")]
    pub(crate) schemas: Option<Vec<String>>,
    /// Server-owned: a supplied value is accepted and ignored.
    #[serde(default, rename = "createdAt")]
    pub(crate) _created_at: Option<u64>,
    #[serde(rename = "callback")]
    pub(crate) callback_url: String,
    #[serde(rename = "eventTypes")]
    pub(crate) event_types: Vec<String>,
    #[serde(default = "default_enabled")]
    pub(crate) enabled: bool,
}

fn default_enabled() -> bool {
    true
}

/// Deserialize a payload that must be a JSON object. A derived struct would
/// otherwise accept a JSON sequence and map it positionally onto its fields.
pub(crate) fn parse_object<T: serde::de::DeserializeOwned>(
    raw: serde_json::Value,
    description: &str,
) -> Result<T, QidError> {
    qid_core::web::require_json_object(&raw, description)?;
    decode(raw, description)
}

fn decode<T: serde::de::DeserializeOwned>(raw: Value, description: &str) -> Result<T, QidError> {
    serde_json::from_value(raw).map_err(|error| QidError::BadRequest {
        message: format!("invalid {description} data: {error}"),
    })
}

/// Canonicalize advertised SCIM attribute names and reject case-insensitive
/// aliases before strict struct decoding. Schema URI keys retain their
/// identifier semantics; unknown names remain for Serde to reject.
fn normalize_scim_attributes(
    raw: &mut Value,
    known: &[&str],
    resource: &str,
) -> Result<(), QidError> {
    let Some(object) = raw.as_object_mut() else {
        return Ok(());
    };
    let mut normalized = serde_json::Map::new();
    for (name, value) in std::mem::take(object) {
        let canonical = known
            .iter()
            .copied()
            .find(|supported| {
                if has_urn_scheme(supported) || supported.contains("://") {
                    schema_id_matches(&name, supported)
                } else {
                    name.eq_ignore_ascii_case(supported)
                }
            })
            .unwrap_or(name.as_str());
        if normalized.contains_key(canonical) {
            return Err(QidError::BadRequest {
                message: format!("duplicate {resource} attributes differing only by case"),
            });
        }
        normalized.insert(canonical.to_owned(), value);
    }
    *object = normalized;
    Ok(())
}

fn remove_server_owned_attributes(raw: &mut Value, include_schemas: bool) {
    if let Some(object) = raw.as_object_mut() {
        object.remove("id");
        object.remove("meta");
        if include_schemas {
            object.remove("schemas");
        }
    }
}

// Move untyped fields out before decoding the typed metadata. Sending an
// arbitrary subtree back through serde_json's Value visitor can mistake a
// real object for its internal arbitrary-precision number representation.
fn take_member(raw: &mut Value, name: &str, position: usize) -> Option<Value> {
    match raw {
        Value::Object(object) => object.remove(name),
        // Other derived request structs still accept positional fields.
        Value::Array(values) => values.get_mut(position).map(std::mem::take),
        _ => None,
    }
}

fn parse_patch_operations(
    raw: &mut Value,
    description: &str,
) -> Result<Vec<PatchOperation>, QidError> {
    let operations = match raw
        .as_object_mut()
        .and_then(|object| object.remove("Operations"))
    {
        None => {
            return Err(QidError::BadRequest {
                message: format!("invalid {description} data: Operations is required"),
            });
        }
        Some(Value::Array(operations)) if !operations.is_empty() => operations,
        Some(Value::Array(_)) => {
            return Err(QidError::BadRequest {
                message: format!("invalid {description} data: Operations must not be empty"),
            });
        }
        Some(_) => {
            return Err(QidError::BadRequest {
                message: format!("invalid {description} data: Operations must be an array"),
            });
        }
    };
    operations
        .into_iter()
        .map(|mut operation| {
            qid_core::web::require_json_object(&operation, "PATCH operation")?;
            normalize_scim_attributes(
                &mut operation,
                &["op", "path", "value"],
                "PatchOp operation",
            )?;
            let value = take_member(&mut operation, "value", 2);
            let mut operation: PatchOperation = decode(operation, description)?;
            operation.value = value.map_or(PatchValue::Missing, PatchValue::Present);
            Ok(operation)
        })
        .collect()
}

const PATCH_OP_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

fn parse_patch(mut raw: Value, description: &str) -> Result<PatchRequest, QidError> {
    if !raw.is_object() {
        return Err(QidError::BadRequest {
            message: format!("invalid {description} data: request must be a JSON object"),
        });
    }
    normalize_scim_attributes(&mut raw, &["schemas", "Operations"], "PatchOp")?;
    let object = raw.as_object().ok_or_else(|| QidError::BadRequest {
        message: format!("invalid {description} data: request must be a JSON object"),
    })?;
    if let Some(name) = object
        .keys()
        .find(|name| !matches!(name.as_str(), "schemas" | "Operations"))
    {
        if has_urn_scheme(name) {
            return Err(unsupported_schema_error());
        }
        return Err(QidError::BadRequest {
            message: format!("invalid {description} data: unsupported field {name}"),
        });
    }
    if object.get("schemas").is_some_and(|schemas| {
        schemas.as_array().is_none_or(|entries| {
            entries.iter().any(|entry| {
                !entry
                    .as_str()
                    .is_some_and(|schema| urn_lexically_eq(schema, PATCH_OP_SCHEMA))
            })
        })
    }) {
        return Err(unsupported_schema_error());
    }
    let operations = parse_patch_operations(&mut raw, description)?;
    Ok(PatchRequest { operations })
}

pub(crate) fn string_value(
    value: Option<serde_json::Value>,
    field: &str,
) -> Result<String, QidError> {
    value
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
        .ok_or_else(|| QidError::BadRequest {
            message: format!("{field} must be a string"),
        })
}

pub(crate) fn bool_value(value: Option<serde_json::Value>, field: &str) -> Result<bool, QidError> {
    value
        .and_then(|value| value.as_bool())
        .ok_or_else(|| QidError::BadRequest {
            message: format!("{field} must be a boolean"),
        })
}

pub(crate) fn unsupported_patch(op: &str, path: &str) -> QidError {
    QidError::BadRequest {
        message: format!("unsupported SCIM PATCH operation {op} {path}"),
    }
}

/// Schemas with implemented User behavior.
pub(crate) const CORE_USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
use crate::ENTERPRISE_USER_SCHEMA;

pub(crate) fn unsupported_schema_error() -> QidError {
    QidError::BadRequest {
        message: "unsupported SCIM schema extension".to_string(),
    }
}

fn has_urn_scheme(value: &str) -> bool {
    value
        .get(..4)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("urn:"))
}

pub(crate) fn reject_unsupported_user_extensions(raw: &serde_json::Value) -> Result<(), QidError> {
    let Some(object) = raw.as_object() else {
        return Ok(());
    };
    if let Some(schemas) = object.get("schemas") {
        let Some(entries) = schemas.as_array() else {
            return Err(unsupported_schema_error());
        };
        for entry in entries {
            let supported = entry.as_str().is_some_and(|id| {
                urn_lexically_eq(id, CORE_USER_SCHEMA)
                    || urn_lexically_eq(id, ENTERPRISE_USER_SCHEMA)
            });
            if !supported {
                return Err(unsupported_schema_error());
            }
        }
    }
    if object
        .keys()
        .any(|key| has_urn_scheme(key) && !urn_lexically_eq(key, ENTERPRISE_USER_SCHEMA))
    {
        return Err(unsupported_schema_error());
    }
    Ok(())
}

/// Validate the raw User payload, canonicalize its advertised names, and
/// strictly deserialize the remaining typed fields.
pub(crate) fn parse_create_user(mut raw: serde_json::Value) -> Result<CreateUser, QidError> {
    qid_core::web::require_json_object(&raw, "user")?;
    normalize_scim_attributes(
        &mut raw,
        &[
            "id",
            "meta",
            "schemas",
            "externalId",
            "userName",
            "name",
            "emails",
            "active",
        ],
        "User",
    )?;
    let custom = raw
        .as_object_mut()
        .map(custom::Input::take)
        .transpose()?
        .unwrap_or_default();
    let name = take_member(&mut raw, "name", 3);
    let emails = take_member(&mut raw, "emails", 4);
    let enterprise = take_member(&mut raw, crate::ENTERPRISE_USER_SCHEMA, 5);
    remove_server_owned_attributes(&mut raw, false);
    let mut req: CreateUser = decode(raw, "user")?;
    req.name = name.filter(|value| !value.is_null());
    req.emails = emails.filter(|value| !value.is_null());
    req.enterprise = enterprise.filter(|value| !value.is_null());
    req.custom = custom;
    Ok(req)
}

pub(crate) fn parse_user_patch(raw: serde_json::Value) -> Result<PatchRequest, QidError> {
    parse_patch(raw, "user patch")
}

// RFC 2141's lexical equivalence applies only to URNs; other SCIM schema URIs
// match their advertised identifier exactly.
fn schema_id_matches(candidate: &str, known: &str) -> bool {
    if has_urn_scheme(known) {
        urn_lexically_eq(candidate, known)
    } else {
        candidate == known
    }
}

/// Reject a `schemas` array that names a schema the endpoint does not
/// implement, so an unsupported schema never reaches storage.
pub(crate) fn reject_unsupported_schemas(
    schemas: Option<&[String]>,
    supported: &[&str],
) -> Result<(), QidError> {
    let Some(entries) = schemas else {
        return Ok(());
    };
    for entry in entries {
        if !supported.iter().any(|id| schema_id_matches(entry, id)) {
            return Err(unsupported_schema_error());
        }
    }
    Ok(())
}

/// Validate the raw Group payload, canonicalize its advertised names, and
/// strictly deserialize the remaining typed fields.
pub(crate) fn parse_create_group(mut raw: serde_json::Value) -> Result<CreateGroup, QidError> {
    qid_core::web::require_json_object(&raw, "group")?;
    normalize_scim_attributes(
        &mut raw,
        &[
            "id",
            "meta",
            "schemas",
            "externalId",
            "displayName",
            "members",
        ],
        "Group",
    )?;
    let members = take_member(&mut raw, "members", 3);
    remove_server_owned_attributes(&mut raw, true);
    let mut group: CreateGroup = decode(raw, "group")?;
    group.members = members.filter(|value| !value.is_null());
    Ok(group)
}

/// Validate the raw Device payload and deserialize it. The advertised
/// attribute names are the only accepted ones.
pub(crate) fn parse_create_device(mut raw: serde_json::Value) -> Result<CreateDevice, QidError> {
    normalize_scim_attributes(&mut raw, DEVICE_ATTRIBUTES, "device")?;
    if let Some(metadata) = raw.get_mut(crate::QID_DEVICE_METADATA_SCHEMA) {
        if !metadata.is_object() {
            return Err(QidError::BadRequest {
                message: "device metadata extension must be a JSON object".to_string(),
            });
        }
        normalize_scim_attributes(metadata, DEVICE_METADATA_FIELDS, "device metadata")?;
    }
    let req: CreateDevice = parse_object(raw, "device")?;
    reject_unsupported_schemas(
        req.schemas.as_deref(),
        &[crate::CORE_DEVICE_SCHEMA, crate::QID_DEVICE_METADATA_SCHEMA],
    )?;
    Ok(req)
}

/// Validate the raw EventSubscription payload and deserialize it. The
/// advertised attribute names are the only accepted ones.
pub(crate) fn parse_create_event_subscription(
    raw: serde_json::Value,
) -> Result<CreateEventSubscription, QidError> {
    let req: CreateEventSubscription = parse_object(raw, "event subscription")?;
    reject_unsupported_schemas(
        req.schemas.as_deref(),
        &[crate::QID_EVENT_SUBSCRIPTION_SCHEMA],
    )?;
    Ok(req)
}

#[cfg(test)]
mod backend_error_tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn body_json(response: Response) -> serde_json::Value {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn backend_failures_use_sanitized_scim_errors() {
        let cases = [
            (
                QidError::Storage {
                    message: "private database endpoint".to_string(),
                },
                StatusCode::SERVICE_UNAVAILABLE,
                "SCIM service temporarily unavailable",
            ),
            (
                QidError::Internal {
                    message: "private signing state".to_string(),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
                "SCIM request could not be completed",
            ),
        ];

        for (error, status, detail) in cases {
            let response = scim_validation_error(error);
            assert_eq!(response.status(), status);
            let body = body_json(response).await;
            assert_eq!(
                body["schemas"],
                serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
            );
            assert_eq!(body["status"], status.as_str());
            assert_eq!(body["detail"], detail);
            assert!(body.to_string().find("private").is_none());
        }
    }

    #[tokio::test]
    async fn resource_backend_errors_use_the_sanitized_mapping() {
        let response = scim_resource_error(QidError::Storage {
            message: "private storage detail".to_string(),
        });
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = body_json(response).await;
        assert_eq!(body["detail"], "SCIM service temporarily unavailable");
        assert!(!body.to_string().contains("private storage detail"));
    }

    #[test]
    fn other_errors_keep_the_existing_authentication_challenge() {
        let response = scim_backend_error(QidError::Unauthorized {
            message: "invalid_token".to_string(),
        });
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().contains_key("www-authenticate"));
    }
}
