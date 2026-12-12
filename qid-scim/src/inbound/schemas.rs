use axum::{
    Json,
    extract::{
        Extension, Path, Query, RawQuery, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::StatusCode,
    response::{IntoResponse, Response},
};
use qid_core::state::SharedState;
use qid_storage::prelude::Repository;
use serde_json::{Value, json};
use std::sync::Arc;

use super::{
    CORE_USER_SCHEMA, DEFAULT_LIST_RESULTS, MAX_LIST_RESULTS, bulk::bulk_limits, custom,
    enterprise, malformed_scim_query_response, schema_id_matches, scim_query,
};
use crate::{
    CORE_DEVICE_SCHEMA, ENTERPRISE_USER_SCHEMA, QID_DEVICE_METADATA_SCHEMA,
    QID_EVENT_SUBSCRIPTION_SCHEMA, ScimRequestContext, response::scim_error, scoped_realm,
};

pub(crate) const CORE_GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const SCHEMA_RESOURCE_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";
const RESOURCE_TYPE_RESOURCE_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";

#[derive(serde::Deserialize)]
pub(crate) struct DiscoveryQuery {
    #[serde(default = "super::default_realm")]
    realm: String,
}

impl DiscoveryQuery {
    fn realm(self, context: Option<Extension<ScimRequestContext>>) -> String {
        scoped_realm(context.as_ref().map(|ext| &ext.0), self.realm)
    }
}

fn discovery_query_error(query: Option<&str>) -> Option<Response> {
    let malformed_realm_key = url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .any(|(name, _)| {
            let name = name.as_ref();
            name != "realm"
                && name.find(['[', '.', ']']).is_some()
                && super::structured_query_key_base(name) == "realm"
        });
    malformed_realm_key.then(|| {
        scim_error(
            StatusCode::BAD_REQUEST,
            "Malformed SCIM realm query parameter",
        )
    })
}

fn attr(name: &str, ty: &str, multi: bool, required: bool) -> Value {
    json!({"name": name, "type": ty, "multiValued": multi, "required": required})
}

fn filter_string_attr(name: &str, required: bool, case_exact: bool) -> Value {
    let mut definition = attr(name, "string", false, required);
    definition["caseExact"] = case_exact.into();
    definition
}

fn mutable_default_attr(name: &str, ty: &str, required: bool, case_exact: Option<bool>) -> Value {
    let mut definition = attr(name, ty, false, required);
    definition["mutability"] = "readWrite".into();
    definition["returned"] = "default".into();
    if let Some(case_exact) = case_exact {
        definition["caseExact"] = case_exact.into();
    }
    definition
}

/// A server-owned attribute: it is returned to clients, and a value supplied
/// in a request is accepted and ignored.
fn read_only_attr(name: &str, ty: &str, multi: bool, required: bool) -> Value {
    let mut definition = attr(name, ty, multi, required);
    definition["mutability"] = "readOnly".into();
    definition["returned"] = "default".into();
    definition
}

/// The advertised `name` subattributes and their JSON types. This table owns
/// the vocabulary: the discovery document and the write validator both read
/// it, so the two cannot drift apart.
pub(crate) const NAME_SUBATTRIBUTES: [(&str, &str); 6] = [
    ("formatted", "string"),
    ("familyName", "string"),
    ("givenName", "string"),
    ("middleName", "string"),
    ("honorificPrefix", "string"),
    ("honorificSuffix", "string"),
];

/// The advertised `emails` subattributes and their JSON types.
pub(crate) const EMAIL_SUBATTRIBUTES: [(&str, &str); 4] = [
    ("value", "string"),
    ("display", "string"),
    ("type", "string"),
    ("primary", "boolean"),
];

pub(super) const MEMBER_SUBATTRIBUTES: [(&str, &str); 2] =
    [("value", "string"), ("type", "string")];

fn complex(name: &str, multi: bool, table: &[(&str, &str)]) -> Value {
    let subs = table
        .iter()
        .map(|(sub, ty)| attr(sub, ty, false, false))
        .collect::<Vec<_>>();
    json!({"name": name, "type": "complex", "multiValued": multi, "required": false, "subAttributes": subs})
}

fn manager_definition() -> Value {
    let mut definition = complex(enterprise::MANAGER, false, &enterprise::FIELDS);
    definition["mutability"] = "readWrite".into();
    definition["returned"] = "default".into();
    definition["uniqueness"] = "none".into();
    if let Some(subs) = definition["subAttributes"].as_array_mut() {
        for sub in subs {
            sub["mutability"] = if sub["name"] == enterprise::DISPLAY_NAME {
                "readOnly"
            } else {
                "readWrite"
            }
            .into();
            sub["returned"] = "default".into();
            sub["uniqueness"] = "none".into();
            if sub["type"] == "reference" {
                sub["referenceTypes"] = json!(["User"]);
            } else {
                // RFC 7643 erratum 8472 corrects manager.value to caseExact true.
                sub["caseExact"] = (sub["name"] == "value").into();
            }
        }
    }
    definition
}

pub(crate) async fn service_provider_config<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    context: Option<Extension<ScimRequestContext>>,
) -> impl IntoResponse {
    let (max_operations, max_payload_size) =
        bulk_limits(&state, context.as_ref().map(|ext| ext.realm_id.as_str()));
    Json(json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": { "supported": true },
        "bulk": { "supported": true, "maxOperations": max_operations, "maxPayloadSize": max_payload_size },
        "filter": { "supported": true, "maxResults": MAX_LIST_RESULTS },
        // RFC 9865 capabilities are provider-wide: cursors are implemented for
        // Users/Groups as well as the auxiliary Device/EventSubscription lists.
        "pagination": {
            "cursor": true,
            "index": true,
            "defaultPaginationMethod": "index",
            "defaultPageSize": DEFAULT_LIST_RESULTS,
            "maxPageSize": MAX_LIST_RESULTS
        },
        "changePassword": { "supported": false },
        "sort": { "supported": true },
        "etag": { "supported": true },
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "OAuth Bearer Token",
            "description": "OAuth 2.0 Bearer Token authentication as defined by RFC 6750.",
            "specUri": "https://www.rfc-editor.org/rfc/rfc6750"
        }]
    }))
}

pub(crate) async fn schemas<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    context: Option<Extension<ScimRequestContext>>,
    RawQuery(raw): RawQuery,
    query: Result<Query<DiscoveryQuery>, QueryRejection>,
) -> Response {
    let Some(query) = scim_query(query) else {
        return malformed_scim_query_response();
    };
    if let Some(error) = discovery_query_error(raw.as_deref()) {
        return error;
    }
    discovery_list(schema_definitions(
        custom::configured(&state, &query.realm(context)),
        None,
    ))
    .into_response()
}

pub(crate) async fn get_schema<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    context: Option<Extension<ScimRequestContext>>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(raw): RawQuery,
    query: Result<Query<DiscoveryQuery>, QueryRejection>,
) -> Response {
    let Some(id) = super::scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    let Some(query) = scim_query(query) else {
        return malformed_scim_query_response();
    };
    if let Some(error) = discovery_query_error(raw.as_deref()) {
        return error;
    }
    // Path decodes the matched segment once, retaining any URI escapes in the schema ID.
    discovery_entry(
        schema_definitions(custom::configured(&state, &query.realm(context)), Some(&id)),
        "SCIM schema not found",
    )
}

pub(crate) async fn resource_types<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    context: Option<Extension<ScimRequestContext>>,
    RawQuery(raw): RawQuery,
    query: Result<Query<DiscoveryQuery>, QueryRejection>,
) -> Response {
    let Some(query) = scim_query(query) else {
        return malformed_scim_query_response();
    };
    if let Some(error) = discovery_query_error(raw.as_deref()) {
        return error;
    }
    discovery_list(resource_type_definitions(
        custom::configured(&state, &query.realm(context)),
        None,
    ))
    .into_response()
}

pub(crate) async fn get_resource_type<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    context: Option<Extension<ScimRequestContext>>,
    path: Result<Path<String>, PathRejection>,
    RawQuery(raw): RawQuery,
    query: Result<Query<DiscoveryQuery>, QueryRejection>,
) -> Response {
    let Some(id) = super::scim_path(path) else {
        return super::malformed_scim_path_response();
    };
    let Some(query) = scim_query(query) else {
        return malformed_scim_query_response();
    };
    if let Some(error) = discovery_query_error(raw.as_deref()) {
        return error;
    }
    discovery_entry(
        resource_type_definitions(custom::configured(&state, &query.realm(context)), Some(&id)),
        "SCIM resource type not found",
    )
}

fn discovery_list(definitions: impl Iterator<Item = Value>) -> Json<Value> {
    let resources: Vec<_> = definitions.collect();
    Json(json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": resources.len(),
        "Resources": resources,
    }))
}

fn discovery_entry(mut definitions: impl Iterator<Item = Value>, missing: &str) -> Response {
    match definitions.next() {
        Some(definition) => Json(definition).into_response(),
        None => scim_error(StatusCode::NOT_FOUND, missing),
    }
}

type BuiltinSchema = (&'static str, &'static str, &'static str, fn() -> Value);

// Advertise only implemented subsets, not full RFC attribute sets. Select by
// ID before building JSON so a lookup renders only the requested definition.
fn schema_definitions(
    configured: &custom::Schemas,
    requested: Option<&str>,
) -> impl Iterator<Item = Value> {
    let builtins: &[BuiltinSchema] = &[
        (CORE_USER_SCHEMA, "User", "User Account", || {
            json!([
                filter_string_attr("userName", true, false),
                filter_string_attr("externalId", false, true),
                attr("active", "boolean", false, false),
                complex("name", false, &NAME_SUBATTRIBUTES),
                complex("emails", true, &EMAIL_SUBATTRIBUTES),
            ])
        }),
        (CORE_GROUP_SCHEMA, "Group", "Group", || {
            let mut members = complex("members", true, &MEMBER_SUBATTRIBUTES);
            let value = &mut members["subAttributes"][0];
            value["caseExact"] = false.into();
            value["mutability"] = "immutable".into();
            members["subAttributes"][1]["canonicalValues"] = json!(["User", "Group", "Device"]);
            json!([
                filter_string_attr("externalId", false, true),
                filter_string_attr("displayName", true, false),
                members,
            ])
        }),
        (
            ENTERPRISE_USER_SCHEMA,
            "EnterpriseUser",
            "Enterprise User",
            || {
                json!([
                    filter_string_attr("employeeNumber", false, false),
                    filter_string_attr("costCenter", false, false),
                    filter_string_attr("organization", false, false),
                    filter_string_attr("division", false, false),
                    filter_string_attr("department", false, false),
                    manager_definition(),
                ])
            },
        ),
        (
            CORE_DEVICE_SCHEMA,
            "Device",
            "Device (RFC 9944 core subset)",
            || {
                json!([
                    mutable_default_attr("active", "boolean", true, None),
                    mutable_default_attr("displayName", "string", false, Some(false)),
                    mutable_default_attr("externalId", "string", false, Some(true)),
                    mutable_default_attr("mudUrl", "string", false, Some(true)),
                ])
            },
        ),
        (
            QID_DEVICE_METADATA_SCHEMA,
            "DeviceMetadata",
            "QID Device metadata",
            || {
                json!([
                    mutable_default_attr("manufacturer", "string", false, Some(false)),
                    mutable_default_attr("model", "string", false, Some(false)),
                    mutable_default_attr("os", "string", false, Some(false)),
                    mutable_default_attr("osVersion", "string", false, Some(false)),
                    mutable_default_attr("lastSeen", "integer", false, None),
                ])
            },
        ),
        (
            QID_EVENT_SUBSCRIPTION_SCHEMA,
            "EventSubscription",
            "Event subscription (implemented subset)",
            || {
                let mut event_types = attr("eventTypes", "string", true, true);
                // Event names are identifiers matched exactly by delivery.
                event_types["caseExact"] = true.into();
                json!([
                    attr("callback", "string", false, true),
                    event_types,
                    attr("enabled", "boolean", false, false),
                    read_only_attr("createdAt", "integer", false, false),
                ])
            },
        ),
    ];
    let matches = move |id: &str| requested.is_none_or(|wanted| schema_id_matches(wanted, id));
    builtins
        .iter()
        .filter(move |(id, ..)| matches(id))
        .map(|(id, name, description, attributes)| {
            schema_definition(id, name, description, attributes())
        })
        .chain(
            configured
                .iter()
                .filter(move |schema| matches(&schema.id))
                .map(custom_schema_definition),
        )
}

fn custom_schema_definition(schema: &qid_core::config::CustomScimSchemaConfig) -> Value {
    let attributes = schema
        .attributes
        .iter()
        .map(|attr| {
            json!({
                "name": attr.name, "type": attr.r#type, "multiValued": attr.multi_valued,
                "required": attr.required, "caseExact": attr.case_exact,
                "mutability": attr.mutability(), "returned": attr.returned(),
            })
        })
        .collect();
    schema_definition(&schema.id, &schema.name, &schema.description, attributes)
}

fn schema_definition(id: &str, name: &str, description: &str, attributes: Value) -> Value {
    json!({
        "schemas": [SCHEMA_RESOURCE_SCHEMA],
        "id": id,
        "name": name,
        "description": description,
        "attributes": attributes
    })
}

fn resource_type_definitions(
    configured: &custom::Schemas,
    requested: Option<&str>,
) -> impl Iterator<Item = Value> {
    [
        (
            "User",
            "/Users",
            CORE_USER_SCHEMA,
            Some(ENTERPRISE_USER_SCHEMA),
        ),
        ("Group", "/Groups", CORE_GROUP_SCHEMA, None),
        (
            "Device",
            "/Devices",
            CORE_DEVICE_SCHEMA,
            // This is a QID extension, not an RFC 9944 registered extension.
            Some(QID_DEVICE_METADATA_SCHEMA),
        ),
        (
            "EventSubscription",
            "/EventSubscriptions",
            QID_EVENT_SUBSCRIPTION_SCHEMA,
            None,
        ),
    ]
    .into_iter()
    .filter(move |(id, ..)| requested.is_none_or(|wanted| wanted == *id))
    .map(|(id, endpoint, schema, builtin_extension)| {
        let mut definition = json!({
            "schemas": [RESOURCE_TYPE_RESOURCE_SCHEMA],
            "id": id,
            "name": id,
            "endpoint": endpoint,
            "schema": schema
        });
        if let Some(builtin) = builtin_extension {
            let extension = |schema: &str| json!({"schema": schema, "required": false});
            let mut extensions = vec![extension(builtin)];
            if schema == CORE_USER_SCHEMA {
                extensions.extend(
                    configured
                        .iter()
                        .map(|schema| extension(schema.id.as_str())),
                );
            }
            definition["schemaExtensions"] = json!(extensions);
        }
        definition
    })
}
