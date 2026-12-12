//! SCIM 2.0 response helpers.

pub(crate) mod negotiation;

use axum::{
    Json,
    http::{
        HeaderMap, StatusCode,
        header::{CONTENT_LOCATION, ETAG, IF_MATCH, IF_NONE_MATCH, LOCATION, VARY},
    },
    response::IntoResponse,
};
use base64::Engine;
use qid_core::{
    config::ScimProtocolConfig,
    error::{QidError, QidResult},
    models::{ScimGroup, ScimUser},
};

use crate::{
    ENTERPRISE_USER_SCHEMA,
    inbound::{custom::Projection, enterprise},
};
use qid_storage::ScimResourceCursor;

pub(crate) fn list_response_body(
    total: usize,
    offset: usize,
    resources: Vec<serde_json::Value>,
) -> serde_json::Value {
    serde_json::json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": total,
        "startIndex": offset + 1,
        "itemsPerPage": resources.len(),
        "Resources": resources
    })
}

/// RFC 9865 §4.2 opaque pagination cursor. The cursor encodes the logical
/// next-page offset and a fingerprint of the collection, resolved realm, and
/// filter; cross-resource pages also carry an indexed seek key. The cursor is
/// HMAC-signed to prevent tampering.
/// Returns an internal error if the cursor MAC cannot be initialized.
pub fn encode_cursor(
    secret: &[u8],
    start_index: usize,
    count: usize,
    scope_fingerprint: &str,
) -> QidResult<String> {
    encode_cursor_state(secret, start_index, count, scope_fingerprint, None)
}

pub(crate) fn encode_cursor_after(
    secret: &[u8],
    start_index: usize,
    count: usize,
    scope_fingerprint: &str,
    after: &ScimResourceCursor,
) -> QidResult<String> {
    encode_cursor_state(secret, start_index, count, scope_fingerprint, Some(after))
}

fn encode_cursor_state(
    secret: &[u8],
    start_index: usize,
    count: usize,
    scope_fingerprint: &str,
    after: Option<&ScimResourceCursor>,
) -> QidResult<String> {
    let mut payload = serde_json::json!({
        "s": start_index,
        "c": count,
        "scope": scope_fingerprint,
        "v": SCIM_CURSOR_VERSION,
    });
    if let Some(after) = after {
        payload["after"] = serde_json::json!({
            "id": &after.id,
            "type": after.type_rank,
        });
    }
    let body =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    let tag = compute_scim_tag(secret, b"", &body)?;
    Ok(format!("{SCIM_CURSOR_PREFIX}{body}.{tag}"))
}

pub fn decode_cursor(
    secret: &[u8],
    cursor: &str,
    expected_scope_fingerprint: &str,
) -> Option<CursorState> {
    let body_and_tag = cursor.strip_prefix(SCIM_CURSOR_PREFIX)?;
    let (body, tag) = body_and_tag.split_once('.')?;
    if !qid_core::util::constant_time_eq(
        compute_scim_tag(secret, b"", body).ok()?.as_bytes(),
        tag.as_bytes(),
    ) {
        return None;
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body)
        .ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let version = value.get("v")?.as_u64()?;
    if version != SCIM_CURSOR_VERSION {
        return None;
    }
    if value.get("scope")?.as_str()? != expected_scope_fingerprint {
        return None;
    }
    let start = usize::try_from(value.get("s")?.as_u64()?).ok()?;
    start.checked_add(1)?; // The response presents this as a one-based startIndex.
    let count = usize::try_from(value.get("c")?.as_u64()?).ok()?;
    let after = if let Some(after) = value.get("after") {
        let id = after.get("id")?.as_str()?.to_owned();
        let type_rank = u8::try_from(after.get("type")?.as_u64()?).ok()?;
        if type_rank > 3 {
            return None;
        }
        Some(ScimResourceCursor { id, type_rank })
    } else {
        None
    };
    Some(CursorState {
        start,
        count,
        after,
    })
}

pub struct CursorState {
    pub start: usize,
    pub count: usize,
    pub after: Option<ScimResourceCursor>,
}

const SCIM_CURSOR_PREFIX: &str = "scim-cursor-v2-";
const SCIM_CURSOR_VERSION: u64 = 2;

fn compute_scim_tag(secret: &[u8], domain: &[u8], body: &str) -> QidResult<String> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|error| QidError::Internal {
        message: format!("SCIM HMAC initialization failed: {error}"),
    })?;
    mac.update(domain);
    mac.update(body.as_bytes());
    let result = mac.finalize().into_bytes();
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(result))
}

/// Fingerprint the cursor scope using byte lengths to separate its fields.
pub(crate) fn cursor_scope_fingerprint(
    collection: &str,
    realm: &str,
    filter: Option<&str>,
    scope_fields: Option<[&str; 2]>,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update([u8::from(filter.is_some())]);
    for field in [collection, realm, filter.unwrap_or("")]
        .into_iter()
        .chain(scope_fields.into_iter().flatten())
    {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize())
}

// Item, .search and Bulk requests use the same mount path as the collection.
pub(crate) fn parent_path(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

pub(crate) fn resource_location(collection: &str, id: &str) -> String {
    // Never emit a network-path reference, even with a mount starting with //.
    let mut location = if collection.starts_with("//") {
        format!("/.{collection}/")
    } else {
        format!("{collection}/")
    };
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for (index, byte) in id.bytes().enumerate() {
        // Encode dot segments and the literal .search route as resource IDs.
        let literal_dot = byte == b'.' && !(index == 0 && matches!(id, "." | ".." | ".search"));
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'~') || literal_dot {
            location.push(char::from(byte));
        } else {
            location.push('%');
            location.push(char::from(HEX[usize::from(byte >> 4)]));
            location.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    location
}

pub(crate) fn resource_response(
    status: StatusCode,
    location: &str,
    etag: String,
    value: serde_json::Value,
) -> axum::response::Response {
    let headers = if status == StatusCode::CREATED {
        Some([(LOCATION, location)])
    } else {
        None
    };
    (
        status,
        [(CONTENT_LOCATION, location), (ETAG, &etag)],
        headers,
        Json(value),
    )
        .into_response()
}

pub(crate) fn scim_group_response(
    status: StatusCode,
    group: ScimGroup,
    location: &str,
    projection: &Projection,
) -> axum::response::Response {
    let (etag, value) = scim_group(group, location);
    resource_response(status, location, etag, projection.project_group(value))
}

/// Derive a stable weak validator from the full representation before
/// `meta.version` is added.
pub(crate) fn versioned_scim_resource(
    mut value: serde_json::Value,
    resource_type: &str,
    location: &str,
) -> (String, serde_json::Value) {
    value["meta"] = serde_json::json!({"resourceType": resource_type, "location": location});
    let etag = weak_etag(&value);
    value["meta"]["version"] = serde_json::Value::String(etag.clone());
    (etag, value)
}

pub(crate) fn check_if_match(
    headers: &HeaderMap,
    current_version: &str,
) -> Result<(), &'static str> {
    match qid_http::combined_header_value(headers, &IF_MATCH, ", ") {
        Ok(Some(value)) => check_resource_version(&value, current_version),
        Ok(None) => Ok(()),
        Err(_) => Err("invalid If-Match header"),
    }
}

pub(crate) fn check_if_none_match(
    headers: &HeaderMap,
    current_version: &str,
) -> Result<bool, &'static str> {
    match qid_http::combined_header_value(headers, &IF_NONE_MATCH, ", ") {
        Ok(Some(value)) => {
            let value = value.trim();
            if value == "*" {
                return Ok(true);
            }
            let current_tag = weak_tag(current_version);
            let candidates =
                parse_entity_tag_list(value).map_err(|_| "invalid If-None-Match header")?;
            Ok(candidates
                .iter()
                .any(|candidate| weak_tag(candidate) == current_tag))
        }
        Ok(None) => Ok(false),
        Err(_) => Err("invalid If-None-Match header"),
    }
}

fn weak_tag(tag: &str) -> &str {
    tag.strip_prefix("W/").unwrap_or(tag)
}

pub(crate) fn not_modified_response(etag: &str, location: &str) -> axum::response::Response {
    (
        StatusCode::NOT_MODIFIED,
        [(ETAG, etag), (CONTENT_LOCATION, location), (VARY, "Accept")],
    )
        .into_response()
}

/// Shared matching rules for individual If-Match and Bulk version preconditions.
pub(crate) fn check_resource_version(
    value: &str,
    current_version: &str,
) -> Result<(), &'static str> {
    let value = value.trim();
    if value == "*" {
        return Ok(());
    }
    if parse_entity_tag_list(value)?.contains(&current_version) {
        Ok(())
    } else {
        Err("SCIM resource version mismatch")
    }
}

/// Parse a complete `#entity-tag` list. A comma inside an opaque tag is data,
/// and the wildcard is only valid as the whole condition (RFC 9110 §13.1.1).
fn parse_entity_tag_list(value: &str) -> Result<Vec<&str>, &'static str> {
    const INVALID: &str = "invalid If-Match header";
    let bytes = value.as_bytes();
    let mut tags = Vec::new();
    let mut index = 0;
    loop {
        while bytes
            .get(index)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
        {
            index += 1;
        }
        if index == bytes.len() {
            return Ok(tags);
        }
        if bytes[index] == b',' {
            index += 1;
            continue;
        }
        let start = index;
        if bytes[index..].starts_with(b"W/") {
            index += 2;
        }
        if bytes.get(index) != Some(&b'"') {
            return Err(INVALID);
        }
        index += 1;
        while let Some(&byte) = bytes.get(index) {
            if byte == b'"' {
                break;
            }
            if !(byte == 0x21 || (0x23..=0x7e).contains(&byte) || byte >= 0x80) {
                return Err(INVALID);
            }
            index += 1;
        }
        if bytes.get(index) != Some(&b'"') {
            return Err(INVALID);
        }
        index += 1;
        tags.push(&value[start..index]);
        while bytes
            .get(index)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
        {
            index += 1;
        }
        match bytes.get(index) {
            None => return Ok(tags),
            Some(b',') => index += 1,
            Some(_) => return Err(INVALID),
        }
    }
}

pub(crate) fn precondition_failed(detail: &str) -> axum::response::Response {
    scim_error(StatusCode::PRECONDITION_FAILED, detail)
}

pub(crate) fn scim_error(status: StatusCode, detail: &str) -> axum::response::Response {
    scim_error_with_type(status, detail, None)
}

pub(crate) fn scim_error_with_type(
    status: StatusCode,
    detail: &str,
    scim_type: Option<&str>,
) -> axum::response::Response {
    (
        status,
        Json(scim_error_body(status.as_str(), detail, scim_type)),
    )
        .into_response()
}

pub(crate) fn scim_error_body(
    status: &str,
    detail: &str,
    scim_type: Option<&str>,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
        "detail": detail,
        "status": status
    });
    if let Some(scim_type) = scim_type {
        body["scimType"] = scim_type.into();
    }
    body
}

/// Sanitized enterprise projection for SCIM responses and ETags.
///
/// `enterprise_json` is SCIM client-writable and must never act as authority
/// for the deprovision timestamp. Strip any client-supplied or legacy
/// `deprovisioned_at` marker, then project the server-owned
/// `ScimUser.deprovisioned_at` when present. When the authority is `None`,
/// no forged or legacy value is exposed.
pub(crate) fn projected_enterprise_json(user: &ScimUser) -> serde_json::Value {
    let mut enterprise = user.enterprise_json.clone();
    if !enterprise.is_object() {
        enterprise = serde_json::json!({});
    }
    enterprise::normalize_stored(&mut enterprise);
    if let Some(object) = enterprise.as_object_mut() {
        object.remove("deprovisioned_at");
        if let Some(deprovisioned_at) = user.deprovisioned_at {
            object.insert(
                "deprovisioned_at".to_string(),
                serde_json::Value::Number(deprovisioned_at.into()),
            );
        }
    }
    enterprise
}

/// Remove a client-supplied or legacy `deprovisioned_at` marker from stored
/// `enterprise_json`. The authoritative timestamp lives only in
/// `ScimUser.deprovisioned_at`; storage must never persist a forged value.
pub(crate) fn strip_stored_enterprise_marker(enterprise_json: &mut serde_json::Value) {
    if let Some(object) = enterprise_json.as_object_mut() {
        object.remove("deprovisioned_at");
    }
}

pub(crate) fn scim_user(
    user: ScimUser,
    protocol: Option<&ScimProtocolConfig>,
    projection: &Projection,
    location: &str,
) -> (String, serde_json::Value) {
    let version = scim_user_version(&user, protocol, location);
    let extensions = protocol
        .map(|scim| projection.project(&scim.custom_schemas, &user))
        .unwrap_or_default();
    let enterprise = projected_enterprise_json(&user);
    let mut schemas = vec![crate::inbound::CORE_USER_SCHEMA.to_owned()];
    let mut value = serde_json::json!({
        "id": user.id,
        "userName": user.user_name,
        "active": user.active,
        "name": user.name_json,
        "emails": user.emails_json,
        "meta": { "resourceType": "User", "version": version, "location": location }
    });
    if let Some(external_id) = user.external_id {
        value["externalId"] = serde_json::Value::String(external_id);
    }
    if enterprise.as_object().is_some_and(|obj| !obj.is_empty()) {
        schemas.push(ENTERPRISE_USER_SCHEMA.to_owned());
        value[ENTERPRISE_USER_SCHEMA] = enterprise;
    }
    for (schema, extension) in extensions {
        value[&schema] = extension;
        schemas.push(schema);
    }
    value["schemas"] = serde_json::json!(schemas);
    let schemas = protocol.map_or(&[][..], |scim| scim.custom_schemas.as_slice());
    (version, projection.project_resource(value, schemas))
}

pub(crate) fn scim_group(group: ScimGroup, location: &str) -> (String, serde_json::Value) {
    let version = scim_group_version(&group, location);
    let mut value = serde_json::json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        "id": group.id,
        "displayName": group.display_name,
        "members": group.members_json,
        "meta": { "resourceType": "Group", "version": version, "location": location }
    });
    if let Some(id) = group.external_id {
        value["externalId"] = serde_json::Value::String(id);
    }
    (version, value)
}

// User and Group validators also track non-projected state and the realm.
pub(crate) fn scim_user_version(
    user: &ScimUser,
    protocol: Option<&ScimProtocolConfig>,
    location: &str,
) -> String {
    let material = serde_json::json!({
        "id": user.id,
        "realm_id": user.realm_id,
        "location": location,
        "external_id": user.external_id,
        "user_name": user.user_name,
        "name": user.name_json,
        "emails": user.emails_json,
        "enterprise": projected_enterprise_json(user),
        "active": user.active
    });
    // Include non-returned changes in the version, but do not expose an
    // unkeyed guessing oracle for write-only values.
    if !user.custom_attributes.is_empty()
        && let Some(key) = protocol.and_then(|scim| scim.cursor_secret.as_deref())
    {
        let body = canonical_json_value(&serde_json::json!([&material, &user.custom_attributes]))
            .to_string();
        if let Ok(tag) = compute_scim_tag(key.as_bytes(), b"qid-scim-user-version-v1\0", &body) {
            return format!("W/\"{tag}\"");
        }
    }
    weak_etag(&material)
}

pub(crate) fn scim_group_version(group: &ScimGroup, location: &str) -> String {
    let material = serde_json::json!({
        "id": group.id,
        "realm_id": group.realm_id,
        "location": location,
        "external_id": group.external_id,
        "display_name": group.display_name,
        "members": group.members_json
    });
    weak_etag(&material)
}

/// Sort object members recursively before hashing: JSON object order is not
/// semantic, and workspace feature unification may enable `serde_json`'s
/// insertion-order-preserving map implementation.
fn canonical_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => {
            let mut keys: Vec<_> = object.keys().collect();
            keys.sort_unstable();
            let mut canonical = serde_json::Map::new();
            for key in keys {
                canonical.insert(key.clone(), canonical_json_value(&object[key]));
            }
            serde_json::Value::Object(canonical)
        }
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.iter().map(canonical_json_value).collect())
        }
        _ => value.clone(),
    }
}

fn weak_etag(value: &serde_json::Value) -> String {
    format!(
        "W/\"{}\"",
        qid_core::util::sha256_base64url(canonical_json_value(value).to_string())
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "/scim/v2/Users/user-1";

    #[test]
    fn scim_user_response_never_exposes_directory_provider_id() {
        let user = ScimUser {
            id: "user-1".to_string(),
            realm_id: "corp".to_string(),
            external_id: Some("uid=alice,dc=example,dc=com".to_string()),
            user_name: "alice@example.com".to_string(),
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: serde_json::json!({
                "source": "urn:qid:directory:ldap",
                "department": "Platform",
            }),
            custom_attributes: Default::default(),
            directory_provider_id: Some("ad-main".to_string()),
            deprovisioned_at: None,
            active: true,
        };
        let body = scim_user(user, None, &Default::default(), USER).1;
        assert_eq!(body["userName"], "alice@example.com");
        // Server-owned ownership stays out of the wire projection, even when set.
        assert!(body.get("directory_provider_id").is_none());
        assert!(body.get("directoryProviderId").is_none());
        assert_eq!(body[ENTERPRISE_USER_SCHEMA]["department"], "Platform");
    }

    fn lifecycle_user(deprovisioned_at: Option<u64>, enterprise: serde_json::Value) -> ScimUser {
        ScimUser {
            id: "user-1".to_string(),
            realm_id: "corp".to_string(),
            external_id: None,
            user_name: "alice@example.com".to_string(),
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: enterprise,
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at,
            active: true,
        }
    }

    #[test]
    fn if_match_rejects_mixed_wildcards_and_quoted_commas() {
        let version = "W/\"current\"";
        assert_eq!(
            check_resource_version("*, W/\"current\"", version),
            Err("invalid If-Match header")
        );
        assert_eq!(
            check_resource_version("W/\"current\", *", version),
            Err("invalid If-Match header")
        );
        assert_eq!(
            check_resource_version("W/\"a,b\", W/\"current\"", version),
            Ok(())
        );
        assert_eq!(
            check_resource_version("W/\"a,b\"", "W/\"a\""),
            Err("SCIM resource version mismatch")
        );
        assert_eq!(check_resource_version("*", version), Ok(()));
        assert_eq!(
            check_resource_version(" , W/\"current\", ", version),
            Ok(())
        );
    }

    #[test]
    fn etags_ignore_object_member_order_recursively() {
        let first = serde_json::json!({
            "outer": {"z": 1, "a": 2},
            "items": [{"y": 3, "x": 4}]
        });
        let second = serde_json::json!({
            "items": [{"x": 4, "y": 3}],
            "outer": {"a": 2, "z": 1}
        });
        assert_eq!(weak_etag(&first), weak_etag(&second));
    }

    #[test]
    fn keyed_user_versions_ignore_nested_custom_member_order() {
        use std::collections::BTreeMap;

        let protocol = ScimProtocolConfig {
            cursor_secret: Some("test-secret".to_string()),
            ..Default::default()
        };
        let mut first = lifecycle_user(None, serde_json::json!({}));
        first.custom_attributes = BTreeMap::from([(
            "urn:test".to_string(),
            BTreeMap::from([("profile".to_string(), serde_json::json!({"z": 1, "a": 2}))]),
        )]);
        let mut second = first.clone();
        second
            .custom_attributes
            .get_mut("urn:test")
            .unwrap()
            .insert("profile".to_string(), serde_json::json!({"a": 2, "z": 1}));

        assert_eq!(
            scim_user_version(&first, Some(&protocol), USER),
            scim_user_version(&second, Some(&protocol), USER)
        );
    }

    #[test]
    fn enterprise_projection_hides_forged_marker_when_authority_is_none() {
        let user = lifecycle_user(
            None,
            serde_json::json!({ "department": "Platform", "deprovisioned_at": 1_050 }),
        );
        let body = scim_user(user, None, &Default::default(), USER).1;
        let enterprise = &body[ENTERPRISE_USER_SCHEMA];
        assert_eq!(enterprise["department"], "Platform");
        assert!(enterprise.get("deprovisioned_at").is_none());
        // Forged marker must not affect the version either.
        let forged_version = scim_user_version(
            &lifecycle_user(
                None,
                serde_json::json!({ "department": "Platform", "deprovisioned_at": 9_999 }),
            ),
            None,
            USER,
        );
        let clean_version = scim_user_version(
            &lifecycle_user(None, serde_json::json!({ "department": "Platform" })),
            None,
            USER,
        );
        assert_eq!(forged_version, clean_version);
    }

    #[test]
    fn enterprise_projection_uses_trusted_timestamp_when_authority_is_some() {
        let user = lifecycle_user(
            Some(1_050),
            serde_json::json!({ "department": "Platform", "deprovisioned_at": 9_999 }),
        );
        let body = scim_user(user, None, &Default::default(), USER).1;
        let enterprise = &body[ENTERPRISE_USER_SCHEMA];
        assert_eq!(enterprise["department"], "Platform");
        assert_eq!(enterprise["deprovisioned_at"], 1_050);
        // Trusted value is part of the version, distinct from None.
        let some_version = scim_user_version(
            &lifecycle_user(Some(1_050), serde_json::json!({ "department": "Platform" })),
            None,
            USER,
        );
        let none_version = scim_user_version(
            &lifecycle_user(None, serde_json::json!({ "department": "Platform" })),
            None,
            USER,
        );
        assert_ne!(some_version, none_version);
    }
}
