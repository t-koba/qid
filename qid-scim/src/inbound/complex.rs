//! Validation of the advertised complex attribute containers.
//!
//! The schema discovery promises a `name` object, an `emails` array and a
//! `members` array with typed subattributes. A write that supplies another
//! shape is a client error, not a value to store and normalize later.

use super::schemas::{EMAIL_SUBATTRIBUTES, MEMBER_SUBATTRIBUTES, NAME_SUBATTRIBUTES};
use qid_core::error::QidError;
use serde_json::Value;

fn invalid(attribute: &str, expected: &str) -> QidError {
    QidError::BadRequest {
        message: format!("{attribute} must be {expected}"),
    }
}

/// Validate and canonicalize the supplied complex containers of a User write.
pub(crate) fn validate_user_complex(
    name: Option<&mut Value>,
    emails: Option<&mut Value>,
) -> Result<(), QidError> {
    if let Some(name) = name {
        validate_name(name)?;
    }
    if let Some(emails) = emails {
        validate_emails(emails)?;
    }
    Ok(())
}

/// Validate the supplied complex container of a Group write.
pub(crate) fn validate_group_complex(members: Option<&mut Value>) -> Result<(), QidError> {
    if let Some(members) = members {
        validate_members(members)?;
    }
    Ok(())
}

/// Validate names case-insensitively against the advertised table, reject
/// duplicate aliases, and store each key using its canonical schema spelling.
fn normalize_subattributes(
    value: &mut Value,
    attribute: &str,
    table: &[(&str, &str)],
) -> Result<(), QidError> {
    let Some(object) = value.as_object() else {
        return Err(invalid(attribute, "an object"));
    };
    let mut canonical = serde_json::Map::new();
    for (name, item) in object {
        let Some((canonical_name, ty)) = table
            .iter()
            .find(|(supported, _)| name.eq_ignore_ascii_case(supported))
        else {
            return Err(invalid(
                &format!("{attribute}.{name}"),
                "an advertised attribute",
            ));
        };
        if canonical.contains_key(*canonical_name) {
            return Err(invalid(
                &format!("{attribute}.{canonical_name}"),
                "specified at most once (case-insensitively)",
            ));
        }
        validate_subattribute(ty, item, attribute, canonical_name)?;
        canonical.insert((*canonical_name).to_owned(), item.clone());
    }
    *value = Value::Object(canonical);
    Ok(())
}

pub(super) fn validate_subattribute(
    ty: &str,
    value: &Value,
    attribute: &str,
    key: &str,
) -> Result<(), QidError> {
    let (valid, expected) = match ty {
        "boolean" => (value.is_boolean(), "a boolean"),
        _ => (value.is_string(), "a string"),
    };
    if !valid {
        return Err(invalid(&format!("{attribute}.{key}"), expected));
    }
    Ok(())
}

/// The `name` container holds the advertised string subattributes.
pub(crate) fn validate_name(value: &mut Value) -> Result<(), QidError> {
    normalize_subattributes(value, "name", &NAME_SUBATTRIBUTES)
}

/// The `emails` container is an array of the advertised email subattributes.
pub(crate) fn validate_emails(value: &mut Value) -> Result<(), QidError> {
    let Some(items) = value.as_array_mut() else {
        return Err(invalid("emails", "an array"));
    };
    for item in items {
        validate_email(item)?;
    }
    Ok(())
}

pub(super) fn validate_email(value: &mut Value) -> Result<(), QidError> {
    normalize_subattributes(value, "emails", &EMAIL_SUBATTRIBUTES)
}

/// The `enterprise` extension is an object; a sequence would be stored as it
/// arrived instead of the advertised shape.
pub(crate) fn validate_enterprise(enterprise: Option<&Value>) -> Result<(), QidError> {
    if let Some(enterprise) = enterprise
        && !enterprise.is_object()
    {
        return Err(invalid("enterprise", "an object"));
    }
    Ok(())
}

/// The `members` container is an array of member objects.
pub(crate) fn validate_members(value: &mut Value) -> Result<(), QidError> {
    let Some(items) = value.as_array_mut() else {
        return Err(invalid("members", "an array"));
    };
    for item in items {
        validate_member(item)?;
    }
    Ok(())
}

/// Accept case-insensitive names from the advertised member schema and store
/// their canonical spellings. PATCH `add` accepts one member or a list.
pub(crate) fn validate_member(value: &mut Value) -> Result<(), QidError> {
    normalize_subattributes(value, "members", &MEMBER_SUBATTRIBUTES)?;
    if value.get("value").is_none() {
        return Err(invalid("members.value", "a string"));
    }
    if let Some(kind) = value.get("type") {
        validate_member_type(kind)?;
    }
    Ok(())
}

pub(super) fn validate_member_type(kind: &Value) -> Result<(), QidError> {
    if !kind.as_str().is_some_and(|value| {
        value.eq_ignore_ascii_case("User") || value.eq_ignore_ascii_case("Group")
    }) {
        return Err(invalid("members.type", "User or Group"));
    }
    Ok(())
}
