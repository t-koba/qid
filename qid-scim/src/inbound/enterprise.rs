//! Enterprise User manager shape shared by discovery, writes and projection.

use qid_core::error::QidResult;
use serde_json::{Map, Value};

use super::{complex, write::WriteError};

pub(super) const MANAGER: &str = "manager";
pub(super) const DISPLAY_NAME: &str = "displayName";
pub(super) const FIELDS: [(&str, &str); 3] = [
    ("value", "string"),
    ("$ref", "reference"),
    (DISPLAY_NAME, "string"),
];

pub(super) fn subattribute(path: &str) -> Option<(&'static str, &'static str)> {
    let suffix = manager_suffix(path)?;
    FIELDS
        .into_iter()
        .find(|(name, _)| suffix.eq_ignore_ascii_case(name))
}

pub(super) fn manager_suffix(path: &str) -> Option<&str> {
    let (name, suffix) = path.split_once('.')?;
    name.eq_ignore_ascii_case(MANAGER).then_some(suffix)
}

/// Visit all stored aliases, preferring the exact spelling when values conflict.
fn take_aliases(object: &mut Map<String, Value>, name: &str, mut take: impl FnMut(Value)) {
    if let Some(value) = object.remove(name) {
        take(value);
    }
    object.retain(|key, value| {
        if key.eq_ignore_ascii_case(name) {
            take(value.take());
            false
        } else {
            true
        }
    });
}

/// Fold legacy dotted keys into the canonical manager. Explicit nested values
/// win; leave unrelated Enterprise and unrecognized nested data untouched.
pub(crate) fn normalize_stored(enterprise: &mut Value) {
    let Some(object) = enterprise.as_object_mut() else {
        return;
    };
    let mut manager = Map::new();
    let mut had_object = false;
    let mut other = None;
    take_aliases(object, MANAGER, |value| {
        if let Value::Object(mut nested) = value {
            had_object = true;
            for (name, _) in FIELDS {
                take_aliases(&mut nested, name, |value| {
                    manager.entry(name.to_owned()).or_insert(value);
                });
            }
            for (key, value) in nested {
                manager.entry(key).or_insert(value);
            }
        } else if other.is_none() {
            other = Some(value);
        }
    });
    for (name, _) in FIELDS {
        take_aliases(object, &format!("{MANAGER}.{name}"), |value| {
            manager.entry(name.to_owned()).or_insert(value);
        });
    }
    if had_object || !manager.is_empty() {
        object.insert(MANAGER.to_owned(), Value::Object(manager));
    } else if let Some(value) = other {
        object.insert(MANAGER.to_owned(), value);
    }
}

/// PUT replaces the supplied extension but cannot overwrite or erase stored
/// displayName. When the extension is omitted, preserve it in canonical form.
pub(super) fn prepare_write(incoming: Option<Value>, stored: Option<Value>) -> QidResult<Value> {
    let mut stored = stored.unwrap_or_else(|| Value::Object(Map::new()));
    normalize_stored(&mut stored);
    let Some(incoming) = incoming else {
        return Ok(stored);
    };
    let mut incoming = validate_extension(incoming)?;
    if let Some(display) = stored
        .get_mut(MANAGER)
        .and_then(|m| m.get_mut(DISPLAY_NAME))
    {
        merge_manager(&mut incoming, [(DISPLAY_NAME.to_owned(), display.take())]);
    }
    Ok(Value::Object(incoming))
}

pub(super) const READ_ONLY: WriteError = WriteError::Mutability("manager.displayName is readOnly");

fn supplied_display_name(manager: &Value) -> bool {
    manager.as_object().is_some_and(|object| {
        object
            .keys()
            .any(|key| key.eq_ignore_ascii_case(DISPLAY_NAME))
    })
}

pub(super) fn validate_extension_patch(value: Value) -> Result<Map<String, Value>, WriteError> {
    if value.as_object().is_some_and(|object| {
        object.iter().any(|(key, value)| {
            (key.eq_ignore_ascii_case(MANAGER) && supplied_display_name(value))
                || matches!(subattribute(key), Some((DISPLAY_NAME, _)))
        })
    }) {
        return Err(READ_ONLY);
    }
    validate_extension(value).map_err(Into::into)
}

fn validate_extension(value: Value) -> QidResult<Map<String, Value>> {
    let Value::Object(mut object) = value else {
        return Err(complex::invalid("enterprise", "an object"));
    };
    let mut manager = None;
    let mut duplicate = false;
    take_aliases(&mut object, MANAGER, |value| {
        duplicate |= manager.replace(value).is_some();
    });
    if duplicate {
        return Err(complex::invalid(
            MANAGER,
            "specified at most once (case-insensitively)",
        ));
    }
    // Ignore readOnly input even if a client round-trips the old dotted key.
    object.retain(|key, _| !matches!(subattribute(key), Some((DISPLAY_NAME, _))));
    if object.keys().any(|key| manager_suffix(key).is_some()) {
        return Err(complex::invalid(MANAGER, "specified as a nested object"));
    }
    if let Some(mut manager) = manager {
        validate_manager(&mut manager)?;
        object.insert(MANAGER.to_owned(), manager);
    }
    Ok(object)
}

fn validate_manager(value: &mut Value) -> QidResult<()> {
    if let Some(object) = value.as_object_mut() {
        object.retain(|key, _| !key.eq_ignore_ascii_case(DISPLAY_NAME));
    }
    complex::normalize_subattributes(value, MANAGER, &FIELDS)
}

fn validate_manager_patch(value: &mut Value) -> Result<(), WriteError> {
    if supplied_display_name(value) {
        return Err(READ_ONLY);
    }
    validate_manager(value).map_err(WriteError::InvalidValue)
}

pub(super) fn has_display_name(enterprise: &Value) -> bool {
    enterprise
        .as_object()
        .and_then(stored_display_name)
        .is_some()
}

fn stored_display_name(object: &Map<String, Value>) -> Option<&Value> {
    object.get(MANAGER)?.get(DISPLAY_NAME)
}

pub(super) fn merge_manager(
    target: &mut Map<String, Value>,
    update: impl IntoIterator<Item = (String, Value)>,
) {
    let manager = target.entry(MANAGER.to_owned()).or_insert(Value::Null);
    if let Value::Object(object) = manager {
        object.extend(update);
    } else {
        *manager = Value::Object(update.into_iter().collect());
    }
}

pub(super) fn patch_manager(
    target: &mut Map<String, Value>,
    op: &str,
    attribute: &str,
    value: Option<Value>,
) -> Result<(), WriteError> {
    if attribute.eq_ignore_ascii_case(MANAGER) {
        match op {
            "add" | "replace" => {
                let mut value = value.unwrap_or(Value::Null);
                validate_manager_patch(&mut value)?;
                if let Value::Object(update) = value {
                    merge_manager(target, update);
                }
            }
            "remove" => {
                if stored_display_name(target).is_some() {
                    return Err(READ_ONLY);
                }
                target.remove(MANAGER);
            }
            _ => return Err(super::unsupported_patch(op, attribute).into()),
        }
    } else {
        let Some((key, ty)) = subattribute(attribute) else {
            return Err(WriteError::InvalidPath("unknown manager subattribute"));
        };
        if key == DISPLAY_NAME {
            return Err(READ_ONLY);
        }
        match op {
            "add" | "replace" => {
                let value = value.unwrap_or(Value::Null);
                complex::validate_subattribute(ty, &value, MANAGER, key)
                    .map_err(WriteError::InvalidValue)?;
                merge_manager(target, [(key.to_owned(), value)]);
            }
            "remove" => {
                if let Some(manager) = target.get_mut(MANAGER).and_then(Value::as_object_mut) {
                    manager.remove(key);
                    if manager.is_empty() {
                        target.remove(MANAGER);
                    }
                }
            }
            _ => return Err(super::unsupported_patch(op, attribute).into()),
        }
    }
    Ok(())
}
