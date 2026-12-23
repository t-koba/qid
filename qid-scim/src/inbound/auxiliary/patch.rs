use qid_core::error::QidError;
use serde_json::Value;

use super::super::{normalize_scim_attributes, parse_patch, patch_path, require_patch_value};
use super::resource::{AuxiliaryResource, Op};
use crate::inbound::write::{WriteError, WriteResult};

pub(super) fn apply_patch<T: AuxiliaryResource>(next: &mut T, raw: Value) -> WriteResult<()> {
    for operation in parse_patch(raw, "SCIM patch")?.operations {
        require_patch_value(&operation).map_err(WriteError::InvalidValue)?;
        let op = match operation.op.to_ascii_lowercase().as_str() {
            "add" => Op::Add,
            "replace" => Op::Replace,
            "remove" => Op::Remove,
            _ => {
                return Err(super::super::unsupported_patch(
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

pub(super) fn check_read_only<T: AuxiliaryResource>(path: &str) -> WriteResult<()> {
    let root = path.split(['.', '[']).next().unwrap_or(path);
    if patch_path::canonical(root, T::READ_ONLY).is_some() {
        return Err(WriteError::Mutability(
            "SCIM PATCH cannot modify server-owned attributes",
        ));
    }
    Ok(())
}

pub(super) fn invalid_path() -> WriteError {
    WriteError::InvalidPath("unsupported SCIM PATCH path")
}

pub(super) fn invalid_value(message: &str) -> WriteError {
    WriteError::InvalidValue(QidError::BadRequest {
        message: message.into(),
    })
}

pub(super) fn decode_patch<T: serde::de::DeserializeOwned>(
    value: Value,
    field: &str,
) -> WriteResult<T> {
    super::super::decode(value, field).map_err(WriteError::InvalidValue)
}

pub(super) fn required<T: serde::de::DeserializeOwned>(
    value: Option<Value>,
    field: &str,
) -> WriteResult<T> {
    let value = value.ok_or(WriteError::Mutability(
        "SCIM PATCH cannot remove required attributes",
    ))?;
    decode_patch(value, field)
}
