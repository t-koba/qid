//! SCIM 2.0 filter parsing and helpers.

use crate::inbound::custom::{Schemas, filter_attribute};
use qid_core::{
    config::{CustomScimAttributeConfig, CustomScimSchemaConfig},
    error::{QidError, QidResult},
};
use qid_storage::{ScimEnterpriseAttribute, ScimGroupFilter, ScimUserFilter};

#[derive(Debug)]
pub struct EqFilter<'a> {
    pub attribute: &'a str,
    pub value: EqFilterValue,
}

#[derive(Debug)]
pub enum EqFilterValue {
    String(String),
    Bool(bool),
}

const ENTERPRISE_USER_SCHEMA_FILTER_PREFIX: &str =
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:";

const MAX_FILTER_LENGTH: usize = 2048;

pub fn parse_eq_filter<'a>(
    filter: &'a str,
    allowed_attributes: &[&str],
) -> QidResult<EqFilter<'a>> {
    let (attribute, value) = parse_eq_filter_with(filter, |attribute| {
        allowed_attributes.contains(&attribute).then_some(attribute)
    })?;
    Ok(EqFilter { attribute, value })
}

fn parse_eq_filter_with<'a, A>(
    filter: &'a str,
    field: impl FnOnce(&'a str) -> Option<A>,
) -> QidResult<(A, EqFilterValue)> {
    if filter.len() > MAX_FILTER_LENGTH {
        return Err(QidError::BadRequest {
            message: format!("SCIM filter exceeds maximum length of {MAX_FILTER_LENGTH}"),
        });
    }
    let unquoted = without_quoted_values(filter);
    for op in &[
        " and ", " or ", " pr", " lt ", " gt ", " le ", " ge ", " ne ",
    ] {
        if unquoted.contains(op) {
            return Err(QidError::BadRequest {
                message: format!("unsupported SCIM filter operator: {op}"),
            });
        }
    }
    let (attribute, value) =
        filter
            .trim()
            .split_once(" eq ")
            .ok_or_else(|| QidError::BadRequest {
                message: "unsupported SCIM filter".to_string(),
            })?;
    let field = field(attribute).ok_or_else(|| QidError::BadRequest {
        message: format!("unsupported SCIM filter attribute {attribute}"),
    })?;
    Ok((field, parse_eq_filter_value(value.trim())?))
}

/// The filter with the quoted values blanked out, so an operator word inside a
/// quoted value is not read as an operator.
fn without_quoted_values(filter: &str) -> String {
    let mut out = String::with_capacity(filter.len());
    let mut quoted = false;
    let mut escaped = false;
    for ch in filter.chars() {
        if quoted {
            out.push(' ');
        } else {
            out.push(ch);
        }
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        }
    }
    out
}

/// Parse the value of an equality filter.
///
/// A quoted value is unquoted and its JSON escapes are decoded, so a value
/// that carries a quote matches the stored value. The function is public so
/// the fuzz target can feed bytes straight into the decoder.
pub fn parse_eq_filter_value(value: &str) -> QidResult<EqFilterValue> {
    if let Some(value) = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Ok(EqFilterValue::String(unescape_filter_value(value)?));
    }
    match value {
        "true" => Ok(EqFilterValue::Bool(true)),
        "false" => Ok(EqFilterValue::Bool(false)),
        _ => Err(QidError::BadRequest {
            message: "SCIM filter value must be a quoted string or boolean".to_string(),
        }),
    }
}

/// The value of a quoted filter value, with its JSON escapes decoded, so a
/// value that carries a quote matches the stored value.
fn unescape_filter_value(value: &str) -> QidResult<String> {
    serde_json::from_str(&format!("\"{value}\"")).map_err(|e| QidError::BadRequest {
        message: format!("SCIM filter value is not a valid quoted string: {e}"),
    })
}

enum UserField<'a> {
    UserName,
    ExternalId,
    Active,
    Enterprise(ScimEnterpriseAttribute),
    Custom(&'a CustomScimSchemaConfig, &'a CustomScimAttributeConfig),
}

fn user_field(attribute: &str) -> Option<UserField<'_>> {
    use ScimEnterpriseAttribute::*;
    Some(match attribute {
        "userName" => UserField::UserName,
        "externalId" => UserField::ExternalId,
        "active" => UserField::Active,
        _ => {
            let key = attribute
                .strip_prefix("enterprise.")
                .or_else(|| attribute.strip_prefix(ENTERPRISE_USER_SCHEMA_FILTER_PREFIX))?;
            let field = [
                Department,
                EmployeeNumber,
                CostCenter,
                Organization,
                Division,
            ]
            .into_iter()
            .find(|field| field.key() == key)?;
            UserField::Enterprise(field)
        }
    })
}

/// Built-in filters treat a valid value of the wrong type as a non-match.
pub(crate) fn parse_user_filter(
    filter: &str,
    schemas: &Schemas,
) -> QidResult<Option<ScimUserFilter>> {
    use EqFilterValue::{Bool, String};
    let (field, value) = parse_eq_filter_with(filter, |path| {
        user_field(path).or_else(|| {
            let (schema, attr) = filter_attribute(schemas, path)?;
            Some(UserField::Custom(schema, attr))
        })
    })?;
    Ok(match (field, value) {
        (UserField::UserName, String(value)) => Some(ScimUserFilter::UserName(value)),
        (UserField::ExternalId, String(value)) => Some(ScimUserFilter::ExternalId(value)),
        (UserField::Active, Bool(value)) => Some(ScimUserFilter::Active(value)),
        (UserField::Enterprise(field), String(value)) => {
            Some(ScimUserFilter::Enterprise(field, value))
        }
        (UserField::Custom(schema, attr), String(value)) => Some(ScimUserFilter::CustomString {
            schema: schema.id.to_ascii_lowercase(),
            attribute: attr.name.to_ascii_lowercase(),
            multi_valued: attr.multi_valued,
            value,
        }),
        (UserField::Custom(..), Bool(_)) => {
            return Err(QidError::BadRequest {
                message: "SCIM custom attribute filter requires a quoted string".into(),
            });
        }
        _ => None,
    })
}

pub(crate) fn parse_group_filter(filter: &str) -> QidResult<Option<ScimGroupFilter>> {
    let (field, value) = parse_eq_filter_with(filter, |attribute| match attribute {
        "displayName" => Some(ScimGroupFilter::DisplayName as fn(String) -> ScimGroupFilter),
        "externalId" => Some(ScimGroupFilter::ExternalId),
        _ => None,
    })?;
    Ok(match value {
        EqFilterValue::String(value) => Some(field(value)),
        EqFilterValue::Bool(_) => None,
    })
}
