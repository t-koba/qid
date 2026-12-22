use super::*;

pub(super) fn schema_by_id<'a>(
    schemas: &'a Schemas,
    id: &str,
) -> Option<&'a CustomScimSchemaConfig> {
    schemas
        .iter()
        .find(|schema| urn_lexically_eq(id, &schema.id))
}

pub(super) fn attribute_for<'a>(
    schema: &'a CustomScimSchemaConfig,
    name: &str,
) -> Option<&'a CustomScimAttributeConfig> {
    schema
        .attributes
        .iter()
        .find(|attr| attr.name.eq_ignore_ascii_case(name))
}

pub(super) fn qualified_attributes<'a>(
    schemas: &'a Schemas,
    path: &str,
) -> impl Iterator<Item = (&'a CustomScimSchemaConfig, &'a CustomScimAttributeConfig)> {
    let parts = path.rsplit_once(':');
    schemas.iter().filter_map(move |schema| {
        let (id, name) = parts?;
        // RFC 7644 §3.10 folds the schema prefix too, but only in attribute paths.
        if schema.id.eq_ignore_ascii_case(id) {
            Some((schema, attribute_for(schema, name)?))
        } else {
            None
        }
    })
}

pub(crate) fn filter_attribute<'a>(
    schemas: &'a Schemas,
    path: &str,
) -> Option<(&'a CustomScimSchemaConfig, &'a CustomScimAttributeConfig)> {
    let mut matches = qualified_attributes(schemas, path);
    let (schema, attr) = matches.next()?;
    (matches.next().is_none() && attr.returned() != "never" && attr.mutability() != "writeOnly")
        .then_some((schema, attr))
}

pub(super) fn invalid(message: &str) -> QidError {
    QidError::BadRequest {
        message: message.into(),
    }
}

pub(super) const ENTERPRISE_ATTRIBUTES: &[&str] = &[
    "employeeNumber",
    "costCenter",
    "organization",
    "division",
    "department",
    "manager",
];

pub(super) fn enterprise_suffix(path: &str) -> Option<&str> {
    let prefix = path.get(..ENTERPRISE_USER_SCHEMA.len())?;
    if !prefix.eq_ignore_ascii_case(ENTERPRISE_USER_SCHEMA)
        || path.as_bytes().get(ENTERPRISE_USER_SCHEMA.len()) != Some(&b':')
    {
        return None;
    }
    path.get(ENTERPRISE_USER_SCHEMA.len() + 1..)
}

pub(super) fn parse_enterprise_suffix(suffix: &str) -> Option<(usize, Option<usize>)> {
    if suffix.is_empty() || suffix.contains(':') || suffix.contains(',') {
        return None;
    }
    let (attr_name, sub_name) = match suffix.split_once('.') {
        Some((attr, sub)) => (attr, Some(sub)),
        None => (suffix, None),
    };
    if sub_name.is_some_and(|sub| sub.is_empty() || sub.contains('.')) {
        return None;
    }
    let attr_idx = ENTERPRISE_ATTRIBUTES
        .iter()
        .position(|name| name.eq_ignore_ascii_case(attr_name))?;
    if let Some(sub) = sub_name {
        if !ENTERPRISE_ATTRIBUTES[attr_idx].eq_ignore_ascii_case(enterprise::MANAGER) {
            return None;
        }
        let sub_idx = enterprise::FIELDS
            .iter()
            .position(|(name, _)| name.eq_ignore_ascii_case(sub))?;
        Some((attr_idx, Some(sub_idx)))
    } else {
        Some((attr_idx, None))
    }
}

pub(super) fn is_enterprise_selection(path: &str) -> bool {
    if path.eq_ignore_ascii_case(ENTERPRISE_USER_SCHEMA) {
        return true;
    }
    enterprise_suffix(path).is_some_and(|suffix| parse_enterprise_suffix(suffix).is_some())
}

pub(super) fn validate_selection_path(path: &str, schemas: &Schemas) -> QidResult<()> {
    if path.is_empty() || path.contains(',') {
        return Err(invalid("invalid SCIM attribute selection path"));
    }
    let core_attribute = [
        "id",
        "schemas",
        "meta",
        "userName",
        "externalId",
        "active",
        "name",
        "emails",
    ]
    .iter()
    .any(|name| path.eq_ignore_ascii_case(name));
    let extension_schema = path.eq_ignore_ascii_case(ENTERPRISE_USER_SCHEMA)
        || schemas
            .iter()
            .any(|schema| schema.id.eq_ignore_ascii_case(path));
    let extension_attribute = qualified_attributes(schemas, path).next().is_some();
    if !core_attribute
        && !extension_schema
        && !extension_attribute
        && !is_enterprise_selection(path)
    {
        return Err(invalid("unsupported SCIM User attribute selection path"));
    }
    Ok(())
}
