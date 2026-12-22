use super::schema::*;
use super::validation::*;
use super::*;

#[derive(Debug, Default)]
pub(in crate::inbound) struct Input {
    declared: Vec<String>,
    pub(super) objects: Map<String, Value>,
}

impl Input {
    pub(in crate::inbound) fn take(object: &mut Map<String, Value>) -> QidResult<Self> {
        let declared = object
            .remove("schemas")
            .map(|value| serde_json::from_value(value).map_err(|_| unsupported_schema_error()))
            .transpose()?
            .unwrap_or_default();
        let keys: Vec<_> = object
            .keys()
            .filter(|id| has_urn_scheme(id))
            .cloned()
            .collect();
        let mut objects = Map::new();
        let mut enterprise = None;
        for key in keys {
            if let Some(value) = object.remove(&key) {
                if urn_lexically_eq(&key, ENTERPRISE_USER_SCHEMA) {
                    if enterprise.replace(value).is_some() {
                        return Err(invalid("duplicate SCIM Enterprise User extension"));
                    }
                } else {
                    objects.insert(key, value);
                }
            }
        }
        if let Some(value) = enterprise {
            object.insert(ENTERPRISE_USER_SCHEMA.to_owned(), value);
        }
        Ok(Self { declared, objects })
    }

    pub(in crate::inbound) fn write(
        self,
        schemas: &Schemas,
        stored: &mut ScimCustomAttributes,
    ) -> QidResult<()> {
        let written = self.apply(schemas, stored, None)?;
        finish_write(schemas, stored, &written)
    }

    fn apply<'a>(
        self,
        schemas: &'a Schemas,
        stored: &mut ScimCustomAttributes,
        patch_op: Option<&str>,
    ) -> QidResult<BTreeSet<&'a str>> {
        let mut written = BTreeSet::new();
        for (id, value) in self.objects {
            let schema = schema_by_id(schemas, &id).ok_or_else(unsupported_schema_error)?;
            if !written.insert(schema.id.as_str()) {
                return Err(invalid("duplicate SCIM custom extension"));
            }
            let attrs = stored.entry(schema.storage_key()).or_default();
            let provided = write_object(schema, attrs, value, patch_op)?;
            if patch_op.is_none() {
                // POST and PUT must supply required attributes for each included
                // extension; a stored value alone cannot satisfy the request.
                require_attributes(schema, |attr| provided.contains(attr.name.as_str()))?;
            }
        }
        for id in self.declared {
            if !urn_lexically_eq(&id, CORE_USER_SCHEMA)
                && !urn_lexically_eq(&id, ENTERPRISE_USER_SCHEMA)
            {
                let schema = schema_by_id(schemas, &id).ok_or_else(unsupported_schema_error)?;
                if written.insert(&schema.id) && patch_op.is_none() {
                    require_attributes(schema, |_| false)?;
                }
                stored.entry(schema.storage_key()).or_default();
            }
        }
        Ok(written)
    }
}

// Validate the final state, so one PATCH can set required attributes in
// separate operations. An absent optional extension has no required values.
pub(in crate::inbound) fn finish_write(
    schemas: &Schemas,
    stored: &mut ScimCustomAttributes,
    written: &BTreeSet<&str>,
) -> QidResult<()> {
    for schema in schemas
        .iter()
        .filter(|schema| written.contains(schema.id.as_str()))
    {
        let storage = schema.storage_key();
        if let Some(attrs) = stored.get(&storage) {
            require_attributes(schema, |attr| {
                attrs
                    .get(&attr.name.to_ascii_lowercase())
                    .is_some_and(|value| valid_value(attr, value) && assigned(value))
            })?;
            if attrs.is_empty() {
                stored.remove(&storage);
            }
        }
    }
    Ok(())
}

pub(super) fn require_attributes(
    schema: &CustomScimSchemaConfig,
    present: impl FnMut(&CustomScimAttributeConfig) -> bool,
) -> QidResult<()> {
    if schema
        .attributes
        .iter()
        .filter(|attr| attr.required)
        .all(present)
    {
        Ok(())
    } else {
        Err(invalid("missing required SCIM custom attribute"))
    }
}

pub(in crate::inbound) fn patch_object<'a>(
    schemas: &'a Schemas,
    stored: &mut ScimCustomAttributes,
    written: &mut BTreeSet<&'a str>,
    op: &str,
    object: &mut Map<String, Value>,
) -> QidResult<()> {
    // A pathless operation updates the supplied custom attributes without
    // replacing the entire extension. Leave built-in attributes for the caller.
    written.extend(Input::take(object)?.apply(schemas, stored, Some(op))?);
    Ok(())
}

pub(in crate::inbound) fn patch<'a>(
    schemas: &'a Schemas,
    stored: &mut ScimCustomAttributes,
    written: &mut BTreeSet<&'a str>,
    op: &str,
    path: &str,
    value: &mut Option<Value>,
) -> QidResult<bool> {
    let (schema, attr) = if let Some(schema) = schema_by_id(schemas, path) {
        (schema, None)
    } else {
        let mut matches = qualified_attributes(schemas, path);
        let Some((schema, attr)) = matches.next() else {
            return Ok(false);
        };
        if matches.next().is_some() {
            return Err(invalid("ambiguous SCIM custom attribute path"));
        }
        (schema, Some(attr))
    };
    if !matches!(op, "add" | "replace" | "remove") {
        return Err(crate::inbound::unsupported_patch(op, path));
    }
    written.insert(&schema.id);
    let key = schema.storage_key();
    if op == "remove" && value.is_some() {
        return Err(invalid("SCIM custom remove does not accept a value"));
    }
    let value = value.take();
    if let Some(attr) = attr {
        if op == "remove" && !stored.contains_key(&key) {
            check_mutability(attr, None, None)?;
        } else {
            write_attribute(stored.entry(key).or_default(), attr, value, op)?;
        }
    } else if op == "remove" {
        if let Some(attrs) = stored.get_mut(&key) {
            clear_omitted(schema, attrs, &BTreeSet::new())?;
        }
        stored.remove(&key);
    } else {
        let attrs = stored.entry(key).or_default();
        let provided = write_object(schema, attrs, value.unwrap_or(Value::Null), Some(op))?;
        if op == "replace" {
            // Clear omitted configured attributes, respecting mutability.
            clear_omitted(schema, attrs, &provided)?;
        }
    }
    Ok(true)
}

pub(super) fn write_object<'a>(
    schema: &'a CustomScimSchemaConfig,
    attrs: &mut Attributes,
    value: Value,
    patch_op: Option<&str>,
) -> QidResult<BTreeSet<&'a str>> {
    let Value::Object(object) = value else {
        return Err(invalid("SCIM custom extension must be a JSON object"));
    };
    let mut provided = BTreeSet::new();
    for (name, value) in object {
        let attr =
            attribute_for(schema, &name).ok_or_else(|| invalid("unknown SCIM custom attribute"))?;
        if patch_op.is_none() && attr.mutability() == "readOnly" {
            continue;
        }
        if !provided.insert(attr.name.as_str()) {
            return Err(invalid("duplicate SCIM custom attribute"));
        }
        write_attribute(attrs, attr, Some(value), patch_op.unwrap_or("replace"))?;
    }
    Ok(provided)
}

pub(super) fn clear_omitted(
    schema: &CustomScimSchemaConfig,
    attrs: &mut Attributes,
    provided: &BTreeSet<&str>,
) -> QidResult<()> {
    for attr in &schema.attributes {
        let name = attr.name.to_ascii_lowercase();
        if !provided.contains(attr.name.as_str())
            && let Some(current) = attrs.get(&name)
        {
            check_mutability(attr, Some(current), None)?;
            attrs.remove(&name);
        }
    }
    Ok(())
}

pub(super) fn write_attribute(
    attrs: &mut Attributes,
    attr: &CustomScimAttributeConfig,
    value: Option<Value>,
    op: &str,
) -> QidResult<()> {
    let key = attr.name.to_ascii_lowercase();
    let current = attrs.get(&key);
    if op == "remove" {
        check_mutability(attr, current, None)?;
        attrs.remove(&key);
        return Ok(());
    }
    let mut value = value.unwrap_or(Value::Null);
    if op == "add"
        && attr.multi_valued
        && let (Some(Value::Array(current)), Value::Array(added)) = (current, &mut value)
    {
        let mut combined = current.clone();
        combined.append(added);
        value = Value::Array(combined);
    }
    if !valid_value(attr, &value) {
        return Err(invalid("invalid SCIM custom attribute value"));
    }
    check_mutability(attr, current, Some(&value))?;
    attrs.insert(key, value);
    Ok(())
}

pub(super) fn check_mutability(
    attr: &CustomScimAttributeConfig,
    current: Option<&Value>,
    new: Option<&Value>,
) -> QidResult<()> {
    if attr.mutability() == "readOnly"
        || (attr.mutability() == "immutable" && current.is_some_and(assigned) && current != new)
    {
        return Err(invalid("SCIM custom attribute is not mutable"));
    }
    Ok(())
}

pub(super) fn assigned(value: &Value) -> bool {
    !value.is_null() && !value.as_array().is_some_and(Vec::is_empty)
}
