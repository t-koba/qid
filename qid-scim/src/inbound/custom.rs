//! User extensions and SCIM response projection.
use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine, engine::general_purpose};
use qid_core::{
    config::{CustomScimAttributeConfig, CustomScimSchemaConfig, ScimProtocolConfig},
    error::{QidError, QidResult},
    models::{ScimCustomAttributes, ScimUser},
    state::SharedState,
};
use serde_json::{Map, Value};

use super::schemas::{CORE_GROUP_SCHEMA, MEMBER_SUBATTRIBUTES};
use super::{CORE_USER_SCHEMA, PatchRequest, has_urn_scheme, unsupported_schema_error};
use crate::ENTERPRISE_USER_SCHEMA;

type Attributes = BTreeMap<String, Value>;
pub(crate) type Schemas = [CustomScimSchemaConfig];

pub(crate) fn protocol<'a, R>(
    state: &'a SharedState<R>,
    realm: &str,
) -> Option<&'a ScimProtocolConfig> {
    let scim = &state
        .config
        .realms
        .iter()
        .find(|r| r.id == realm)?
        .protocols
        .scim;
    // Custom values require a realm key for opaque resource versions. Enabled
    // SCIM realms already require that key during configuration validation.
    scim.cursor_secret.as_ref()?;
    Some(scim)
}

pub(super) fn configured<'a, R>(state: &'a SharedState<R>, realm: &str) -> &'a Schemas {
    protocol(state, realm).map_or(&[], |scim| &scim.custom_schemas)
}

fn schema_for<'a>(schemas: &'a Schemas, id: &str) -> Option<&'a CustomScimSchemaConfig> {
    schemas
        .iter()
        .find(|schema| schema.id.eq_ignore_ascii_case(id))
}

fn attribute_for<'a>(
    schema: &'a CustomScimSchemaConfig,
    name: &str,
) -> QidResult<&'a CustomScimAttributeConfig> {
    schema
        .attributes
        .iter()
        .find(|attr| attr.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| invalid("unknown SCIM custom attribute"))
}

pub(crate) fn filter_attribute<'a>(
    schemas: &'a Schemas,
    path: &str,
) -> Option<(&'a CustomScimSchemaConfig, &'a CustomScimAttributeConfig)> {
    let (id, name) = path.rsplit_once(':')?;
    let schema = schema_for(schemas, id)?;
    let attr = attribute_for(schema, name).ok()?;
    (attr.returned() != "never" && attr.mutability() != "writeOnly").then_some((schema, attr))
}

fn invalid(message: &str) -> QidError {
    QidError::BadRequest {
        message: message.into(),
    }
}

fn validate_selection_path(path: &str, schemas: &Schemas) -> QidResult<()> {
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
    let extension_schema =
        path.eq_ignore_ascii_case(ENTERPRISE_USER_SCHEMA) || schema_for(schemas, path).is_some();
    let extension_attribute = path.rsplit_once(':').is_some_and(|(schema_id, name)| {
        schema_for(schemas, schema_id).is_some_and(|schema| {
            schema
                .attributes
                .iter()
                .any(|attribute| attribute.name.eq_ignore_ascii_case(name))
        })
    });
    if !core_attribute && !extension_schema && !extension_attribute {
        return Err(invalid("unsupported SCIM User attribute selection path"));
    }
    Ok(())
}

#[derive(Debug, Default)]
pub(super) struct Input {
    declared: Vec<String>,
    objects: Map<String, Value>,
}

impl Input {
    pub(super) fn take(object: &mut Map<String, Value>) -> QidResult<Self> {
        let declared = object
            .remove("schemas")
            .map(|value| serde_json::from_value(value).map_err(|_| unsupported_schema_error()))
            .transpose()?
            .unwrap_or_default();
        let keys: Vec<_> = object
            .keys()
            .filter(|id| has_urn_scheme(id) && id.as_str() != ENTERPRISE_USER_SCHEMA)
            .cloned()
            .collect();
        let objects = keys
            .into_iter()
            .filter_map(|key| object.remove(&key).map(|value| (key, value)))
            .collect();
        Ok(Self { declared, objects })
    }

    pub(super) fn write(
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
            let schema = schema_for(schemas, &id).ok_or_else(unsupported_schema_error)?;
            if !written.insert(schema.id.as_str()) {
                return Err(invalid("duplicate SCIM custom extension"));
            }
            let attrs = stored.entry(schema.id.to_ascii_lowercase()).or_default();
            let provided = write_object(schema, attrs, value, patch_op)?;
            if patch_op.is_none() {
                // POST and PUT must supply required attributes for each included
                // extension; a stored value alone cannot satisfy the request.
                require_attributes(schema, |attr| provided.contains(attr.name.as_str()))?;
            }
        }
        for id in self.declared {
            if id != CORE_USER_SCHEMA && id != ENTERPRISE_USER_SCHEMA {
                let schema = schema_for(schemas, &id).ok_or_else(unsupported_schema_error)?;
                if written.insert(&schema.id) && patch_op.is_none() {
                    require_attributes(schema, |_| false)?;
                }
                stored.entry(schema.id.to_ascii_lowercase()).or_default();
            }
        }
        Ok(written)
    }
}

// Validate the final state, so one PATCH can set required attributes in
// separate operations. An absent optional extension has no required values.
pub(super) fn finish_write(
    schemas: &Schemas,
    stored: &mut ScimCustomAttributes,
    written: &BTreeSet<&str>,
) -> QidResult<()> {
    for schema in schemas
        .iter()
        .filter(|schema| written.contains(schema.id.as_str()))
    {
        let key = schema.id.to_ascii_lowercase();
        if let Some(attrs) = stored.get(&key) {
            require_attributes(schema, |attr| {
                attrs
                    .get(&attr.name.to_ascii_lowercase())
                    .is_some_and(|value| valid_value(attr, value) && assigned(value))
            })?;
            if attrs.is_empty() {
                stored.remove(&key);
            }
        }
    }
    Ok(())
}

fn require_attributes(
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

pub(super) fn patch_object<'a>(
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

pub(super) fn patch<'a>(
    schemas: &'a Schemas,
    stored: &mut ScimCustomAttributes,
    written: &mut BTreeSet<&'a str>,
    op: &str,
    path: &str,
    value: &mut Option<Value>,
) -> QidResult<bool> {
    let schema = schema_for(schemas, path);
    let (schema, attr) = if let Some(schema) = schema {
        if !super::patch_path::urn_eq(path, &schema.id) {
            return Err(unsupported_schema_error());
        }
        (schema, None)
    } else if let Some((schema, name)) = path
        .rsplit_once(':')
        .and_then(|(id, name)| Some((schema_for(schemas, id)?, name)))
    {
        (schema, Some(attribute_for(schema, name)?))
    } else {
        return Ok(false);
    };
    if !matches!(op, "add" | "replace" | "remove") {
        return Err(super::unsupported_patch(op, path));
    }
    written.insert(&schema.id);
    let key = schema.id.to_ascii_lowercase();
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

fn write_object<'a>(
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
        let attr = attribute_for(schema, &name)?;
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

fn clear_omitted(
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

fn write_attribute(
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

fn check_mutability(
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

fn assigned(value: &Value) -> bool {
    !value.is_null() && !value.as_array().is_some_and(Vec::is_empty)
}

pub(crate) fn valid_scalar(ty: &str, value: &Value) -> bool {
    match ty {
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "decimal" => value.is_number(),
        "dateTime" => value.as_str().is_some_and(|s| {
            time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).is_ok()
        }),
        "binary" => value.as_str().is_some_and(|s| {
            [
                general_purpose::STANDARD,
                general_purpose::STANDARD_NO_PAD,
                general_purpose::URL_SAFE,
                general_purpose::URL_SAFE_NO_PAD,
            ]
            .iter()
            .any(|engine| engine.decode(s).is_ok())
        }),
        "reference" => value.as_str().is_some_and(valid_reference),
        _ => false,
    }
}

fn valid_value(attr: &CustomScimAttributeConfig, value: &Value) -> bool {
    let scalar = |value: &Value| valid_scalar(&attr.r#type, value);
    if attr.multi_valued {
        value
            .as_array()
            .is_some_and(|items| items.iter().all(scalar))
    } else {
        scalar(value)
    }
}

fn valid_reference(reference: &str) -> bool {
    if reference.is_empty() {
        return false;
    }
    let mut bytes = reference.bytes();
    while let Some(ch) = bytes.next() {
        if ch == b'%' {
            if !(0..2).all(|_| bytes.next().is_some_and(|ch| ch.is_ascii_hexdigit())) {
                return false;
            }
        } else if !ch.is_ascii_alphanumeric() && !b"-._~:/?#[]@!$&'()*+,;=".contains(&ch) {
            return false;
        }
    }
    // Parse URI references without dereferencing them. A base is needed for
    // relative SCIM resource references such as /Users/123.
    use url::{ParseError, Url};
    match Url::parse(reference) {
        Ok(_) => true,
        Err(ParseError::RelativeUrlWithoutBase) => Url::parse("https://example.invalid/")
            .and_then(|base| base.join(reference))
            .is_ok(),
        Err(_) => false,
    }
}

/// Recognize projection keys and malformed structured variants consistently.
fn projection_query_parameter(name: &str) -> Option<&'static str> {
    let base = super::structured_query_key_base(name);
    if base.eq_ignore_ascii_case("attributes") {
        Some("attributes")
    } else if base.eq_ignore_ascii_case("excludedAttributes") {
        Some("excludedAttributes")
    } else {
        None
    }
}

fn group_selection_path(path: &str) -> &str {
    // Bare URN shorthand uses RFC 2141 §5 equivalence: only scheme and NID fold case.
    const NSS_START: usize = "urn:ietf:".len();
    if let Some((prefix, nss)) = path.split_at_checked(NSS_START)
        && prefix.eq_ignore_ascii_case(&CORE_GROUP_SCHEMA[..NSS_START])
        && nss == &CORE_GROUP_SCHEMA[NSS_START..]
    {
        return CORE_GROUP_SCHEMA;
    }

    // RFC 7644 §3.10 folds every facet of a qualified attribute path.
    match path.rsplit_once(':') {
        Some((schema, attribute)) if schema.eq_ignore_ascii_case(CORE_GROUP_SCHEMA) => attribute,
        _ => path,
    }
}

fn group_member_subattribute(path: &str) -> Option<&str> {
    let (parent, child) = path.split_once('.')?;
    parent.eq_ignore_ascii_case("members").then_some(child)
}

#[derive(Debug, Default)]
pub(crate) struct Projection {
    attributes: Option<String>,
    excluded: Option<String>,
    search_attributes: Option<Vec<String>>,
    search_excluded: Option<Vec<String>>,
    written: BTreeSet<String>,
}

impl Projection {
    pub(super) fn from_query(query: Option<&str>) -> QidResult<Self> {
        let mut projection = Self::default();
        for (name, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            let Some(canonical) = projection_query_parameter(&name) else {
                continue;
            };
            if !name.eq_ignore_ascii_case(canonical) {
                return Err(invalid("malformed SCIM projection query parameter"));
            }
            let slot = match canonical {
                "attributes" => &mut projection.attributes,
                _ => &mut projection.excluded,
            };
            if slot.is_some() {
                return Err(invalid("duplicate SCIM projection query parameter"));
            }
            *slot = Some(value.into_owned());
        }
        Ok(projection)
    }

    pub(super) fn for_search(
        attributes: Option<Vec<String>>,
        excluded: Option<Vec<String>>,
    ) -> Self {
        Self {
            search_attributes: attributes,
            search_excluded: excluded,
            ..Self::default()
        }
    }

    fn matches_selection(&self, excluded: bool, matches: impl FnMut(&str) -> bool) -> bool {
        let (search, query) = if excluded {
            (&self.search_excluded, &self.excluded)
        } else {
            (&self.search_attributes, &self.attributes)
        };
        if let Some(paths) = search {
            return paths.iter().map(String::as_str).any(matches);
        }
        query
            .as_deref()
            .is_some_and(|list| list.split(',').map(str::trim).any(matches))
    }

    fn matches_custom_selection(&self, schema: &str, path: &str, excluded: bool) -> bool {
        self.matches_selection(excluded, |candidate| {
            candidate.eq_ignore_ascii_case(schema) || candidate.eq_ignore_ascii_case(path)
        })
    }

    pub(super) fn validate_selection(&self, schemas: &Schemas) -> QidResult<()> {
        self.validate_paths(|path| validate_selection_path(path, schemas))
    }

    pub(super) fn validate_group_selection(&self) -> QidResult<()> {
        self.validate_paths(|path| {
            let attribute = group_selection_path(path);
            if attribute == CORE_GROUP_SCHEMA
                || [
                    "id",
                    "schemas",
                    "meta",
                    "externalId",
                    "displayName",
                    "members",
                ]
                .iter()
                .any(|name| attribute.eq_ignore_ascii_case(name))
                || group_member_subattribute(attribute).is_some_and(|child| {
                    MEMBER_SUBATTRIBUTES
                        .iter()
                        .any(|(name, _)| child.eq_ignore_ascii_case(name))
                })
            {
                Ok(())
            } else {
                Err(invalid("unsupported SCIM Group attribute selection path"))
            }
        })
    }

    fn validate_paths(&self, validate_path: impl Fn(&str) -> QidResult<()>) -> QidResult<()> {
        for path in self
            .search_attributes
            .iter()
            .flatten()
            .chain(self.search_excluded.iter().flatten())
        {
            if path.trim() != path || path.contains(',') {
                return Err(invalid("invalid SCIM SearchRequest attribute path"));
            }
            validate_path(path)?;
        }
        for query in [self.attributes.as_deref(), self.excluded.as_deref()]
            .into_iter()
            .flatten()
        {
            for path in query.split(',').map(str::trim) {
                validate_path(path)?;
            }
        }
        Ok(())
    }

    fn matches_attribute(&self, name: &str, excluded: bool) -> bool {
        self.matches_selection(excluded, |path| path.eq_ignore_ascii_case(name))
    }

    fn has_inclusion(&self) -> bool {
        self.search_attributes.is_some() || self.attributes.is_some()
    }

    fn has_exclusion(&self) -> bool {
        self.search_excluded.is_some() || self.excluded.is_some()
    }

    fn has_resource_selection(&self) -> bool {
        self.has_inclusion() || self.has_exclusion()
    }

    fn matches_group_selection(&self, excluded: bool, matches: impl Fn(&str) -> bool) -> bool {
        self.matches_selection(excluded, |path| matches(group_selection_path(path)))
    }

    pub(crate) fn project_group(&self, mut resource: Value) -> Value {
        if self.has_resource_selection()
            && let Some(object) = resource.as_object_mut()
        {
            object.retain(|name, value| {
                if matches!(name.as_str(), "id" | "schemas") {
                    return true;
                }
                let matches =
                    |path: &str| path.eq_ignore_ascii_case(name) || path == CORE_GROUP_SCHEMA;
                if self.matches_group_selection(true, matches) {
                    return false;
                }
                let include_all =
                    !self.has_inclusion() || self.matches_group_selection(false, matches);
                if name == "members" {
                    self.project_group_members(value, include_all)
                } else {
                    include_all
                }
            });
        }
        resource
    }

    fn project_group_members(&self, members: &mut Value, include_all: bool) -> bool {
        let fields = MEMBER_SUBATTRIBUTES.map(|(name, _)| {
            let matches = |path: &str| {
                group_member_subattribute(path)
                    .is_some_and(|child| child.eq_ignore_ascii_case(name))
            };
            let included = !include_all && self.matches_group_selection(false, matches);
            let excluded = self.matches_group_selection(true, matches);
            (name, included, excluded)
        });
        // A selected child keeps the container even if exclusion removes the last key.
        if !include_all && !fields.iter().any(|&(_, included, _)| included) {
            return false;
        }
        if include_all && !fields.iter().any(|&(_, _, excluded)| excluded) {
            return true;
        }
        if let Some(members) = members.as_array_mut() {
            for member in members.iter_mut().filter_map(Value::as_object_mut) {
                member.retain(|name, _| {
                    fields
                        .iter()
                        .find(|(field, ..)| field == name)
                        .map_or(include_all, |&(_, included, excluded)| {
                            (include_all || included) && !excluded
                        })
                });
            }
        }
        true
    }

    pub(crate) fn project_resource(&self, mut resource: Value, schemas: &Schemas) -> Value {
        let Some(object) = resource.as_object_mut() else {
            return resource;
        };
        if self.has_inclusion() {
            object.retain(|name, _| {
                if name.eq_ignore_ascii_case("id") || name.eq_ignore_ascii_case("schemas") {
                    return true;
                }
                if name.eq_ignore_ascii_case(ENTERPRISE_USER_SCHEMA) {
                    return self.matches_attribute(ENTERPRISE_USER_SCHEMA, false);
                }
                if schema_for(schemas, name).is_some() {
                    // The custom projector has already applied field-level
                    // selection and retained only selected or always fields.
                    return true;
                }
                self.matches_attribute(name, false)
            });
        }
        if self.has_exclusion() {
            if self.matches_attribute(ENTERPRISE_USER_SCHEMA, true) {
                object.remove(ENTERPRISE_USER_SCHEMA);
            }
            for name in ["meta", "userName", "externalId", "active", "name", "emails"] {
                if self.matches_attribute(name, true) {
                    object.retain(|key, _| !key.eq_ignore_ascii_case(name));
                }
            }
        }
        if self.has_resource_selection() {
            let extension_schemas = object
                .get("schemas")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|schema| {
                    !schema.eq_ignore_ascii_case(CORE_USER_SCHEMA) && object.contains_key(*schema)
                })
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let mut returned_schemas = vec![CORE_USER_SCHEMA.to_owned()];
            for schema in extension_schemas {
                if !returned_schemas
                    .iter()
                    .any(|returned| returned.eq_ignore_ascii_case(&schema))
                {
                    returned_schemas.push(schema);
                }
            }
            object.insert(
                "schemas".into(),
                Value::Array(returned_schemas.into_iter().map(Value::String).collect()),
            );
        }
        resource
    }

    pub(super) fn for_write(input: &Input) -> Self {
        let mut result = Self::default();
        for (id, object) in &input.objects {
            result.record_object(id, object);
        }
        result
    }

    pub(super) fn for_patch(request: &PatchRequest) -> Self {
        let mut result = Self::default();
        for op in &request.operations {
            if !op.op.eq_ignore_ascii_case("remove")
                && let Some(value) = op.value.as_ref()
            {
                if let Some(path) = op.path.as_deref().filter(|path| !path.is_empty()) {
                    if value.is_object() {
                        result.record_object(path, value);
                    } else {
                        result.written.insert(path.to_ascii_lowercase());
                    }
                } else if let Some(object) = value.as_object() {
                    for (id, value) in object {
                        result.record_object(id, value);
                    }
                }
            }
        }
        result
    }

    fn record_object(&mut self, schema: &str, value: &Value) {
        if let Some(object) = value.as_object() {
            self.written.extend(
                object
                    .keys()
                    .map(|name| format!("{schema}:{name}").to_ascii_lowercase()),
            );
        }
    }

    pub(crate) fn project(&self, schemas: &Schemas, user: &ScimUser) -> Map<String, Value> {
        let mut result = Map::new();
        if user.custom_attributes.is_empty() {
            return result;
        }
        for schema in schemas {
            let Some(stored) = user.custom_attributes.get(&schema.id.to_ascii_lowercase()) else {
                continue;
            };
            let mut object = Map::new();
            for attr in &schema.attributes {
                if let Some(value) = stored.get(&attr.name.to_ascii_lowercase()) {
                    let returned = attr.returned();
                    if returned == "never" {
                        continue;
                    }
                    let path = format!("{}:{}", schema.id, attr.name);
                    let selected = self.matches_custom_selection(&schema.id, &path, false);
                    let visible = match returned {
                        "always" => true,
                        "request" => self.written.contains(&path.to_ascii_lowercase()) || selected,
                        "default" => !self.has_inclusion() || selected,
                        _ => false,
                    };
                    if visible
                        && (returned == "always"
                            || !self.matches_custom_selection(&schema.id, &path, true))
                        && valid_value(attr, value)
                    {
                        object.insert(attr.name.clone(), value.clone());
                    }
                }
            }
            if !object.is_empty() {
                result.insert(schema.id.clone(), Value::Object(object));
            }
        }
        result
    }
}
