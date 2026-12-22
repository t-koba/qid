use super::schema::*;
use super::validation::*;
use super::write::*;
use super::*;

/// Recognize projection keys and malformed structured variants consistently.
pub(super) fn projection_query_parameter(name: &str) -> Option<&'static str> {
    let base = crate::inbound::structured_query_key_base(name);
    if base.eq_ignore_ascii_case("attributes") {
        Some("attributes")
    } else if base.eq_ignore_ascii_case("excludedAttributes") {
        Some("excludedAttributes")
    } else {
        None
    }
}

pub(super) fn group_selection_path(path: &str) -> &str {
    // The bare Group shorthand keeps its lexical URN comparison.
    if urn_lexically_eq(path, CORE_GROUP_SCHEMA) {
        return CORE_GROUP_SCHEMA;
    }

    // RFC 7644 §3.10 folds every facet of a qualified attribute path.
    match path.rsplit_once(':') {
        Some((schema, attribute)) if schema.eq_ignore_ascii_case(CORE_GROUP_SCHEMA) => attribute,
        _ => path,
    }
}

pub(super) fn group_member_subattribute(path: &str) -> Option<&str> {
    let (parent, child) = path.split_once('.')?;
    parent.eq_ignore_ascii_case("members").then_some(child)
}

#[derive(Debug, Default)]
pub(crate) struct Projection {
    attributes: Option<String>,
    excluded: Option<String>,
    search_attributes: Option<Vec<String>>,
    search_excluded: Option<Vec<String>>,
    written_paths: BTreeSet<String>,
    written_objects: BTreeMap<String, BTreeSet<String>>,
}

impl Projection {
    pub(in crate::inbound) fn from_query(query: Option<&str>) -> QidResult<Self> {
        Self::parse_query(query, |_| true)
    }

    pub(in crate::inbound) fn group_item(query: Option<&str>) -> QidResult<Self> {
        let projection = Self::from_query(query)?;
        projection.validate_group_selection()?;
        Ok(projection)
    }

    pub(in crate::inbound) fn user_write(
        query: Option<&str>,
        schemas: &Schemas,
        written: impl FnOnce() -> Self,
    ) -> QidResult<Self> {
        let projection = Self::from_query(query)?;
        projection.validate_selection(schemas)?;
        // Inclusion replaces the default response set, including implicit
        // requests for attributes supplied in the write body.
        if projection.has_inclusion() {
            return Ok(projection);
        }
        Ok(Self {
            excluded: projection.excluded,
            ..written()
        })
    }

    fn parse_query(query: Option<&str>, allowed: impl Fn(&str) -> bool) -> QidResult<Self> {
        let mut projection = Self::default();
        for (name, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            let Some(canonical) = projection_query_parameter(&name) else {
                if !allowed(&name) {
                    return Err(invalid("unsupported SCIM collection query parameter"));
                }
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
        projection.validate_exclusive()?;
        Ok(projection)
    }

    fn validate_exclusive(&self) -> QidResult<()> {
        if self.has_inclusion() && self.has_exclusion() {
            return Err(invalid(
                "attributes and excludedAttributes are mutually exclusive",
            ));
        }
        Ok(())
    }

    pub(in crate::inbound) fn for_search(
        attributes: Option<Vec<String>>,
        excluded: Option<Vec<String>>,
    ) -> Self {
        Self {
            search_attributes: attributes,
            search_excluded: excluded,
            ..Self::default()
        }
    }

    fn selection(&self, excluded: bool) -> impl Iterator<Item = &str> {
        let (search, query) = if excluded {
            (&self.search_excluded, &self.excluded)
        } else {
            (&self.search_attributes, &self.attributes)
        };
        search
            .iter()
            .flatten()
            .map(String::as_str)
            .chain(query.iter().flat_map(|list| list.split(',').map(str::trim)))
    }

    fn matches_selection(&self, excluded: bool, matches: impl FnMut(&str) -> bool) -> bool {
        self.selection(excluded).any(matches)
    }

    fn matches_custom_selection(&self, schema: &str, path: &str, excluded: bool) -> bool {
        self.matches_selection(excluded, |candidate| {
            candidate.eq_ignore_ascii_case(schema) || candidate.eq_ignore_ascii_case(path)
        })
    }

    pub(in crate::inbound) fn validate_selection(&self, schemas: &Schemas) -> QidResult<()> {
        self.validate_paths(|path| validate_selection_path(path, schemas))
    }

    pub(in crate::inbound) fn validate_group_selection(&self) -> QidResult<()> {
        self.validate_paths(|path| {
            if Self::is_valid_group_path(path) {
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

    fn enterprise_whole_selected(&self, excluded: bool) -> bool {
        self.matches_selection(excluded, |candidate| {
            candidate.eq_ignore_ascii_case(ENTERPRISE_USER_SCHEMA)
        })
    }

    fn enterprise_attr_selected(&self, attr: &str, excluded: bool) -> bool {
        self.matches_selection(excluded, |candidate| {
            if candidate.eq_ignore_ascii_case(ENTERPRISE_USER_SCHEMA) {
                return true;
            }
            enterprise_suffix(candidate).is_some_and(|suffix| {
                match parse_enterprise_suffix(suffix) {
                    Some((idx, _)) => ENTERPRISE_ATTRIBUTES[idx].eq_ignore_ascii_case(attr),
                    None => false,
                }
            })
        })
    }

    fn enterprise_manager_whole_selected(&self, excluded: bool) -> bool {
        self.matches_selection(excluded, |candidate| {
            if candidate.eq_ignore_ascii_case(ENTERPRISE_USER_SCHEMA) {
                return true;
            }
            enterprise_suffix(candidate).is_some_and(|suffix| {
                match parse_enterprise_suffix(suffix) {
                    Some((idx, None)) => {
                        ENTERPRISE_ATTRIBUTES[idx].eq_ignore_ascii_case(enterprise::MANAGER)
                    }
                    _ => false,
                }
            })
        })
    }

    fn enterprise_manager_sub_selected(&self, sub: &str, excluded: bool) -> bool {
        self.matches_selection(excluded, |candidate| {
            if candidate.eq_ignore_ascii_case(ENTERPRISE_USER_SCHEMA) {
                return true;
            }
            enterprise_suffix(candidate).is_some_and(|suffix| {
                match parse_enterprise_suffix(suffix) {
                    Some((idx, None)) => {
                        ENTERPRISE_ATTRIBUTES[idx].eq_ignore_ascii_case(enterprise::MANAGER)
                    }
                    Some((idx, Some(sidx))) => {
                        ENTERPRISE_ATTRIBUTES[idx].eq_ignore_ascii_case(enterprise::MANAGER)
                            && enterprise::FIELDS[sidx].0.eq_ignore_ascii_case(sub)
                    }
                    None => false,
                }
            })
        })
    }

    fn filter_enterprise_inclusion(&self, enterprise: &mut Value) {
        let Some(object) = enterprise.as_object_mut() else {
            return;
        };
        let selected: Vec<String> = object
            .keys()
            .filter(|key| {
                if key.eq_ignore_ascii_case("deprovisioned_at") {
                    return false;
                }
                match ENTERPRISE_ATTRIBUTES
                    .iter()
                    .find(|attr| attr.eq_ignore_ascii_case(key))
                {
                    Some(canonical) => self.enterprise_attr_selected(canonical, false),
                    None => false,
                }
            })
            .cloned()
            .collect();
        object.retain(|key, _| selected.iter().any(|keep| keep == key));
        if !self.enterprise_manager_whole_selected(false)
            && let Some(manager_key) = object
                .keys()
                .find(|key| key.eq_ignore_ascii_case(enterprise::MANAGER))
                .cloned()
        {
            let remove_manager = if let Some(manager) =
                object.get_mut(&manager_key).and_then(Value::as_object_mut)
            {
                let keep: Vec<String> = manager
                    .keys()
                    .filter(|key| {
                        enterprise::FIELDS
                            .iter()
                            .find(|(name, _)| name.eq_ignore_ascii_case(key))
                            .is_some_and(|(canonical, _)| {
                                self.enterprise_manager_sub_selected(canonical, false)
                            })
                    })
                    .cloned()
                    .collect();
                manager.retain(|key, _| keep.iter().any(|name| name == key));
                manager.is_empty()
            } else {
                false
            };
            if remove_manager {
                object.remove(&manager_key);
            }
        }
    }

    fn filter_enterprise_exclusion(&self, enterprise: &mut Value) {
        let Some(object) = enterprise.as_object_mut() else {
            return;
        };
        let manager_whole_excluded = self.matches_selection(true, |candidate| {
            enterprise_suffix(candidate).is_some_and(|suffix| {
                matches!(parse_enterprise_suffix(suffix), Some((idx, None)) if ENTERPRISE_ATTRIBUTES[idx].eq_ignore_ascii_case(enterprise::MANAGER))
            })
        });
        let mut remove_top: Vec<String> = Vec::new();
        for key in object.keys() {
            if key.eq_ignore_ascii_case("deprovisioned_at") {
                continue;
            }
            if key.eq_ignore_ascii_case(enterprise::MANAGER) {
                if manager_whole_excluded {
                    remove_top.push(key.clone());
                }
                continue;
            }
            let excluded = self.matches_selection(true, |candidate| {
                enterprise_suffix(candidate).is_some_and(|suffix| {
                    matches!(parse_enterprise_suffix(suffix), Some((idx, None)) if ENTERPRISE_ATTRIBUTES[idx].eq_ignore_ascii_case(key))
                })
            });
            if excluded {
                remove_top.push(key.clone());
            }
        }
        for key in remove_top {
            object.remove(&key);
        }
        if !manager_whole_excluded
            && let Some(manager_key) = object
                .keys()
                .find(|key| key.eq_ignore_ascii_case(enterprise::MANAGER))
                .cloned()
            && let Some(manager) = object.get_mut(&manager_key).and_then(Value::as_object_mut)
        {
            let mut remove_subs: Vec<String> = Vec::new();
            for key in manager.keys() {
                let excluded = self.matches_selection(true, |candidate| {
                    enterprise_suffix(candidate).is_some_and(
                        |suffix| match parse_enterprise_suffix(suffix) {
                            Some((idx, Some(sidx))) => {
                                ENTERPRISE_ATTRIBUTES[idx].eq_ignore_ascii_case(enterprise::MANAGER)
                                    && enterprise::FIELDS[sidx].0.eq_ignore_ascii_case(key)
                            }
                            _ => false,
                        },
                    )
                });
                if excluded {
                    remove_subs.push(key.clone());
                }
            }
            for key in remove_subs {
                manager.remove(&key);
            }
            if manager.is_empty() {
                object.remove(&manager_key);
            }
        }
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
                if urn_lexically_eq(name, ENTERPRISE_USER_SCHEMA) {
                    if self.enterprise_whole_selected(false) {
                        return true;
                    }
                    return ENTERPRISE_ATTRIBUTES
                        .iter()
                        .any(|attr| self.enterprise_attr_selected(attr, false));
                }
                if schema_by_id(schemas, name).is_some() {
                    // The custom projector has already applied field-level
                    // selection and retained only selected or always fields.
                    return true;
                }
                self.matches_attribute(name, false)
            });
            if !self.enterprise_whole_selected(false)
                && let Some(enterprise) = object.get_mut(ENTERPRISE_USER_SCHEMA)
            {
                self.filter_enterprise_inclusion(enterprise);
                if enterprise.as_object().is_some_and(|map| map.is_empty()) {
                    object.remove(ENTERPRISE_USER_SCHEMA);
                }
            }
        }
        if self.has_exclusion() {
            if self.matches_attribute(ENTERPRISE_USER_SCHEMA, true) {
                object.remove(ENTERPRISE_USER_SCHEMA);
            } else if let Some(enterprise) = object.get_mut(ENTERPRISE_USER_SCHEMA) {
                self.filter_enterprise_exclusion(enterprise);
                if enterprise.as_object().is_some_and(|map| map.is_empty()) {
                    object.remove(ENTERPRISE_USER_SCHEMA);
                }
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
                    !urn_lexically_eq(schema, CORE_USER_SCHEMA) && object.contains_key(*schema)
                })
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let mut returned_schemas = vec![CORE_USER_SCHEMA.to_owned()];
            for schema in extension_schemas {
                if !returned_schemas
                    .iter()
                    .any(|returned| urn_lexically_eq(returned, &schema))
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

    pub(in crate::inbound) fn validate_root_selection(&self, schemas: &Schemas) -> QidResult<()> {
        self.validate_paths(|path| {
            if validate_selection_path(path, schemas).is_ok()
                || Self::is_valid_group_path(path)
                || Self::valid_auxiliary_path(path, CORE_DEVICE_SCHEMA)
                || Self::valid_auxiliary_path(path, QID_EVENT_SUBSCRIPTION_SCHEMA)
            {
                Ok(())
            } else {
                Err(invalid("unsupported SCIM attribute selection path"))
            }
        })
    }

    fn is_valid_group_path(path: &str) -> bool {
        let attribute = group_selection_path(path);
        if attribute == CORE_GROUP_SCHEMA {
            return true;
        }
        if [
            "id",
            "schemas",
            "meta",
            "externalId",
            "displayName",
            "members",
        ]
        .iter()
        .any(|name| attribute.eq_ignore_ascii_case(name))
        {
            return true;
        }
        group_member_subattribute(attribute).is_some_and(|child| {
            MEMBER_SUBATTRIBUTES
                .iter()
                .any(|(name, _)| child.eq_ignore_ascii_case(name))
        })
    }

    fn whole_schema(path: &str, schema: &str) -> bool {
        if schema == CORE_DEVICE_SCHEMA {
            urn_lexically_eq(path, schema)
        } else {
            path.eq_ignore_ascii_case(schema)
        }
    }

    fn valid_auxiliary_path(path: &str, schema: &str) -> bool {
        let fields = match schema {
            CORE_DEVICE_SCHEMA => &["active", "externalId", "displayName", "mudUrl"],
            QID_EVENT_SUBSCRIPTION_SCHEMA => &["callback", "eventTypes", "enabled", "createdAt"],
            _ => return false,
        };
        let name = crate::inbound::qualified_attribute(path, schema).unwrap_or(path);
        Self::whole_schema(path, schema)
            || crate::inbound::patch_path::canonical(name, &["id", "schemas", "meta"]).is_some()
            || crate::inbound::patch_path::canonical(name, fields).is_some()
            || (schema == CORE_DEVICE_SCHEMA
                && (path.eq_ignore_ascii_case(QID_DEVICE_METADATA_SCHEMA)
                    || crate::inbound::qualified_attribute(path, QID_DEVICE_METADATA_SCHEMA)
                        .is_some_and(|field| {
                            crate::inbound::patch_path::canonical(
                                field,
                                crate::inbound::DEVICE_METADATA_FIELDS,
                            )
                            .is_some()
                        })))
    }

    pub(in crate::inbound) fn auxiliary(
        query: Option<&str>,
        schema: &str,
        allowed: impl Fn(&str) -> bool,
    ) -> QidResult<Self> {
        let projection = Self::parse_query(query, allowed)?;
        projection.validate_auxiliary(schema)?;
        Ok(projection)
    }

    pub(in crate::inbound) fn validate_auxiliary(&self, schema: &str) -> QidResult<()> {
        self.validate_exclusive()?;
        self.validate_paths(|path| {
            if Self::valid_auxiliary_path(path, schema) {
                Ok(())
            } else {
                Err(invalid("unsupported SCIM attribute selection path"))
            }
        })
    }

    pub(in crate::inbound) fn auxiliary_scope(&self) -> Option<[String; 2]> {
        self.has_resource_selection().then(|| {
            let excluded = self.has_exclusion();
            let mut paths: Vec<_> = self
                .selection(excluded)
                .map(str::to_ascii_lowercase)
                .collect();
            paths.sort_unstable();
            paths.dedup();
            let mut scope = [String::new(), String::new()];
            // A comma alone cannot represent a validated path list. Keep an
            // explicit empty array distinct from the opposite selection mode.
            scope[usize::from(excluded)] = if paths.is_empty() {
                ",".into()
            } else {
                paths.join(",")
            };
            scope
        })
    }

    fn auxiliary_field(&self, schema: &str, name: &str) -> bool {
        let matches = |path: &str| {
            Self::whole_schema(path, schema)
                || (schema != QID_DEVICE_METADATA_SCHEMA && path.eq_ignore_ascii_case(name))
                || crate::inbound::qualified_attribute(path, schema)
                    .is_some_and(|attr| attr.eq_ignore_ascii_case(name))
        };
        !self.matches_selection(true, matches)
            && (!self.has_inclusion() || self.matches_selection(false, matches))
    }

    pub(in crate::inbound) fn project_auxiliary(&self, schema: &str, mut resource: Value) -> Value {
        if self.has_resource_selection()
            && let Some(object) = resource.as_object_mut()
        {
            object.retain(|name, value| match name.as_str() {
                "id" | "schemas" => true,
                QID_DEVICE_METADATA_SCHEMA => value.as_object_mut().is_some_and(|metadata| {
                    metadata
                        .retain(|field, _| self.auxiliary_field(QID_DEVICE_METADATA_SCHEMA, field));
                    !metadata.is_empty()
                }),
                _ => self.auxiliary_field(schema, name),
            });
            if !object.contains_key(QID_DEVICE_METADATA_SCHEMA)
                && let Some(schemas) = object.get_mut("schemas").and_then(Value::as_array_mut)
            {
                schemas.retain(|uri| uri != QID_DEVICE_METADATA_SCHEMA);
            }
        }
        resource
    }

    pub(in crate::inbound) fn for_write(input: &Input) -> Self {
        let mut result = Self::default();
        for (id, object) in &input.objects {
            result.record_object(id, object);
        }
        result
    }

    pub(in crate::inbound) fn for_patch(request: &PatchRequest) -> Self {
        let mut result = Self::default();
        for op in &request.operations {
            if !op.op.eq_ignore_ascii_case("remove")
                && let Some(value) = op.value.as_ref()
            {
                if let Some(path) = op.path.as_deref().filter(|path| !path.is_empty()) {
                    if value.is_object() {
                        result.record_object(path, value);
                    } else {
                        result.written_paths.insert(path.to_ascii_lowercase());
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
            self.written_objects
                .entry(schema.to_owned())
                .or_default()
                .extend(object.keys().map(|name| name.to_ascii_lowercase()));
        }
    }

    pub(crate) fn project(&self, schemas: &Schemas, user: &ScimUser) -> Map<String, Value> {
        let mut result = Map::new();
        if user.custom_attributes.is_empty() {
            return result;
        }
        for schema in schemas {
            let Some(stored) = user.custom_attributes.get(&schema.storage_key()) else {
                continue;
            };
            let written = self
                .written_objects
                .iter()
                .filter(|(id, _)| urn_lexically_eq(id, &schema.id))
                .map(|(_, names)| names)
                .collect::<Vec<_>>();
            let mut object = Map::new();
            for attr in &schema.attributes {
                let name = attr.name.to_ascii_lowercase();
                if let Some(value) = stored.get(&name) {
                    let returned = attr.returned();
                    if returned == "never" {
                        continue;
                    }
                    let path = format!("{}:{}", schema.id, attr.name);
                    let selected = self.matches_custom_selection(&schema.id, &path, false);
                    let visible = match returned {
                        "always" => true,
                        "request" => {
                            selected
                                || self.written_paths.contains(&path.to_ascii_lowercase())
                                || written.iter().any(|names| names.contains(&name))
                        }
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
