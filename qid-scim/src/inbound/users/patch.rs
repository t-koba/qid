use super::*;

pub(super) fn apply_user_patch<'a>(
    user: &mut ScimUser,
    mut op: PatchOperation,
    schemas: &'a custom::Schemas,
    written: &mut BTreeSet<&'a str>,
) -> WriteResult<()> {
    if let Some(path) = op
        .path
        .as_deref()
        .and_then(|path| {
            patch_path::qualified_core_attribute(
                path,
                crate::inbound::CORE_USER_SCHEMA,
                &["userName", "externalId", "active", "name", "emails"],
            )
        })
        .map(str::to_owned)
    {
        op.path = Some(path);
    }
    let op_name = op.op.to_ascii_lowercase();
    let path = op.path.as_deref().unwrap_or_default();
    let filtered_add = op_name == "add" && path.contains(['[', ']']);
    // Validate a filtered-add target before its value so unsupported paths keep
    // the SCIM invalidPath response even when the request omits value.
    let add_selection = if filtered_add {
        let selection = filter::parse_value_path(
            path,
            "emails",
            &crate::inbound::schemas::EMAIL_SUBATTRIBUTES,
        )
        .map_err(|_| WriteError::InvalidPath("unsupported SCIM PATCH add value path"))?;
        if selection.subattribute.is_none() {
            return Err(WriteError::InvalidPath(
                "SCIM PATCH add value path must name an email subattribute",
            ));
        }
        Some(selection)
    } else {
        None
    };
    require_patch_value(&op).map_err(|err| {
        if filtered_add {
            WriteError::InvalidValue(err)
        } else {
            err.into()
        }
    })?;
    let mut value = op.value.into_option();
    if path.is_empty() && matches!(op_name.as_str(), "add" | "replace") {
        let Some(serde_json::Value::Object(mut object)) = value else {
            return Err(QidError::BadRequest {
                message: "pathless SCIM PATCH value must be an object".into(),
            }
            .into());
        };
        custom::patch_object(
            schemas,
            &mut user.custom_attributes,
            written,
            &op_name,
            &mut object,
        )?;
        for (attribute, value) in object {
            apply_user_attribute(user, &op_name, &attribute, Some(value), false)?;
        }
        return Ok(());
    }
    if !filtered_add
        && custom::patch(
            schemas,
            &mut user.custom_attributes,
            written,
            &op_name,
            path,
            &mut value,
        )?
    {
        return Ok(());
    }
    if filtered_add || path.contains('[') {
        return patch_email_selection(&mut user.emails_json, &op_name, path, add_selection, value);
    }
    apply_user_attribute(user, &op_name, path, value, true)
}

pub(super) fn apply_user_attribute(
    user: &mut ScimUser,
    op_name: &str,
    path: &str,
    mut value: Option<serde_json::Value>,
    explicit_path: bool,
) -> WriteResult<()> {
    if explicit_path && let Some((key, ty)) = patch_path::name_subattribute(path) {
        let value = match (op_name, value) {
            ("add" | "replace", Some(value)) => {
                crate::inbound::complex::validate_subattribute(ty, &value, "name", key)?;
                Some(value)
            }
            ("remove", _) => None,
            _ => return Err(crate::inbound::unsupported_patch(op_name, path).into()),
        };
        if let Some(name) = user.name_json.as_object_mut() {
            name.retain(|stored, _| !stored.eq_ignore_ascii_case(key));
            if let Some(value) = value {
                name.insert(key.to_owned(), value);
            }
        } else if value.is_some() {
            return Err(QidError::BadRequest {
                message: "name must be an object".into(),
            }
            .into());
        }
        return Ok(());
    }
    let attribute = if explicit_path {
        if patch_path::enterprise_container(path) {
            ENTERPRISE_USER_SCHEMA
        } else {
            patch_path::canonical(
                path,
                &["userName", "externalId", "active", "name", "emails"],
            )
            .unwrap_or(path)
        }
    } else {
        path
    };
    // Canonicalize the advertised complex containers before storing them.
    match (attribute, value.as_mut()) {
        ("name", Some(value)) => crate::inbound::complex::validate_name(value)?,
        ("emails", Some(value)) => crate::inbound::complex::validate_emails(value)?,
        _ => {}
    }
    let exact_schema = |schema| {
        path == schema
            || path
                .strip_prefix(schema)
                .is_some_and(|rest| rest.starts_with(':'))
    };
    let unsupported_urn_path = crate::inbound::has_urn_scheme(path)
        && attribute != ENTERPRISE_USER_SCHEMA
        && !(if explicit_path {
            patch_path::qualified_attribute(path, ENTERPRISE_USER_SCHEMA).is_some()
        } else {
            exact_schema(ENTERPRISE_USER_SCHEMA)
        })
        && !exact_schema(crate::inbound::CORE_USER_SCHEMA);
    let bad = matches!(value.as_ref(), Some(v) if reject_unsupported_user_extensions(v).is_err());
    if unsupported_urn_path || bad {
        return Err(unsupported_schema_error().into());
    }
    match (op_name, attribute) {
        ("add" | "replace", "userName") => user.user_name = string_value(value, "userName")?,
        ("add" | "replace", "externalId") => {
            let new_value = string_value(value, "externalId")?;
            if user.directory_provider_id.is_some() {
                if user.external_id.as_deref() != Some(new_value.as_str()) {
                    return Err(owned_external_id_conflict("changed").into());
                }
            } else {
                user.external_id = Some(new_value);
            }
        }
        ("add" | "replace", "active") => user.active = bool_value(value, "active")?,
        ("replace", "name") => {
            let value = value.unwrap_or(serde_json::json!({}));
            merge_complex_replace(&mut user.name_json, value, "name")?;
        }
        ("add", "name") => merge_complex_add(&mut user.name_json, value, "name")?,
        ("add", "emails") => {
            let sets_primary = patch_sets_primary(value.as_ref());
            merge_complex_add(&mut user.emails_json, value, "emails")?;
            if sets_primary {
                enforce_email_primary(&mut user.emails_json);
            }
        }
        ("replace", "emails") => {
            let sets_primary = patch_sets_primary(value.as_ref());
            user.emails_json = value.unwrap_or(serde_json::json!([]));
            if sets_primary {
                enforce_email_primary(&mut user.emails_json);
            }
        }
        ("add" | "replace", ENTERPRISE_USER_SCHEMA | "enterprise") => {
            let mut updates = enterprise::validate_extension_patch(value.unwrap_or(Value::Null))?;
            if let Some(Value::Object(manager)) = updates.remove(enterprise::MANAGER) {
                let target = user
                    .enterprise_json
                    .as_object_mut()
                    .ok_or_else(|| crate::inbound::complex::invalid("enterprise", "an object"))?;
                enterprise::merge_manager(target, manager);
            }
            let updates = Value::Object(updates);
            if op_name == "replace" {
                merge_complex_replace(&mut user.enterprise_json, updates, "enterprise")?;
            } else {
                merge_complex_add(&mut user.enterprise_json, Some(updates), "enterprise")?;
            }
        }
        ("remove", "externalId") => {
            if user.directory_provider_id.is_some() {
                return Err(owned_external_id_conflict("removed").into());
            }
            user.external_id = None;
        }
        ("remove", "active") => user.active = false,
        ("remove", "name") => user.name_json = serde_json::json!({}),
        ("remove", "emails") => user.emails_json = serde_json::json!([]),
        ("remove", ENTERPRISE_USER_SCHEMA) | ("remove", "enterprise") => {
            if enterprise::has_display_name(&user.enterprise_json) {
                return Err(enterprise::READ_ONLY);
            }
            user.enterprise_json = serde_json::json!({});
        }
        _ if explicit_path => apply_enterprise_patch(user, op_name, path, value)?,
        _ => return Err(crate::inbound::unsupported_patch(op_name, path).into()),
    }
    Ok(())
}

pub(super) fn patch_email_selection(
    emails: &mut Value,
    op: &str,
    path: &str,
    parsed_selection: Option<filter::ValuePath<'_>>,
    value: Option<Value>,
) -> WriteResult<()> {
    if !matches!(op, "add" | "remove" | "replace") {
        return Err(crate::inbound::unsupported_patch(op, path).into());
    }
    let add = op == "add";
    let selection = match parsed_selection {
        Some(selection) => selection,
        None => filter::parse_value_path(
            path,
            "emails",
            &crate::inbound::schemas::EMAIL_SUBATTRIBUTES,
        )
        .map_err(|err| {
            if add {
                WriteError::InvalidPath("unsupported SCIM PATCH add value path")
            } else {
                err.into()
            }
        })?,
    };
    if add && selection.subattribute.is_none() {
        return Err(WriteError::InvalidPath(
            "SCIM PATCH add value path must name an email subattribute",
        ));
    }
    if op == "remove" {
        if let Some(items) = emails.as_array_mut() {
            if let Some((key, _)) = selection.subattribute {
                for item in items.iter_mut().filter(|item| selection.matches(item)) {
                    if let Some(record) = item.as_object_mut() {
                        record.remove(key);
                    }
                }
            } else {
                items.retain(|item| !selection.matches(item));
            }
        }
        return Ok(());
    }

    let items = emails.as_array_mut().ok_or(WriteError::NoTarget)?;
    let mut selected = items
        .iter_mut()
        .enumerate()
        .filter(|(_, item)| selection.matches(item));
    let first = selected.next().ok_or(WriteError::NoTarget)?;
    if add && selected.next().is_some() {
        return Err(WriteError::InvalidPath(
            "SCIM PATCH add value path matched more than one email record",
        ));
    }
    let mut value = value.unwrap_or(Value::Null);
    let sets_primary = if let Some((key, ty)) = selection.subattribute {
        crate::inbound::complex::validate_subattribute(ty, &value, "emails", key).map_err(
            |err| {
                if add {
                    WriteError::InvalidValue(err)
                } else {
                    err.into()
                }
            },
        )?;
        key == "primary" && value.as_bool() == Some(true)
    } else {
        crate::inbound::complex::validate_email(&mut value)?;
        email_is_primary(&value)
    };
    let mut last_match = first.0;
    for (index, item) in std::iter::once(first).chain(selected) {
        if let Some((key, _)) = selection.subattribute {
            if let Some(record) = item.as_object_mut() {
                record.insert(key.into(), value.clone());
            }
        } else {
            *item = value.clone();
        }
        last_match = index;
    }
    if sets_primary {
        set_email_primary(items, last_match);
    }
    Ok(())
}

pub(super) fn email_is_primary(item: &Value) -> bool {
    item.get("primary").and_then(Value::as_bool) == Some(true)
}

pub(super) fn patch_sets_primary(value: Option<&serde_json::Value>) -> bool {
    value
        .and_then(serde_json::Value::as_array)
        .is_some_and(|items| items.iter().any(email_is_primary))
}

/// Repair duplicate primary flags on create/PUT; leave valid arrays unchanged.
pub(super) fn normalize_duplicate_email_primary(emails: &mut serde_json::Value) {
    let Some(items) = emails.as_array() else {
        return;
    };
    if items
        .iter()
        .filter(|item| email_is_primary(item))
        .take(2)
        .count()
        == 2
    {
        enforce_email_primary(emails);
    }
}

/// Keep at most one primary email; the last `true` entry in array order wins.
pub(super) fn enforce_email_primary(emails: &mut serde_json::Value) {
    let Some(items) = emails.as_array_mut() else {
        return;
    };
    if let Some(primary) = items.iter().rposition(email_is_primary) {
        set_email_primary(items, primary);
    }
}

pub(super) fn set_email_primary(items: &mut [Value], primary: usize) {
    for (index, item) in items.iter_mut().enumerate() {
        if index != primary
            && let Some(object) = item.as_object_mut()
        {
            object.insert("primary".into(), serde_json::Value::Bool(false));
        }
    }
}

pub(super) fn merge_complex_add(
    target: &mut serde_json::Value,
    value: Option<serde_json::Value>,
    attribute: &str,
) -> Result<(), QidError> {
    let bad = |expected: &str| QidError::BadRequest {
        message: format!("{attribute} must be {expected}"),
    };
    if target.is_array() || value.as_ref().is_some_and(|v| v.is_array()) {
        let (Some(stored), Some(serde_json::Value::Array(added))) = (target.as_array_mut(), value)
        else {
            return Err(bad("an array"));
        };
        stored.extend(added);
        return Ok(());
    }
    let (Some(serde_json::Value::Object(added)), Some(stored)) = (value, target.as_object_mut())
    else {
        return Err(bad("an object"));
    };
    stored.extend(added);
    Ok(())
}

/// Replace the supplied subattributes of a complex object, preserving omitted ones.
pub(super) fn merge_complex_replace(
    target: &mut serde_json::Value,
    value: serde_json::Value,
    attribute: &str,
) -> Result<(), QidError> {
    let bad = || QidError::BadRequest {
        message: format!("{attribute} must be an object"),
    };
    let (Some(target), Some(updates)) = (target.as_object_mut(), value.as_object()) else {
        return Err(bad());
    };
    merge_object_attributes(target, updates, attribute)
}

pub(super) fn merge_object_attributes(
    target: &mut serde_json::Map<String, serde_json::Value>,
    updates: &serde_json::Map<String, serde_json::Value>,
    attribute: &str,
) -> Result<(), QidError> {
    let mut merged = target.clone();
    merge_object_attributes_into(&mut merged, updates, attribute)?;
    *target = merged;
    Ok(())
}

pub(super) fn merge_object_attributes_into(
    target: &mut serde_json::Map<String, serde_json::Value>,
    updates: &serde_json::Map<String, serde_json::Value>,
    attribute: &str,
) -> Result<(), QidError> {
    let mut seen = BTreeSet::new();
    for (key, update) in updates {
        if !seen.insert(key.to_ascii_lowercase()) {
            return Err(QidError::BadRequest {
                message: format!("{attribute} attribute names must be unique ignoring case"),
            });
        }
        let existing_key = {
            let mut matches = target
                .keys()
                .filter(|existing| existing.eq_ignore_ascii_case(key));
            let first = matches.next().cloned();
            if matches.next().is_some() {
                return Err(QidError::Conflict {
                    message: format!(
                        "stored {attribute} attribute names are ambiguous ignoring case"
                    ),
                });
            }
            first
        };
        let target_key = existing_key.unwrap_or_else(|| key.clone());
        if let Some(updates) = update.as_object() {
            let mut nested = match target.get(&target_key) {
                Some(serde_json::Value::Object(existing)) => existing.clone(),
                _ => serde_json::Map::new(),
            };
            merge_object_attributes_into(&mut nested, updates, attribute)?;
            target.insert(target_key, serde_json::Value::Object(nested));
            continue;
        }
        target.insert(target_key, update.clone());
    }
    Ok(())
}

pub(super) fn apply_enterprise_patch(
    user: &mut ScimUser,
    op_name: &str,
    path: &str,
    value: Option<serde_json::Value>,
) -> WriteResult<()> {
    let Some(attribute) = patch_path::enterprise_attribute(path) else {
        return Err(crate::inbound::unsupported_patch(op_name, path).into());
    };
    let Some(object) = user.enterprise_json.as_object_mut() else {
        user.enterprise_json = serde_json::json!({});
        return apply_enterprise_patch(user, op_name, path, value);
    };
    if attribute.eq_ignore_ascii_case(enterprise::MANAGER)
        || enterprise::manager_suffix(attribute).is_some()
    {
        return enterprise::patch_manager(object, op_name, attribute, value);
    }
    let canonical = patch_path::canonical(
        attribute,
        &[
            "employeeNumber",
            "costCenter",
            "organization",
            "division",
            "department",
        ],
    );
    let preferred = canonical.unwrap_or(attribute);
    let existing = if object.contains_key(preferred) {
        preferred.to_owned()
    } else if object.contains_key(attribute) {
        attribute.to_owned()
    } else {
        object
            .keys()
            .find(|key| key.eq_ignore_ascii_case(attribute))
            .map_or_else(|| preferred.to_owned(), String::clone)
    };
    match op_name {
        "add" | "replace" => {
            let value = value.ok_or_else(|| QidError::BadRequest {
                message: format!("{attribute} value is required"),
            })?;
            if preferred != existing && canonical.is_some() {
                object.remove(&existing);
            }
            object.insert(canonical.map_or(existing, str::to_owned), value);
        }
        "remove" => {
            object.remove(&existing);
        }
        _ => return Err(crate::inbound::unsupported_patch(op_name, path).into()),
    }
    Ok(())
}
