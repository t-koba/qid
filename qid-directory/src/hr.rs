use super::*;

/// Resolve the single realm user an HR record refers to.
///
/// HR records carry no provider identity, so a shared raw `external_id` is
/// ambiguous even when matches have different server-owned directory owners.
/// `enterprise_json` is never consulted. Returns `Ok(None)` when nothing
/// matches and fails closed with `Conflict` for multiple matches; repository
/// order never selects the target.
pub(crate) fn find_hr_user<'a>(
    users: &'a [ScimUser],
    external_id: &str,
) -> QidResult<Option<&'a ScimUser>> {
    let mut candidates = users
        .iter()
        .filter(|user| user.external_id.as_deref() == Some(external_id));
    let Some(user) = candidates.next() else {
        return Ok(None);
    };
    if candidates.next().is_some() {
        return Err(QidError::Conflict {
            message: format!(
                "multiple users share HR external_id '{external_id}'; import target is ambiguous"
            ),
        });
    }
    Ok(Some(user))
}

pub(crate) fn scim_user_from_hr_record(realm_id: &str, record: &HrRecord) -> QidResult<ScimUser> {
    let mut user = ScimUser {
        id: ulid::Ulid::new().to_string(),
        realm_id: realm_id.to_string(),
        external_id: Some(record.external_id.clone()),
        user_name: record.user_name.clone(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    };
    apply_hr_record(&mut user, record)?;
    Ok(user)
}

pub(crate) fn apply_hr_record(user: &mut ScimUser, record: &HrRecord) -> QidResult<()> {
    user.external_id = Some(record.external_id.clone());
    user.user_name = record.user_name.clone();
    user.active = true;
    // Any reactivation clears the authoritative timestamp and stale marker so
    // a later disable gets a fresh timestamp. Limited to lifecycle metadata;
    // department/manager clearing follows the mover-clear contract in
    // `mark_hr_source` (Mover `None` clears, other events preserve).
    clear_deprovisioned(user);
    user.name_json = record
        .display_name
        .as_ref()
        .map(|display_name| serde_json::json!({ "formatted": display_name }))
        .unwrap_or_else(|| serde_json::json!({}));
    user.emails_json = record
        .email
        .as_ref()
        .map(|email| serde_json::json!([{ "value": email, "primary": true }]))
        .unwrap_or_else(|| serde_json::json!([]));
    mark_hr_source(user, record)?;
    Ok(())
}

/// Project HR organizational fields into stored enterprise attributes.
///
/// A `Mover` record with `department`/`manager_external_id` set to `None`
/// clears that previously stored enterprise field, so former organizational
/// attributes do not linger. `Joiner`/`Leaver` records with `None` preserve
/// the stored value. `Some` always sets. Unrelated enterprise attributes are
/// preserved.
pub(crate) fn mark_hr_source(user: &mut ScimUser, record: &HrRecord) -> QidResult<()> {
    let mut enterprise = user
        .enterprise_json
        .as_object()
        .cloned()
        .unwrap_or_default();
    let clears_on_none = matches!(record.event, LifecycleEvent::Mover);
    match &record.department {
        Some(department) => {
            enterprise.insert(
                "department".to_string(),
                serde_json::Value::String(department.clone()),
            );
        }
        None if clears_on_none => {
            enterprise.remove("department");
        }
        None => {}
    }
    match &record.manager_external_id {
        Some(manager) => {
            enterprise.insert(
                "manager".to_string(),
                serde_json::json!({ "externalId": manager }),
            );
        }
        None if clears_on_none => {
            enterprise.remove("manager");
        }
        None => {}
    }
    enterprise.insert(
        "source".to_string(),
        serde_json::Value::String(HR_SOURCE_SCHEMA.to_string()),
    );
    set_employment_state_value(
        &mut enterprise,
        employment_state_for_lifecycle(&record.event),
    )?;
    user.enterprise_json = serde_json::Value::Object(enterprise);
    Ok(())
}
