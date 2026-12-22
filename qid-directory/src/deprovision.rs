use super::*;

/// Resolve the single realm user an SLA event refers to.
///
/// Matches only the server-owned `ScimUser.directory_provider_id` and raw
/// `external_id`; `enterprise_json` is never consulted. Returns `Ok(None)` when
/// nothing matches, and fails closed with `Conflict` when an `external_id`
/// (or a provider-scoped pair) matches more than one user, or with
/// `BadRequest` when `provider_id` is present but blank.
pub(crate) fn find_deprovision_user<'a>(
    users: &'a [ScimUser],
    event: &DeprovisionEvent,
) -> QidResult<Option<&'a ScimUser>> {
    let candidates: Vec<&'a ScimUser> = users
        .iter()
        .filter(|user| user.external_id.as_deref() == Some(event.external_id.as_str()))
        .collect();
    match event.provider_id.as_deref() {
        Some(provider_id) => {
            if provider_id.trim().is_empty() {
                return Err(QidError::BadRequest {
                    message: "deprovision event provider_id must not be blank".to_string(),
                });
            }
            let scoped: Vec<&'a ScimUser> = candidates
                .into_iter()
                .filter(|user| user.directory_provider_id.as_deref() == Some(provider_id))
                .collect();
            if scoped.len() > 1 {
                return Err(QidError::Conflict {
                    message: format!(
                        "multiple users share external_id '{}' for provider '{}'; data requires explicit migration",
                        event.external_id, provider_id
                    ),
                });
            }
            Ok(scoped.into_iter().next())
        }
        None => {
            if candidates.len() > 1 {
                return Err(QidError::Conflict {
                    message: format!(
                        "multiple users share external_id '{}'; provide provider_id to disambiguate",
                        event.external_id
                    ),
                });
            }
            Ok(candidates.into_iter().next())
        }
    }
}

/// Audit leaver deprovisioning SLA without order-dependent user selection.
///
/// Provider-scoped LDAP sync permits identical raw DNs across providers, so
/// `DeprovisionEvent.provider_id`, when present, selects the single realm user
/// whose server-owned `ScimUser.directory_provider_id` plus `external_id`
/// both match. A blank `provider_id` is rejected. A legacy event without
/// `provider_id` is reported only when exactly one realm user carries the
/// `external_id`; multiple matches (including duplicates within one provider)
/// fail closed with `QidError::Conflict` telling the caller to provide
/// `provider_id`. Ownership is never inferred from `enterprise_json`.
pub async fn audit_deprovision_sla<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    leaver_events: &[DeprovisionEvent],
    sla_seconds: u64,
    now: u64,
) -> QidResult<Vec<DeprovisionSlaFinding>> {
    let users = state
        .repo
        .list_scim_users(&RealmId::from(realm_id.to_string()))
        .await?;
    let mut findings = Vec::with_capacity(leaver_events.len());
    for event in leaver_events {
        let due_at = event.occurred_at.saturating_add(sla_seconds);
        let user = find_deprovision_user(&users, event)?;
        let finding = match user {
            Some(user) => {
                let deprovisioned_at = user_deprovisioned_at(user);
                let status = if user.active && now <= due_at {
                    DeprovisionSlaStatus::Pending
                } else if user.active {
                    DeprovisionSlaStatus::Violated
                } else if deprovisioned_at.is_some_and(|ts| ts <= due_at) {
                    DeprovisionSlaStatus::Met
                } else {
                    DeprovisionSlaStatus::Violated
                };
                DeprovisionSlaFinding {
                    external_id: event.external_id.clone(),
                    user_id: Some(user.id.clone()),
                    due_at,
                    deprovisioned_at,
                    status,
                }
            }
            None => DeprovisionSlaFinding {
                external_id: event.external_id.clone(),
                user_id: None,
                due_at,
                deprovisioned_at: None,
                status: DeprovisionSlaStatus::MissingUser,
            },
        };
        findings.push(finding);
    }
    Ok(findings)
}

pub(crate) fn user_deprovisioned_at(user: &ScimUser) -> Option<u64> {
    // Authority is the server-owned field only. Legacy or forged
    // `enterprise_json.deprovisioned_at` markers are never consulted and are
    // never backfilled; old rows read as `None` until a new lifecycle
    // transition stamps them.
    user.deprovisioned_at
}

pub fn user_employment_state(user: &ScimUser) -> Option<EmploymentState> {
    user.enterprise_json
        .get("employment_state")
        .and_then(|value| value.as_str())
        .and_then(|state| match state {
            "active" => Some(EmploymentState::Active),
            "inactive" => Some(EmploymentState::Inactive),
            "leave_pending" => Some(EmploymentState::LeavePending),
            _ => None,
        })
}

pub(crate) fn employment_state_for_lifecycle(event: &LifecycleEvent) -> EmploymentState {
    match event {
        LifecycleEvent::Joiner | LifecycleEvent::Mover => EmploymentState::Active,
        LifecycleEvent::Leaver => EmploymentState::Inactive,
    }
}

pub(crate) fn set_employment_state_value(
    enterprise: &mut serde_json::Map<String, serde_json::Value>,
    state: EmploymentState,
) -> QidResult<()> {
    let value = serde_json::to_value(state).map_err(|error| QidError::Internal {
        message: format!("employment state serialization failed: {error}"),
    })?;
    enterprise.insert("employment_state".to_string(), value);
    Ok(())
}

pub(crate) fn mark_deprovisioned(user: &mut ScimUser, deprovisioned_at: u64) -> QidResult<()> {
    // Unconditional transition stamp (missing-user deactivation, HR leaver):
    // overwrites the authoritative timestamp and projects it.
    user.deprovisioned_at = Some(deprovisioned_at);
    let mut enterprise = user
        .enterprise_json
        .as_object()
        .cloned()
        .unwrap_or_default();
    enterprise.insert(
        "lifecycle_source".to_string(),
        serde_json::Value::String(LIFECYCLE_SCHEMA.to_string()),
    );
    enterprise.insert(
        "deprovisioned_at".to_string(),
        serde_json::Value::Number(deprovisioned_at.into()),
    );
    set_employment_state_value(&mut enterprise, EmploymentState::Inactive)?;
    user.enterprise_json = serde_json::Value::Object(enterprise);
    Ok(())
}

/// Preserve-first disabled-snapshot stamp: set the authoritative timestamp
/// only when absent, then project the trusted value into `enterprise_json`
/// and mark employment inactive. Repeated disabled snapshots keep the first
/// timestamp.
pub(crate) fn ensure_deprovisioned(user: &mut ScimUser, synced_at: u64) -> QidResult<()> {
    let trusted = *user.deprovisioned_at.get_or_insert(synced_at);
    let mut enterprise = user
        .enterprise_json
        .as_object()
        .cloned()
        .unwrap_or_default();
    enterprise.insert(
        "lifecycle_source".to_string(),
        serde_json::Value::String(LIFECYCLE_SCHEMA.to_string()),
    );
    enterprise.insert(
        "deprovisioned_at".to_string(),
        serde_json::Value::Number(trusted.into()),
    );
    set_employment_state_value(&mut enterprise, EmploymentState::Inactive)?;
    user.enterprise_json = serde_json::Value::Object(enterprise);
    Ok(())
}

/// Reactivation: clear the authoritative timestamp and any stale or forged
/// enterprise marker. Only lifecycle metadata is touched.
pub(crate) fn clear_deprovisioned(user: &mut ScimUser) {
    user.deprovisioned_at = None;
    if let Some(object) = user.enterprise_json.as_object_mut() {
        object.remove("deprovisioned_at");
    } else {
        user.enterprise_json = serde_json::json!({});
    }
}

pub(crate) fn is_break_glass_user(user: &ScimUser) -> bool {
    user.enterprise_json
        .get("break_glass")
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
}
