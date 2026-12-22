use super::*;

// Ownership helpers deliberately read only the server-owned

// `directory_provider_id` and raw `external_id`. `enterprise_json` keys such
// as `source`, `ldap_dn`, or `ldap_provider_id` are informational and may be
// forged through SCIM, so they are never used as authority here.
/// Fail closed before any write when owned rows are ambiguous. Every row with
/// a trusted `directory_provider_id` must carry a non-blank owner and a
/// non-blank raw-DN `external_id`; duplicate `(provider_id, external_id)`
/// keys are rejected. `enterprise_json` is never consulted here. Rows without
/// an owner are skipped by this check and handled as unowned by the caller.
pub(crate) fn preflight_directory_ownership(existing: &[ScimUser]) -> QidResult<()> {
    let mut seen_keys = BTreeSet::new();
    for user in existing
        .iter()
        .filter(|user| user.directory_provider_id.is_some())
    {
        let owner = user.directory_provider_id.as_deref().unwrap_or_default();
        if owner.trim().is_empty() {
            return Err(QidError::Conflict {
                message: format!(
                    "LDAP user {} has blank provider ownership; explicit migration is required",
                    user.id
                ),
            });
        }
        let Some(dn) = user.external_id.as_deref() else {
            return Err(QidError::Conflict {
                message: format!(
                    "LDAP user {} owned by '{owner}' is missing raw-DN external_id",
                    user.id
                ),
            });
        };
        if dn.trim().is_empty() {
            return Err(QidError::Conflict {
                message: format!(
                    "LDAP user {} owned by '{owner}' has blank raw-DN external_id",
                    user.id
                ),
            });
        }
        if !seen_keys.insert((owner.to_string(), dn.to_string())) {
            return Err(QidError::Conflict {
                message: format!("duplicate LDAP ownership for provider '{owner}' dn {dn}"),
            });
        }
    }
    Ok(())
}

/// Simulate realm-scoped `user_name` uniqueness in write order (plan only).
///
/// `existing` holds the realm users and `planned` holds ordered
/// `(user_id, final_user_name)` pairs exactly as a run would write them.
/// A name held by a different id fails with `Conflict`; renames free the
/// previous name for later pairs.
pub(crate) fn preflight_planned_user_names(
    existing: &[ScimUser],
    planned: &[(String, String)],
) -> QidResult<()> {
    let mut holder: BTreeMap<String, String> = BTreeMap::new();
    for user in existing {
        holder.insert(user.user_name.clone(), user.id.clone());
    }
    let mut current: BTreeMap<String, String> = BTreeMap::new();
    for user in existing {
        current.insert(user.id.clone(), user.user_name.clone());
    }
    for (id, name) in planned {
        if let Some(owner) = holder.get(name)
            && owner != id
        {
            return Err(QidError::Conflict {
                message: format!("user_name '{name}' already exists in realm"),
            });
        }
        if current.get(id).is_some_and(|old| old == name) {
            continue;
        }
        if let Some(old) = current.get(id).cloned()
            && holder.get(&old).is_some_and(|owner| owner == id)
        {
            holder.remove(&old);
        }
        holder.insert(name.clone(), id.clone());
        current.insert(id.clone(), name.clone());
    }
    Ok(())
}
