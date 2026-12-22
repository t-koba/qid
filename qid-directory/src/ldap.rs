use super::*;

/// Reconcile one provider's LDAP snapshot into a realm.
///
/// `provider_id` is a stable, non-empty directory-provider identity stored in
/// the server-owned `ScimUser.directory_provider_id`. Ownership is never read
/// from `enterprise_json` (which SCIM clients can forge). Matching,
/// deactivation, and manager resolution use `(directory_provider_id,
/// external_id)` only, with `external_id` holding the raw DN. Rows without an
/// owner are never adopted, updated, or deactivated; a colliding unowned DN
/// fails the whole sync before any write, while unrelated ownerless rows do
/// not block it. Legacy rows need explicit internal migration, never inferred
/// ownership.
///
/// When `options.plan` is true, decisions/validation/conflicts are computed
/// identically but nothing is written; the returned counts predict a real run.
/// Plan mode preflights realm-scoped `user_name` uniqueness sequentially in
/// entry order exactly as a run would hit it; other storage failures (races,
/// concurrent changes) can still make a real run differ or fail.
pub async fn sync_ldap_entries<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    provider_id: &str,
    entries: &[LdapDirectoryEntry],
    options: LdapSyncOptions,
) -> QidResult<LdapSyncResult> {
    if provider_id.trim().is_empty() {
        return Err(QidError::BadRequest {
            message: "LDAP provider_id is required".to_string(),
        });
    }
    let mut seen_dns = BTreeSet::new();
    for entry in entries {
        validate_ldap_entry(entry)?;
        if !seen_dns.insert(entry.dn.clone()) {
            return Err(QidError::BadRequest {
                message: format!("duplicate LDAP dn {}", entry.dn),
            });
        }
    }
    let realm = RealmId::from(realm_id.to_string());
    let existing = state.repo.list_scim_users(&realm).await?;
    preflight_directory_ownership(&existing)?;
    // Unowned rows (no `directory_provider_id`) never match: a colliding DN
    // fails closed before any write, unrelated ownerless rows are ignored.
    // Forged `enterprise_json.source`/`ldap_dn` markers are not consulted.
    let unowned_dns = existing
        .iter()
        .filter(|user| user.directory_provider_id.is_none())
        .filter_map(|user| user.external_id.as_deref())
        .collect::<BTreeSet<_>>();
    for entry in entries {
        if unowned_dns.contains(entry.dn.as_str()) {
            return Err(QidError::Conflict {
                message: format!(
                    "LDAP dn {} collides with an unowned user; explicit migration is required",
                    entry.dn
                ),
            });
        }
    }
    let mut owned_by_dn = existing
        .iter()
        .filter(|user| user.directory_provider_id.as_deref() == Some(provider_id))
        .filter_map(|user| {
            user.external_id
                .as_deref()
                .map(|dn| (dn.to_string(), user.clone()))
        })
        .collect::<BTreeMap<_, _>>();
    let mut result = LdapSyncResult {
        created_user_ids: Vec::new(),
        updated_user_ids: Vec::new(),
        unchanged_user_ids: Vec::new(),
        deactivated_user_ids: Vec::new(),
        break_glass_skipped_user_ids: Vec::new(),
    };
    let mut planned_names: Vec<(String, String)> = Vec::new();
    for entry in entries {
        let previous = owned_by_dn.remove(entry.dn.as_str());
        match previous {
            Some(mut user) => {
                let before = user.clone();
                apply_ldap_entry(&mut user, provider_id, entry, options.synced_at)?;
                if scim_user_semantic_eq(&before, &user) {
                    result.unchanged_user_ids.push(user.id);
                } else {
                    if options.plan {
                        planned_names.push((user.id.clone(), user.user_name.clone()));
                    } else {
                        update_directory_user(state, &user).await?;
                    }
                    result.updated_user_ids.push(user.id);
                }
            }
            None => {
                let user =
                    scim_user_from_ldap_entry(realm_id, provider_id, entry, options.synced_at)?;
                if options.plan {
                    planned_names.push((user.id.clone(), user.user_name.clone()));
                } else {
                    state.repo.create_scim_user(&user).await?;
                }
                result.created_user_ids.push(user.id);
            }
        }
    }
    if options.deactivate_missing {
        for mut user in owned_by_dn.into_values() {
            if user.active {
                if is_break_glass_user(&user) {
                    result.break_glass_skipped_user_ids.push(user.id);
                    continue;
                }
                user.active = false;
                mark_deprovisioned(&mut user, options.synced_at)?;
                if !options.plan {
                    update_directory_user(state, &user).await?;
                }
                result.deactivated_user_ids.push(user.id);
            }
        }
    }
    if options.plan {
        preflight_planned_user_names(&existing, &planned_names)?;
    }
    Ok(result)
}

pub(crate) fn validate_ldap_entry(entry: &LdapDirectoryEntry) -> QidResult<()> {
    if entry.dn.trim().is_empty() {
        return Err(QidError::BadRequest {
            message: "LDAP dn is required".to_string(),
        });
    }
    if entry.uid.trim().is_empty() {
        return Err(QidError::BadRequest {
            message: format!("LDAP uid is required for {}", entry.dn),
        });
    }
    Ok(())
}

pub(crate) fn scim_user_from_ldap_entry(
    realm_id: &str,
    provider_id: &str,
    entry: &LdapDirectoryEntry,
    synced_at: u64,
) -> QidResult<ScimUser> {
    let mut user = ScimUser {
        id: ulid::Ulid::new().to_string(),
        realm_id: realm_id.to_string(),
        external_id: Some(entry.dn.clone()),
        user_name: entry.uid.clone(),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: Some(provider_id.to_string()),
        deprovisioned_at: None,
        active: entry.enabled,
    };
    apply_ldap_entry(&mut user, provider_id, entry, synced_at)?;
    Ok(user)
}

pub(crate) fn apply_ldap_entry(
    user: &mut ScimUser,
    provider_id: &str,
    entry: &LdapDirectoryEntry,
    synced_at: u64,
) -> QidResult<()> {
    user.directory_provider_id = Some(provider_id.to_string());
    user.external_id = Some(entry.dn.clone());
    user.user_name = entry.uid.clone();
    user.active = entry.enabled;
    user.name_json = entry
        .display_name
        .as_ref()
        .map(|display_name| serde_json::json!({ "formatted": display_name }))
        .unwrap_or_else(|| serde_json::json!({}));
    user.emails_json = entry
        .mail
        .as_ref()
        .map(|mail| serde_json::json!([{ "value": mail, "primary": true }]))
        .unwrap_or_else(|| serde_json::json!([]));
    mark_ldap_source(user, entry, synced_at)?;
    if entry.enabled {
        // Reactivation clears the authoritative timestamp and any stale
        // enterprise marker so a later disable gets a fresh timestamp.
        clear_deprovisioned(user);
    } else {
        // Disabled snapshots stamp the first transition only and preserve it
        // across repeated disabled snapshots.
        ensure_deprovisioned(user, synced_at)?;
    }
    Ok(())
}

pub(crate) fn mark_ldap_source(
    user: &mut ScimUser,
    entry: &LdapDirectoryEntry,
    synced_at: u64,
) -> QidResult<()> {
    let mut enterprise = user
        .enterprise_json
        .as_object()
        .cloned()
        .unwrap_or_default();
    // Informational only: ownership lives in `directory_provider_id` and raw
    // `external_id`. SCIM clients can forge these enterprise keys, so the
    // reconciler never reads them as authority.
    enterprise.insert(
        "source".to_string(),
        serde_json::Value::String(LDAP_SOURCE_SCHEMA.to_string()),
    );
    enterprise.insert(
        "ldap_dn".to_string(),
        serde_json::Value::String(entry.dn.clone()),
    );
    enterprise.insert(
        "ldap_synced_at".to_string(),
        serde_json::Value::Number(synced_at.into()),
    );
    if let Some(department) = &entry.department {
        enterprise.insert(
            "department".to_string(),
            serde_json::Value::String(department.clone()),
        );
    } else {
        enterprise.remove("department");
    }
    if let Some(manager_dn) = &entry.manager_dn {
        enterprise.insert(
            "manager".to_string(),
            serde_json::json!({ "externalId": manager_dn }),
        );
    } else {
        enterprise.remove("manager");
    }
    set_employment_state_value(
        &mut enterprise,
        if entry.enabled {
            EmploymentState::Active
        } else {
            EmploymentState::Inactive
        },
    )?;
    user.enterprise_json = serde_json::Value::Object(enterprise);
    Ok(())
}
