use super::*;

pub async fn resolve_manager_chain<R: Repository>(
    state: &SharedState<R>,
    user_id: &str,
) -> QidResult<ManagerChain> {
    let user = state
        .repo
        .get_scim_user(user_id)
        .await?
        .ok_or_else(|| QidError::NotFound {
            resource: format!("scim user {user_id}"),
        })?;
    let users = state
        .repo
        .list_scim_users(&RealmId::from(user.realm_id.clone()))
        .await?;
    // Manager scope follows the trusted owner only; forged enterprise markers
    // are never consulted. Ownerless users fall back to the full realm.
    let ldap_provider_id = match user.directory_provider_id.as_deref() {
        Some(provider_id) if !provider_id.trim().is_empty() => Some(provider_id.to_string()),
        Some(_) => {
            return Err(QidError::Conflict {
                message: format!(
                    "LDAP user {} has no provider ownership for manager resolution",
                    user.id
                ),
            });
        }
        None => None,
    };
    let by_external_id = users
        .iter()
        .filter(|candidate| match ldap_provider_id.as_deref() {
            Some(provider_id) => candidate.directory_provider_id.as_deref() == Some(provider_id),
            None => true,
        })
        .filter_map(|candidate| {
            candidate
                .external_id
                .as_ref()
                .map(|external_id| (external_id.as_str(), candidate))
        })
        .collect::<BTreeMap<_, _>>();
    let mut visited_user_ids = BTreeSet::from([user.id.clone()]);
    let mut manager_user_ids = Vec::new();
    let mut current = user;
    loop {
        let Some(manager_external_id) = manager_external_id(&current) else {
            return Ok(ManagerChain {
                user_id: user_id.to_string(),
                manager_user_ids,
                unresolved_manager_external_id: None,
                cycle_detected: false,
            });
        };
        let Some(manager) = by_external_id.get(manager_external_id.as_str()) else {
            return Ok(ManagerChain {
                user_id: user_id.to_string(),
                manager_user_ids,
                unresolved_manager_external_id: Some(manager_external_id),
                cycle_detected: false,
            });
        };
        if !visited_user_ids.insert(manager.id.clone()) {
            return Ok(ManagerChain {
                user_id: user_id.to_string(),
                manager_user_ids,
                unresolved_manager_external_id: Some(manager_external_id),
                cycle_detected: true,
            });
        }
        manager_user_ids.push(manager.id.clone());
        current = (*manager).clone();
    }
}

pub(crate) fn manager_external_id(user: &ScimUser) -> Option<String> {
    user.enterprise_json
        .get("manager")
        .and_then(|manager| manager.get("externalId"))
        .and_then(|value| value.as_str())
        .map(ToString::to_string)
}
