use super::*;

pub async fn expand_nested_group_members<R: Repository>(
    state: &SharedState<R>,
    group_id: &str,
) -> QidResult<ExpandedGroupMembers> {
    let root = state
        .repo
        .get_scim_group(group_id)
        .await?
        .ok_or_else(|| QidError::NotFound {
            resource: format!("scim group {group_id}"),
        })?;
    let all_groups = state
        .repo
        .list_scim_groups(&RealmId::from(root.realm_id.clone()))
        .await?;
    let mut visited = BTreeSet::new();
    let mut users = BTreeSet::new();
    let mut nested_groups = BTreeSet::new();
    expand_group(
        &root,
        &all_groups,
        &mut visited,
        &mut nested_groups,
        &mut users,
    );
    nested_groups.remove(group_id);
    Ok(ExpandedGroupMembers {
        group_id: group_id.to_string(),
        user_ids: users.into_iter().collect(),
        nested_group_ids: nested_groups.into_iter().collect(),
    })
}

pub async fn sync_dynamic_group_members<R: Repository>(
    state: &SharedState<R>,
    group_id: &str,
    rule: &DynamicGroupRule,
) -> QidResult<DynamicGroupSyncResult> {
    let mut group =
        state
            .repo
            .get_scim_group(group_id)
            .await?
            .ok_or_else(|| QidError::NotFound {
                resource: format!("scim group {group_id}"),
            })?;
    let realm = RealmId::from(group.realm_id.clone());
    let users = state.repo.list_scim_users(&realm).await?;
    let groups = state.repo.list_scim_groups(&realm).await?;
    let group_ids = groups
        .iter()
        .map(|candidate| candidate.id.as_str())
        .collect::<BTreeSet<_>>();
    let previous_user_ids = group_user_member_ids(&group, &group_ids);
    let matched_user_ids = users
        .iter()
        .filter(|user| dynamic_group_rule_matches(rule, user))
        .map(|user| user.id.clone())
        .collect::<BTreeSet<_>>();
    let preserved_members = group
        .members_json
        .as_array()
        .into_iter()
        .flatten()
        .filter(|member| is_preserved_group_member(member, &group_ids))
        .cloned()
        .collect::<Vec<_>>();
    let mut next_members = preserved_members;
    for user_id in &matched_user_ids {
        next_members.push(serde_json::json!({
            "value": user_id,
            "type": "User"
        }));
    }
    group.members_json = serde_json::Value::Array(next_members);
    state.repo.update_scim_group(&group).await?;
    Ok(DynamicGroupSyncResult {
        group_id: group_id.to_string(),
        matched_user_ids: matched_user_ids.iter().cloned().collect(),
        added_user_ids: matched_user_ids
            .difference(&previous_user_ids)
            .cloned()
            .collect(),
        removed_user_ids: previous_user_ids
            .difference(&matched_user_ids)
            .cloned()
            .collect(),
    })
}

pub fn dynamic_group_rule_matches(rule: &DynamicGroupRule, user: &ScimUser) -> bool {
    match rule.match_mode {
        DynamicGroupMatchMode::All => rule
            .conditions
            .iter()
            .all(|condition| dynamic_group_condition_matches(condition, user)),
        DynamicGroupMatchMode::Any => {
            !rule.conditions.is_empty()
                && rule
                    .conditions
                    .iter()
                    .any(|condition| dynamic_group_condition_matches(condition, user))
        }
    }
}

pub(crate) fn expand_group(
    group: &ScimGroup,
    all_groups: &[ScimGroup],
    visited: &mut BTreeSet<String>,
    nested_groups: &mut BTreeSet<String>,
    users: &mut BTreeSet<String>,
) {
    if !visited.insert(group.id.clone()) {
        return;
    }
    for member in group.members_json.as_array().into_iter().flatten() {
        let Some(value) = member.get("value").and_then(|v| v.as_str()) else {
            continue;
        };
        let is_group_member = member
            .get("type")
            .and_then(|v| v.as_str())
            .is_some_and(|kind| kind.eq_ignore_ascii_case("Group"));
        let member_group = all_groups.iter().find(|candidate| {
            candidate.id == value || is_group_member && candidate.display_name == value
        });
        if let Some(child_group) = member_group {
            nested_groups.insert(child_group.id.clone());
            expand_group(child_group, all_groups, visited, nested_groups, users);
        } else if !is_group_member {
            users.insert(value.to_string());
        }
    }
}

pub(crate) fn group_user_member_ids(
    group: &ScimGroup,
    group_ids: &BTreeSet<&str>,
) -> BTreeSet<String> {
    group
        .members_json
        .as_array()
        .into_iter()
        .flatten()
        .filter(|member| !is_preserved_group_member(member, group_ids))
        .filter_map(|member| member.get("value").and_then(|value| value.as_str()))
        .map(ToString::to_string)
        .collect()
}

pub(crate) fn is_preserved_group_member(
    member: &serde_json::Value,
    group_ids: &BTreeSet<&str>,
) -> bool {
    let Some(value) = member.get("value").and_then(|value| value.as_str()) else {
        return true;
    };
    member
        .get("type")
        .and_then(|kind| kind.as_str())
        .is_some_and(|kind| kind.eq_ignore_ascii_case("Group"))
        || group_ids.contains(value)
}

pub(crate) fn dynamic_group_condition_matches(
    condition: &DynamicGroupCondition,
    user: &ScimUser,
) -> bool {
    let actual = dynamic_group_field_value(&condition.field, user);
    match condition.operator {
        DynamicGroupOperator::Eq => actual.as_deref() == condition.value.as_deref(),
        DynamicGroupOperator::Contains => match (actual.as_deref(), condition.value.as_deref()) {
            (Some(actual), Some(expected)) => actual.contains(expected),
            _ => false,
        },
        DynamicGroupOperator::StartsWith => match (actual.as_deref(), condition.value.as_deref()) {
            (Some(actual), Some(expected)) => actual.starts_with(expected),
            _ => false,
        },
        DynamicGroupOperator::Exists => actual.is_some(),
    }
}

pub(crate) fn dynamic_group_field_value(
    field: &DynamicGroupField,
    user: &ScimUser,
) -> Option<String> {
    match field {
        DynamicGroupField::UserName => Some(user.user_name.clone()),
        DynamicGroupField::ExternalId => user.external_id.clone(),
        DynamicGroupField::Department => user
            .enterprise_json
            .get("department")
            .and_then(|value| value.as_str())
            .map(ToString::to_string),
        DynamicGroupField::ManagerExternalId => user
            .enterprise_json
            .get("manager")
            .and_then(|manager| manager.get("externalId"))
            .and_then(|value| value.as_str())
            .map(ToString::to_string),
        DynamicGroupField::EmploymentState => user_employment_state(user)
            .and_then(|state| serde_json::to_value(state).ok())
            .and_then(|value| value.as_str().map(ToString::to_string)),
        DynamicGroupField::Active => Some(user.active.to_string()),
    }
}
