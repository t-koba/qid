use super::*;

#[tokio::test]
async fn manager_chain_resolves_managers_and_reports_cycles() {
    let state = setup().await;
    let alice_dn = "uid=alice,ou=people,dc=example,dc=com";
    let bob_dn = "uid=bob,ou=people,dc=example,dc=com";
    let carol_dn = "uid=carol,ou=people,dc=example,dc=com";
    sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[
            LdapDirectoryEntry {
                manager_dn: Some(bob_dn.to_string()),
                ..ldap_entry(alice_dn, "alice@example.com")
            },
            LdapDirectoryEntry {
                manager_dn: Some(carol_dn.to_string()),
                ..ldap_entry(bob_dn, "bob@example.com")
            },
            ldap_entry(carol_dn, "carol@example.com"),
        ],
        LdapSyncOptions {
            deactivate_missing: false,
            synced_at: 40,
            plan: false,
        },
    )
    .await
    .unwrap();
    let users = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    let id_of = |name: &str| {
        users
            .iter()
            .find(|user| user.user_name == name)
            .unwrap()
            .id
            .clone()
    };
    let alice_id = id_of("alice@example.com");
    let bob_id = id_of("bob@example.com");
    let carol_id = id_of("carol@example.com");

    let chain = resolve_manager_chain(&state, &alice_id).await.unwrap();
    assert_eq!(chain.manager_user_ids, vec![bob_id.clone(), carol_id]);
    assert_eq!(chain.unresolved_manager_external_id, None);
    assert!(!chain.cycle_detected);

    let mut bob = state.repo.get_scim_user(&bob_id).await.unwrap().unwrap();
    bob.enterprise_json["manager"] = serde_json::json!({ "externalId": alice_dn });
    state.repo.update_scim_user(&bob).await.unwrap();

    let cyclic = resolve_manager_chain(&state, &alice_id).await.unwrap();
    assert_eq!(cyclic.manager_user_ids, vec![bob_id]);
    assert_eq!(
        cyclic.unresolved_manager_external_id,
        Some(alice_dn.to_string())
    );
    assert!(cyclic.cycle_detected);
}

#[tokio::test]
async fn nested_group_expansion_flattens_users_and_stops_cycles() {
    let state = setup().await;
    for user_id in ["user-a", "user-b"] {
        state
            .repo
            .create_scim_user(&scim_user(user_id))
            .await
            .unwrap();
    }
    state
        .repo
        .create_scim_group(&scim_group(
            "group-root",
            serde_json::json!([
                {"value":"user-a"},
                {"value":"group-child", "type":"Group"},
                {"value":"group-missing", "type":"Group"},
                {"value":"group-other-realm", "type":"Group"}
            ]),
        ))
        .await
        .unwrap();
    state
        .repo
        .create_scim_group(&scim_group(
            "group-child",
            serde_json::json!([
                {"value":"user-b"},
                {"value":"group-root", "type":"Group"}
            ]),
        ))
        .await
        .unwrap();
    state
        .repo
        .create_scim_group(&ScimGroup {
            realm_id: "other".to_string(),
            display_name: "outside".to_string(),
            members_json: serde_json::json!([{"value":"user-outside"}]),
            ..scim_group("group-other-realm", serde_json::json!([]))
        })
        .await
        .unwrap();

    let expanded = expand_nested_group_members(&state, "group-root")
        .await
        .unwrap();
    assert_eq!(expanded.group_id, "group-root");
    assert_eq!(expanded.user_ids, vec!["user-a", "user-b"]);
    assert_eq!(expanded.nested_group_ids, vec!["group-child"]);
}

#[tokio::test]
async fn dynamic_group_sync_replaces_user_members_and_preserves_nested_groups() {
    let state = setup().await;
    state
        .repo
        .create_scim_user(&ScimUser {
            external_id: Some("hr-platform".to_string()),
            enterprise_json: serde_json::json!({
                "department": "Platform",
                "manager": { "externalId": "hr-manager" }
            }),
            ..scim_user("user-platform")
        })
        .await
        .unwrap();
    state
        .repo
        .create_scim_user(&ScimUser {
            external_id: Some("hr-sales".to_string()),
            enterprise_json: serde_json::json!({ "department": "Sales" }),
            ..scim_user("user-sales")
        })
        .await
        .unwrap();
    state
        .repo
        .create_scim_group(&scim_group("group-child", serde_json::json!([])))
        .await
        .unwrap();
    state
        .repo
        .create_scim_group(&scim_group(
            "group-dynamic",
            serde_json::json!([
                {"value":"user-sales", "type":"User"},
                {"value":"group-child", "type":"Group"}
            ]),
        ))
        .await
        .unwrap();

    let result = sync_dynamic_group_members(
        &state,
        "group-dynamic",
        &DynamicGroupRule {
            match_mode: DynamicGroupMatchMode::All,
            conditions: vec![
                DynamicGroupCondition {
                    field: DynamicGroupField::Department,
                    operator: DynamicGroupOperator::Eq,
                    value: Some("Platform".to_string()),
                },
                DynamicGroupCondition {
                    field: DynamicGroupField::Active,
                    operator: DynamicGroupOperator::Eq,
                    value: Some("true".to_string()),
                },
            ],
        },
    )
    .await
    .unwrap();

    assert_eq!(result.matched_user_ids, vec!["user-platform"]);
    assert_eq!(result.added_user_ids, vec!["user-platform"]);
    assert_eq!(result.removed_user_ids, vec!["user-sales"]);
    let group = state
        .repo
        .get_scim_group("group-dynamic")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        group.members_json,
        serde_json::json!([
            {"value":"group-child", "type":"Group"},
            {"value":"user-platform", "type":"User"}
        ])
    );
}

#[tokio::test]
async fn dynamic_group_any_mode_requires_at_least_one_condition() {
    let user = ScimUser {
        external_id: Some("hr-1".to_string()),
        enterprise_json: serde_json::json!({
            "department": "Engineering",
            "employment_state": "active"
        }),
        ..scim_user("user")
    };
    let matches = |match_mode, conditions| {
        dynamic_group_rule_matches(
            &DynamicGroupRule {
                match_mode,
                conditions,
            },
            &user,
        )
    };
    assert!(!matches(DynamicGroupMatchMode::Any, vec![]));
    assert!(matches(
        DynamicGroupMatchMode::Any,
        vec![DynamicGroupCondition {
            field: DynamicGroupField::UserName,
            operator: DynamicGroupOperator::Contains,
            value: Some("@example.com".to_string()),
        }]
    ));
    assert!(matches(
        DynamicGroupMatchMode::All,
        vec![DynamicGroupCondition {
            field: DynamicGroupField::EmploymentState,
            operator: DynamicGroupOperator::Eq,
            value: Some("active".to_string()),
        }]
    ));
}
