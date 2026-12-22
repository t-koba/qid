use super::*;

#[tokio::test]
async fn hr_import_creates_moves_and_deprovisions_scim_user() {
    let state = setup().await;
    let joiner = HrRecord {
        email: Some("alice@example.com".to_string()),
        display_name: Some("Alice Example".to_string()),
        department: Some("Engineering".to_string()),
        manager_external_id: Some("hr-manager".to_string()),
        ..hr_record("hr-1", "alice@example.com", LifecycleEvent::Joiner)
    };
    let results = import_hr_records(&state, "corp", vec![joiner], false)
        .await
        .unwrap();
    assert_eq!(results[0].action, HrImportAction::Created);
    let users = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].enterprise_json["department"], "Engineering");
    assert_eq!(
        user_employment_state(&users[0]),
        Some(EmploymentState::Active)
    );

    let user_id = users[0].id.clone();
    let mover = HrRecord {
        email: Some("alice@example.com".to_string()),
        display_name: Some("Alice Example".to_string()),
        department: Some("Platform".to_string()),
        ..hr_record("hr-1", "alice@example.com", LifecycleEvent::Mover)
    };
    let results = import_hr_records(&state, "corp", vec![mover], false)
        .await
        .unwrap();
    assert_eq!(results[0].action, HrImportAction::Updated);
    let moved = state.repo.get_scim_user(&user_id).await.unwrap().unwrap();
    assert_eq!(moved.enterprise_json["department"], "Platform");
    assert!(moved.active);

    let leaver = hr_record("hr-1", "alice@example.com", LifecycleEvent::Leaver);
    let results = import_hr_records(&state, "corp", vec![leaver], false)
        .await
        .unwrap();
    assert_eq!(results[0].action, HrImportAction::Deprovisioned);
    let deprovisioned = state.repo.get_scim_user(&user_id).await.unwrap().unwrap();
    assert!(!deprovisioned.active);
    assert_eq!(
        user_employment_state(&deprovisioned),
        Some(EmploymentState::Inactive)
    );
    assert!(deprovisioned.deprovisioned_at.is_some());
    assert_eq!(
        deprovisioned.enterprise_json["deprovisioned_at"],
        serde_json::Value::from(deprovisioned.deprovisioned_at.unwrap())
    );

    // A later HR reactivation starts a new lifecycle and clears the old
    // authoritative timestamp without depending on mover attribute semantics.
    let reactivation = HrRecord {
        email: Some("alice@example.com".to_string()),
        display_name: Some("Alice Example".to_string()),
        department: Some("Research".to_string()),
        manager_external_id: Some("hr-manager-2".to_string()),
        ..hr_record("hr-1", "alice@example.com", LifecycleEvent::Mover)
    };
    let results = import_hr_records(&state, "corp", vec![reactivation], false)
        .await
        .unwrap();
    assert_eq!(results[0].action, HrImportAction::Updated);
    let reactivated = state.repo.get_scim_user(&user_id).await.unwrap().unwrap();
    assert!(reactivated.active);
    assert_eq!(reactivated.deprovisioned_at, None);
    assert!(
        reactivated
            .enterprise_json
            .get("deprovisioned_at")
            .is_none()
    );
}

#[tokio::test]
async fn deprovision_sla_audit_reports_met_pending_violated_and_missing() {
    let state = setup().await;
    let mut met_user = scim_user("user-met");
    met_user.external_id = Some("hr-met".to_string());
    met_user.active = false;
    mark_deprovisioned(&mut met_user, 1_050).unwrap();
    state.repo.create_scim_user(&met_user).await.unwrap();
    for (id, external_id) in [
        ("user-pending", "hr-pending"),
        ("user-violated", "hr-violated"),
    ] {
        state
            .repo
            .create_scim_user(&ScimUser {
                external_id: Some(external_id.to_string()),
                ..scim_user(id)
            })
            .await
            .unwrap();
    }

    let event = |external_id: &str, occurred_at| DeprovisionEvent {
        external_id: external_id.to_string(),
        occurred_at,
        provider_id: None,
    };
    let findings = audit_deprovision_sla(
        &state,
        "corp",
        &[
            event("hr-met", 1_000),
            event("hr-pending", 2_000),
            event("hr-violated", 1_000),
            event("hr-missing", 1_000),
        ],
        100,
        2_050,
    )
    .await
    .unwrap();

    assert_eq!(findings[0].status, DeprovisionSlaStatus::Met);
    assert_eq!(findings[0].deprovisioned_at, Some(1_050));
    assert_eq!(findings[1].status, DeprovisionSlaStatus::Pending);
    assert_eq!(findings[2].status, DeprovisionSlaStatus::Violated);
    assert_eq!(findings[3].status, DeprovisionSlaStatus::MissingUser);
}

#[tokio::test]
async fn ldap_sync_creates_updates_deactivates_missing_and_tracks_unchanged() {
    let state = setup().await;
    let alice_dn = "uid=alice,ou=people,dc=example,dc=com";
    let bob_dn = "uid=bob,ou=people,dc=example,dc=com";
    let manager_dn = "uid=manager,ou=people,dc=example,dc=com";
    let options = |synced_at| LdapSyncOptions {
        deactivate_missing: true,
        synced_at,
        plan: false,
    };
    let alice_entry = |department: &str| LdapDirectoryEntry {
        mail: Some("alice@example.com".to_string()),
        display_name: Some("Alice Example".to_string()),
        department: Some(department.to_string()),
        manager_dn: Some(manager_dn.to_string()),
        ..ldap_entry(alice_dn, "alice@example.com")
    };
    let first = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[
            alice_entry("Engineering"),
            LdapDirectoryEntry {
                mail: Some("bob@example.com".to_string()),
                display_name: Some("Bob Example".to_string()),
                department: Some("Sales".to_string()),
                ..ldap_entry(bob_dn, "bob@example.com")
            },
        ],
        options(10),
    )
    .await
    .unwrap();
    assert_eq!(first.created_user_ids.len(), 2);
    assert!(first.updated_user_ids.is_empty());

    let mut alice = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap()
        .into_iter()
        .find(|user| user.user_name == "alice@example.com")
        .unwrap();
    alice.custom_attributes = serde_json::from_value(serde_json::json!({
        "urn:example:profile": {"badge": 7}
    }))
    .unwrap();
    state.repo.update_scim_user(&alice).await.unwrap();

    let second = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[alice_entry("Platform")],
        options(20),
    )
    .await
    .unwrap();
    assert_eq!(second.updated_user_ids.len(), 1);
    assert_eq!(second.deactivated_user_ids.len(), 1);

    let users = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    let alice = users
        .iter()
        .find(|user| user.user_name == "alice@example.com")
        .unwrap();
    let bob = users
        .iter()
        .find(|user| user.user_name == "bob@example.com")
        .unwrap();
    assert_eq!(alice.enterprise_json["source"], LDAP_SOURCE_SCHEMA);
    assert_eq!(alice.enterprise_json["department"], "Platform");
    assert_eq!(alice.custom_attributes["urn:example:profile"]["badge"], 7);
    assert_eq!(user_employment_state(alice), Some(EmploymentState::Active));
    assert_eq!(alice.enterprise_json["manager"]["externalId"], manager_dn);
    assert!(alice.active);
    assert!(!bob.active);
    assert_eq!(user_employment_state(bob), Some(EmploymentState::Inactive));
    assert_eq!(bob.deprovisioned_at, Some(20));
    assert_eq!(bob.enterprise_json["deprovisioned_at"], 20);
    let alice_id = alice.id.clone();

    let third = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[alice_entry("Platform")],
        options(20),
    )
    .await
    .unwrap();
    assert_eq!(third.unchanged_user_ids, vec![alice_id]);
}

#[tokio::test]
async fn ldap_sync_skips_break_glass_accounts_when_deactivating_missing_users() {
    let state = setup().await;
    let break_glass_dn = "uid=local-admin,ou=people,dc=example,dc=com";
    let mut user = ScimUser {
        external_id: Some(break_glass_dn.to_string()),
        enterprise_json: serde_json::json!({
            "source": LDAP_SOURCE_SCHEMA,
            "ldap_dn": break_glass_dn
        }),
        directory_provider_id: Some("provider-a".to_string()),
        ..scim_user("break-glass-user")
    };
    user.enterprise_json["break_glass_source"] =
        serde_json::Value::String(crate::BREAK_GLASS_SCHEMA.to_string());
    user.enterprise_json["break_glass"] = serde_json::Value::Bool(true);
    state.repo.create_scim_user(&user).await.unwrap();

    let result = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[],
        LdapSyncOptions {
            deactivate_missing: true,
            synced_at: 30,
            plan: false,
        },
    )
    .await
    .unwrap();

    assert!(result.deactivated_user_ids.is_empty());
    assert_eq!(
        result.break_glass_skipped_user_ids,
        vec!["break-glass-user"]
    );
    let preserved = state
        .repo
        .get_scim_user("break-glass-user")
        .await
        .unwrap()
        .unwrap();
    assert!(preserved.active);
    assert_eq!(
        preserved.enterprise_json["break_glass_source"],
        BREAK_GLASS_SCHEMA
    );
}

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
async fn ldap_sync_rejects_invalid_input_before_writing() {
    let state = setup().await;
    let duplicate_dn = "uid=alice,ou=people,dc=example,dc=com";
    for (provider_id, entries) in [
        (
            "provider-a",
            vec![
                ldap_entry(duplicate_dn, "alice@example.com"),
                ldap_entry(duplicate_dn, "alice2@example.com"),
            ],
        ),
        ("", vec![]),
        ("   ", vec![]),
    ] {
        let err = sync_ldap_entries(
            &state,
            "corp",
            provider_id,
            &entries,
            LdapSyncOptions {
                deactivate_missing: false,
                synced_at: 10,
                plan: false,
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, QidError::BadRequest { .. }),
            "expected bad request for {provider_id:?}, got {err:?}"
        );
    }
    let users = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    assert!(users.is_empty());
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

#[tokio::test]
async fn ldap_sync_is_provider_scoped_with_shared_dn() {
    let state = setup().await;
    let dn = "uid=shared,ou=people,dc=example,dc=com";
    let options = |deactivate_missing, synced_at| LdapSyncOptions {
        deactivate_missing,
        synced_at,
        plan: false,
    };
    let first_a = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[LdapDirectoryEntry {
            department: Some("Engineering".to_string()),
            ..ldap_entry(dn, "shared-a@example.com")
        }],
        options(false, 10),
    )
    .await
    .unwrap();
    assert_eq!(first_a.created_user_ids.len(), 1);
    let first_b = sync_ldap_entries(
        &state,
        "corp",
        "provider-b",
        &[LdapDirectoryEntry {
            department: Some("Sales".to_string()),
            ..ldap_entry(dn, "shared-b@example.com")
        }],
        options(false, 11),
    )
    .await
    .unwrap();
    assert_eq!(first_b.created_user_ids.len(), 1);
    assert_ne!(first_a.created_user_ids, first_b.created_user_ids);
    let users = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    assert_eq!(users.len(), 2);
    for user in &users {
        assert_eq!(user.external_id.as_deref(), Some(dn));
        assert_eq!(user.enterprise_json["source"], LDAP_SOURCE_SCHEMA);
    }

    let user_a_id = first_a.created_user_ids[0].clone();
    let user_b_id = first_b.created_user_ids[0].clone();
    let update_a = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[LdapDirectoryEntry {
            department: Some("Platform".to_string()),
            ..ldap_entry(dn, "shared-a@example.com")
        }],
        options(false, 20),
    )
    .await
    .unwrap();
    assert_eq!(update_a.updated_user_ids, vec![user_a_id.clone()]);
    let user_b = state.repo.get_scim_user(&user_b_id).await.unwrap().unwrap();
    assert_eq!(user_b.user_name, "shared-b@example.com");
    assert_eq!(user_b.enterprise_json["department"], "Sales");
    assert!(user_b.active);

    let deactivate_a = sync_ldap_entries(&state, "corp", "provider-a", &[], options(true, 30))
        .await
        .unwrap();
    assert_eq!(deactivate_a.deactivated_user_ids, vec![user_a_id.clone()]);
    let user_a = state.repo.get_scim_user(&user_a_id).await.unwrap().unwrap();
    assert!(!user_a.active);
    let user_b = state.repo.get_scim_user(&user_b_id).await.unwrap().unwrap();
    assert!(user_b.active);
    assert_eq!(user_b.enterprise_json["department"], "Sales");
}

#[tokio::test]
async fn ldap_manager_chain_resolves_only_within_owning_provider() {
    let state = setup().await;
    let shared_manager_dn = "uid=manager,ou=people,dc=example,dc=com";
    let mut user_ids = Vec::new();
    let mut manager_ids = Vec::new();

    for (provider_id, user_dn, user_name, manager_name) in [
        (
            "provider-a",
            "uid=alice,ou=people,dc=example,dc=com",
            "alice@example.com",
            "manager-a@example.com",
        ),
        (
            "provider-b",
            "uid=bob,ou=people,dc=example,dc=com",
            "bob@example.com",
            "manager-b@example.com",
        ),
    ] {
        let result = sync_ldap_entries(
            &state,
            "corp",
            provider_id,
            &[
                LdapDirectoryEntry {
                    manager_dn: Some(shared_manager_dn.to_string()),
                    ..ldap_entry(user_dn, user_name)
                },
                ldap_entry(shared_manager_dn, manager_name),
            ],
            LdapSyncOptions {
                deactivate_missing: false,
                synced_at: 70,
                plan: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(result.created_user_ids.len(), 2);
        user_ids.push(result.created_user_ids[0].clone());
        manager_ids.push(result.created_user_ids[1].clone());
    }

    let chain_a = resolve_manager_chain(&state, &user_ids[0]).await.unwrap();
    let chain_b = resolve_manager_chain(&state, &user_ids[1]).await.unwrap();
    assert_eq!(chain_a.manager_user_ids, vec![manager_ids[0].clone()]);
    assert_eq!(chain_b.manager_user_ids, vec![manager_ids[1].clone()]);
}

#[tokio::test]
async fn ldap_sync_ignores_unrelated_ownerless_fake_marker() {
    let state = setup().await;
    // Forged enterprise keys on an ownerless row must not confer ownership and
    // must not block an unrelated sync.
    let ghost_dn = "uid=ghost,ou=people,dc=example,dc=com";
    let forged = ScimUser {
        external_id: Some(ghost_dn.to_string()),
        enterprise_json: serde_json::json!({
            "source": LDAP_SOURCE_SCHEMA,
            "ldap_provider_id": "provider-a",
            "ldap_dn": ghost_dn
        }),
        ..scim_user("ghost-user")
    };
    let forged_before = forged.clone();
    state.repo.create_scim_user(&forged).await.unwrap();
    let alice_dn = "uid=alice,ou=people,dc=example,dc=com";
    let result = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[LdapDirectoryEntry {
            department: Some("Platform".to_string()),
            ..ldap_entry(alice_dn, "alice@example.com")
        }],
        LdapSyncOptions {
            deactivate_missing: true,
            synced_at: 40,
            plan: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(result.created_user_ids.len(), 1);
    let ghost = state
        .repo
        .get_scim_user("ghost-user")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ghost.external_id, forged_before.external_id);
    assert_eq!(ghost.user_name, forged_before.user_name);
    assert_eq!(ghost.enterprise_json, forged_before.enterprise_json);
    assert_eq!(ghost.directory_provider_id, None);
    assert!(ghost.active);
    let alice = state
        .repo
        .get_scim_user(&result.created_user_ids[0])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice.directory_provider_id, Some("provider-a".to_string()));
    assert_eq!(alice.external_id.as_deref(), Some(alice_dn));
}

#[tokio::test]
async fn ldap_sync_rejects_colliding_unowned_dn_before_any_write() {
    let state = setup().await;
    let clash_dn = "uid=clash,ou=people,dc=example,dc=com";
    let owned_dn = "uid=owned,ou=people,dc=example,dc=com";
    state
        .repo
        .create_scim_user(&ScimUser {
            external_id: Some(clash_dn.to_string()),
            enterprise_json: serde_json::json!({
                "source": LDAP_SOURCE_SCHEMA,
                "ldap_provider_id": "provider-a",
                "ldap_dn": clash_dn
            }),
            ..scim_user("ghost-user")
        })
        .await
        .unwrap();
    state
        .repo
        .create_scim_user(&ScimUser {
            external_id: Some(owned_dn.to_string()),
            enterprise_json: serde_json::json!({
                "source": LDAP_SOURCE_SCHEMA,
                "ldap_dn": owned_dn
            }),
            directory_provider_id: Some("provider-a".to_string()),
            ..scim_user("owned-user")
        })
        .await
        .unwrap();
    let err = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[
            ldap_entry(clash_dn, "clash@example.com"),
            LdapDirectoryEntry {
                department: Some("Platform".to_string()),
                ..ldap_entry(owned_dn, "owned@example.com")
            },
        ],
        LdapSyncOptions {
            deactivate_missing: true,
            synced_at: 41,
            plan: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, QidError::Conflict { .. }),
        "expected conflict, got {err:?}"
    );
    // No writes happened: no clash user was created, the owned user is untouched.
    let users = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    assert_eq!(users.len(), 2);
    let owned = state
        .repo
        .get_scim_user("owned-user")
        .await
        .unwrap()
        .unwrap();
    assert!(owned.active);
    assert!(owned.enterprise_json.get("department").is_none());
    let ghost = state
        .repo
        .get_scim_user("ghost-user")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ghost.directory_provider_id, None);
    assert!(ghost.active);
}

#[tokio::test]
async fn ldap_sync_rejects_duplicate_owned_keys() {
    let state = setup().await;
    let dn = "uid=dup,ou=people,dc=example,dc=com";
    for id in ["dup-one", "dup-two"] {
        state
            .repo
            .create_scim_user(&ScimUser {
                external_id: Some(dn.to_string()),
                enterprise_json: serde_json::json!({
                    "source": LDAP_SOURCE_SCHEMA,
                    "ldap_dn": dn
                }),
                directory_provider_id: Some("provider-a".to_string()),
                ..scim_user(id)
            })
            .await
            .unwrap();
    }
    let err = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[],
        LdapSyncOptions {
            deactivate_missing: false,
            synced_at: 50,
            plan: false,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, QidError::Conflict { .. }),
        "expected conflict, got {err:?}"
    );
}

#[tokio::test]
async fn ldap_disabled_snapshot_stamps_preserves_clears_and_restamps() {
    let state = setup().await;
    let dn = "uid=carol,ou=people,dc=example,dc=com";
    let options = |synced_at| LdapSyncOptions {
        deactivate_missing: false,
        synced_at,
        plan: false,
    };
    let carol = |enabled| LdapDirectoryEntry {
        enabled,
        ..ldap_entry(dn, "carol@example.com")
    };
    sync_ldap_entries(&state, "corp", "provider-a", &[carol(true)], options(1_000))
        .await
        .unwrap();
    let user = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap()
        .into_iter()
        .find(|user| user.external_id.as_deref() == Some(dn))
        .unwrap();
    assert!(user.active);
    assert_eq!(user.deprovisioned_at, None);
    assert!(user.enterprise_json.get("deprovisioned_at").is_none());

    sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[carol(false)],
        options(1_050),
    )
    .await
    .unwrap();
    let user = state.repo.get_scim_user(&user.id).await.unwrap().unwrap();
    assert!(!user.active);
    assert_eq!(user.deprovisioned_at, Some(1_050));
    assert_eq!(user.enterprise_json["deprovisioned_at"], 1_050);
    assert_eq!(
        user_employment_state(&user),
        Some(EmploymentState::Inactive)
    );
    let findings = audit_deprovision_sla(
        &state,
        "corp",
        &[DeprovisionEvent {
            external_id: dn.to_string(),
            occurred_at: 1_000,
            provider_id: None,
        }],
        100,
        2_000,
    )
    .await
    .unwrap();
    assert_eq!(findings[0].status, DeprovisionSlaStatus::Met);
    assert_eq!(findings[0].deprovisioned_at, Some(1_050));

    // Repeated disabled snapshots preserve the first timestamp.
    sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[carol(false)],
        options(1_080),
    )
    .await
    .unwrap();
    let user = state.repo.get_scim_user(&user.id).await.unwrap().unwrap();
    assert_eq!(user.deprovisioned_at, Some(1_050));
    assert_eq!(user.enterprise_json["deprovisioned_at"], 1_050);

    // Reactivation clears the authoritative timestamp and stale marker.
    sync_ldap_entries(&state, "corp", "provider-a", &[carol(true)], options(1_100))
        .await
        .unwrap();
    let user = state.repo.get_scim_user(&user.id).await.unwrap().unwrap();
    assert!(user.active);
    assert_eq!(user.deprovisioned_at, None);
    assert!(user.enterprise_json.get("deprovisioned_at").is_none());

    // A later disable gets a fresh timestamp.
    sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[carol(false)],
        options(1_200),
    )
    .await
    .unwrap();
    let user = state.repo.get_scim_user(&user.id).await.unwrap().unwrap();
    assert!(!user.active);
    assert_eq!(user.deprovisioned_at, Some(1_200));
    assert_eq!(user.enterprise_json["deprovisioned_at"], 1_200);

    // A user first seen disabled gets the same transition timestamp.
    let first_seen_dn = "uid=first-disabled,ou=people,dc=example,dc=com";
    sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[LdapDirectoryEntry {
            enabled: false,
            ..ldap_entry(first_seen_dn, "first-disabled@example.com")
        }],
        options(1_250),
    )
    .await
    .unwrap();
    let first_seen = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap()
        .into_iter()
        .find(|user| user.external_id.as_deref() == Some(first_seen_dn))
        .unwrap();
    assert!(!first_seen.active);
    assert_eq!(first_seen.deprovisioned_at, Some(1_250));
    assert_eq!(first_seen.enterprise_json["deprovisioned_at"], 1_250);
    assert_eq!(
        user_employment_state(&first_seen),
        Some(EmploymentState::Inactive)
    );
}

#[tokio::test]
async fn audit_deprovision_sla_ignores_forged_enterprise_marker() {
    let state = setup().await;
    state
        .repo
        .create_scim_user(&ScimUser {
            id: "user-forged".to_string(),
            realm_id: "corp".to_string(),
            external_id: Some("hr-forged".to_string()),
            user_name: "forged@example.com".to_string(),
            name_json: serde_json::json!({}),
            emails_json: serde_json::json!([]),
            enterprise_json: serde_json::json!({ "deprovisioned_at": 1_050 }),
            custom_attributes: Default::default(),
            directory_provider_id: None,
            deprovisioned_at: None,
            active: false,
        })
        .await
        .unwrap();
    let findings = audit_deprovision_sla(
        &state,
        "corp",
        &[DeprovisionEvent {
            external_id: "hr-forged".to_string(),
            occurred_at: 1_000,
            provider_id: None,
        }],
        100,
        2_000,
    )
    .await
    .unwrap();
    assert_eq!(findings[0].status, DeprovisionSlaStatus::Violated);
    assert_eq!(findings[0].deprovisioned_at, None);
}

#[tokio::test]
async fn audit_deprovision_sla_disambiguates_shared_dn_by_provider_id() {
    let state = setup().await;
    let dn = "uid=shared,ou=people,dc=example,dc=com";
    let mut user_a = ScimUser {
        external_id: Some(dn.to_string()),
        user_name: "shared-a@example.com".to_string(),
        directory_provider_id: Some("provider-a".to_string()),
        active: false,
        ..scim_user("user-shared-a")
    };
    mark_deprovisioned(&mut user_a, 1_050).unwrap();
    state.repo.create_scim_user(&user_a).await.unwrap();
    state
        .repo
        .create_scim_user(&ScimUser {
            external_id: Some(dn.to_string()),
            user_name: "shared-b@example.com".to_string(),
            directory_provider_id: Some("provider-b".to_string()),
            ..scim_user("user-shared-b")
        })
        .await
        .unwrap();
    let event = |provider: Option<&str>| DeprovisionEvent {
        external_id: dn.to_string(),
        occurred_at: 1_000,
        provider_id: provider.map(str::to_string),
    };

    // Legacy provider-less events fail closed instead of selecting the first match.
    let err = audit_deprovision_sla(&state, "corp", &[event(None)], 100, 2_000)
        .await
        .expect_err("ambiguous legacy event must conflict");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "expected conflict, got {err:?}"
    );
    assert!(
        err.to_string().contains("provider_id"),
        "conflict must tell caller to provide provider_id: {err}"
    );

    // Explicit provider scope reports each owner's actual SLA.
    let finding_a = audit_deprovision_sla(&state, "corp", &[event(Some("provider-a"))], 100, 2_000)
        .await
        .unwrap();
    assert_eq!(finding_a.len(), 1);
    assert_eq!(finding_a[0].user_id.as_deref(), Some("user-shared-a"));
    assert_eq!(finding_a[0].status, DeprovisionSlaStatus::Met);
    assert_eq!(finding_a[0].deprovisioned_at, Some(1_050));

    let finding_b = audit_deprovision_sla(&state, "corp", &[event(Some("provider-b"))], 100, 2_000)
        .await
        .unwrap();
    assert_eq!(finding_b.len(), 1);
    assert_eq!(finding_b[0].user_id.as_deref(), Some("user-shared-b"));
    assert_eq!(finding_b[0].status, DeprovisionSlaStatus::Violated);
    assert_eq!(finding_b[0].deprovisioned_at, None);

    // Blank provider scope is rejected, never treated as legacy.
    let blank_err = audit_deprovision_sla(&state, "corp", &[event(Some("  "))], 100, 2_000)
        .await
        .expect_err("blank provider_id must be rejected");
    assert!(
        matches!(blank_err, qid_core::error::QidError::BadRequest { .. }),
        "expected bad request, got {blank_err:?}"
    );

    // Old JSON without provider_id remains parseable as a legacy event.
    let legacy_json: DeprovisionEvent =
        serde_json::from_value(serde_json::json!({ "external_id": dn, "occurred_at": 1_000 }))
            .unwrap();
    assert_eq!(legacy_json.provider_id, None);

    // Duplicate rows within one provider fail closed even when scoped.
    let mut duplicate = user_a.clone();
    duplicate.id = "user-shared-a2".to_string();
    duplicate.user_name = "shared-a2@example.com".to_string();
    state.repo.create_scim_user(&duplicate).await.unwrap();
    let err = audit_deprovision_sla(&state, "corp", &[event(Some("provider-a"))], 100, 2_000)
        .await
        .expect_err("duplicate rows within one provider must conflict");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "expected conflict, got {err:?}"
    );
}

#[tokio::test]
async fn hr_import_preflights_the_whole_batch_before_writing() {
    for (records, expected) in [
        (
            vec![
                hr_record("hr-dup", "dup-one@example.com", LifecycleEvent::Joiner),
                hr_record("hr-dup", "dup-two@example.com", LifecycleEvent::Joiner),
            ],
            "conflict",
        ),
        (
            vec![
                hr_record("hr-flap", "flap@example.com", LifecycleEvent::Joiner),
                hr_record("hr-flap", "flap@example.com", LifecycleEvent::Leaver),
            ],
            "conflict",
        ),
        (
            vec![
                hr_record("hr-move", "move@example.com", LifecycleEvent::Joiner),
                hr_record("hr-move", "move@example.com", LifecycleEvent::Mover),
            ],
            "conflict",
        ),
        (
            vec![
                hr_record("hr-new", "new@example.com", LifecycleEvent::Joiner),
                hr_record("hr-missing", "missing@example.com", LifecycleEvent::Leaver),
            ],
            "not found",
        ),
    ] {
        let state = setup().await;
        let err = import_hr_records(&state, "corp", records, false)
            .await
            .expect_err("the whole batch is preflighted");
        assert!(
            match expected {
                "conflict" => matches!(err, QidError::Conflict { .. }),
                _ => matches!(err, QidError::NotFound { .. }),
            },
            "expected {expected}, got {err:?}"
        );
        let users = state
            .repo
            .list_scim_users(&RealmId::from("corp".to_string()))
            .await
            .unwrap();
        assert!(users.is_empty(), "preflight must leave storage unchanged");
    }
}

#[tokio::test]
async fn hr_import_leaver_conflicts_on_provider_owned_duplicates_without_mutation() {
    let state = setup().await;
    for (id, provider) in [
        ("user-shared-a", "provider-a"),
        ("user-shared-b", "provider-b"),
    ] {
        state
            .repo
            .create_scim_user(&ScimUser {
                external_id: Some("hr-shared".to_string()),
                directory_provider_id: Some(provider.to_string()),
                ..scim_user(id)
            })
            .await
            .unwrap();
    }
    state
        .repo
        .create_scim_user(&ScimUser {
            external_id: Some("hr-ok".to_string()),
            enterprise_json: serde_json::json!({ "department": "Engineering" }),
            ..scim_user("user-ok")
        })
        .await
        .unwrap();

    // A single ambiguous leaver fails closed and changes neither duplicate.
    let err = import_hr_records(
        &state,
        "corp",
        vec![hr_record(
            "hr-shared",
            "shared@example.com",
            LifecycleEvent::Leaver,
        )],
        false,
    )
    .await
    .expect_err("shared external_id must conflict");
    assert!(
        matches!(err, QidError::Conflict { .. }),
        "expected conflict, got {err:?}"
    );
    for id in ["user-shared-a", "user-shared-b"] {
        let user = state.repo.get_scim_user(id).await.unwrap().unwrap();
        assert!(user.active, "{id} must stay active");
        assert_eq!(user.deprovisioned_at, None, "{id} must stay unmarked");
    }

    // A later ambiguous key also blocks an earlier deterministic prefix write.
    let mut mover = hr_record("hr-ok", "ok@example.com", LifecycleEvent::Mover);
    mover.department = Some("Platform".to_string());
    let err = import_hr_records(
        &state,
        "corp",
        vec![
            mover,
            hr_record("hr-shared", "shared@example.com", LifecycleEvent::Leaver),
        ],
        false,
    )
    .await
    .expect_err("ambiguous suffix must block prefix writes");
    assert!(
        matches!(err, QidError::Conflict { .. }),
        "expected conflict, got {err:?}"
    );
    let ok = state.repo.get_scim_user("user-ok").await.unwrap().unwrap();
    assert_eq!(
        ok.enterprise_json
            .get("department")
            .and_then(|v| v.as_str()),
        Some("Engineering"),
        "deterministic prefix must not be written before the conflict"
    );
    for id in ["user-shared-a", "user-shared-b"] {
        let user = state.repo.get_scim_user(id).await.unwrap().unwrap();
        assert!(user.active, "{id} must stay active");
    }

    // A forgeable enterprise marker never resolves an HR target on its own.
    let err = import_hr_records(
        &state,
        "corp",
        vec![hr_record(
            "hr-forged",
            "forged@example.com",
            LifecycleEvent::Leaver,
        )],
        false,
    )
    .await
    .expect_err("a forged enterprise marker must not resolve the target");
    assert!(
        matches!(err, QidError::NotFound { .. }),
        "expected not found, got {err:?}"
    );
}

#[tokio::test]
async fn hr_mover_none_clears_department_and_manager_with_group_and_chain_effects() {
    let state = setup().await;
    import_hr_records(
        &state,
        "corp",
        vec![
            HrRecord {
                email: Some("manager@example.com".to_string()),
                department: Some("Engineering".to_string()),
                ..hr_record("hr-manager", "manager@example.com", LifecycleEvent::Joiner)
            },
            HrRecord {
                email: Some("alice@example.com".to_string()),
                department: Some("Engineering".to_string()),
                manager_external_id: Some("hr-manager".to_string()),
                ..hr_record("hr-alice", "alice@example.com", LifecycleEvent::Joiner)
            },
        ],
        false,
    )
    .await
    .unwrap();
    let alice_id = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap()
        .into_iter()
        .find(|user| user.external_id.as_deref() == Some("hr-alice"))
        .unwrap()
        .id;
    // Unrelated enterprise data must survive mover clearing.
    let mut alice = state.repo.get_scim_user(&alice_id).await.unwrap().unwrap();
    alice.enterprise_json["costCenter"] = serde_json::json!("CC-42");
    state.repo.update_scim_user(&alice).await.unwrap();

    state
        .repo
        .create_scim_group(&ScimGroup {
            external_id: None,
            id: "group-eng".to_string(),
            realm_id: "corp".to_string(),
            display_name: "eng".to_string(),
            members_json: serde_json::json!([]),
        })
        .await
        .unwrap();
    let eng_rule = DynamicGroupRule {
        match_mode: DynamicGroupMatchMode::All,
        conditions: vec![DynamicGroupCondition {
            field: DynamicGroupField::Department,
            operator: DynamicGroupOperator::Eq,
            value: Some("Engineering".to_string()),
        }],
    };
    let first = sync_dynamic_group_members(&state, "group-eng", &eng_rule)
        .await
        .unwrap();
    assert!(first.matched_user_ids.contains(&alice_id));
    let chain = resolve_manager_chain(&state, &alice_id).await.unwrap();
    assert!(
        !chain.manager_user_ids.is_empty(),
        "manager must resolve before clearing"
    );

    let clear = HrRecord {
        email: Some("alice@example.com".to_string()),
        ..hr_record("hr-alice", "alice@example.com", LifecycleEvent::Mover)
    };
    import_hr_records(&state, "corp", vec![clear], false)
        .await
        .unwrap();
    let cleared = state.repo.get_scim_user(&alice_id).await.unwrap().unwrap();
    assert!(
        cleared.enterprise_json.get("department").is_none(),
        "mover None must clear department"
    );
    assert!(
        cleared.enterprise_json.get("manager").is_none(),
        "mover None must clear manager"
    );
    assert_eq!(
        cleared.enterprise_json.get("costCenter"),
        Some(&serde_json::json!("CC-42")),
        "unrelated enterprise data must survive"
    );

    let second = sync_dynamic_group_members(&state, "group-eng", &eng_rule)
        .await
        .unwrap();
    assert!(
        !second.matched_user_ids.contains(&alice_id),
        "cleared user must leave the department group"
    );
    assert!(second.removed_user_ids.contains(&alice_id));
    let chain = resolve_manager_chain(&state, &alice_id).await.unwrap();
    assert!(
        chain.manager_user_ids.is_empty(),
        "cleared manager must not resolve the former manager"
    );
    assert_eq!(chain.unresolved_manager_external_id, None);

    // `Some` still sets after clearing.
    let reset = HrRecord {
        email: Some("alice@example.com".to_string()),
        department: Some("Research".to_string()),
        manager_external_id: Some("hr-manager".to_string()),
        ..hr_record("hr-alice", "alice@example.com", LifecycleEvent::Mover)
    };
    import_hr_records(&state, "corp", vec![reset], false)
        .await
        .unwrap();
    let reset = state.repo.get_scim_user(&alice_id).await.unwrap().unwrap();
    assert_eq!(reset.enterprise_json["department"], "Research");
    assert_eq!(reset.enterprise_json["manager"]["externalId"], "hr-manager");

    // Joiner `None` preserves instead of clearing.
    let rename = HrRecord {
        email: Some("alice@example.com".to_string()),
        ..hr_record(
            "hr-alice",
            "alice-renamed@example.com",
            LifecycleEvent::Joiner,
        )
    };
    import_hr_records(&state, "corp", vec![rename], false)
        .await
        .unwrap();
    let preserved = state.repo.get_scim_user(&alice_id).await.unwrap().unwrap();
    assert_eq!(preserved.enterprise_json["department"], "Research");
    assert_eq!(
        preserved.enterprise_json["manager"]["externalId"],
        "hr-manager"
    );
}
