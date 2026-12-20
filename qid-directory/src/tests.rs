use super::*;
use qid_core::{state::SharedState, test_helpers};
use qid_crypto::LocalSigner;
use qid_storage::FileRepository;

async fn setup() -> Arc<SharedState<FileRepository>> {
    let path = std::env::temp_dir().join(format!("qid-directory-{}.json", ulid::Ulid::new()));
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    Arc::new(
        SharedState::new(
            test_helpers::test_config(),
            repo,
            signer,
            serde_json::json!({}),
        )
        .unwrap(),
    )
}

fn hr_record(external_id: &str, user_name: &str, event: LifecycleEvent) -> HrRecord {
    HrRecord {
        external_id: external_id.to_string(),
        user_name: user_name.to_string(),
        email: None,
        display_name: None,
        department: None,
        manager_external_id: None,
        event,
    }
}
fn ldap_entry(dn: &str, uid: &str) -> LdapDirectoryEntry {
    LdapDirectoryEntry {
        dn: dn.to_string(),
        uid: uid.to_string(),
        mail: None,
        display_name: None,
        department: None,
        manager_dn: None,
        enabled: true,
    }
}

fn scim_user(id: &str) -> ScimUser {
    ScimUser {
        id: id.to_string(),
        realm_id: "corp".to_string(),
        external_id: None,
        user_name: format!("{id}@example.com"),
        name_json: serde_json::json!({}),
        emails_json: serde_json::json!([]),
        enterprise_json: serde_json::json!({}),
        custom_attributes: Default::default(),
        directory_provider_id: None,
        deprovisioned_at: None,
        active: true,
    }
}

fn scim_group(id: &str, members_json: serde_json::Value) -> ScimGroup {
    ScimGroup {
        external_id: None,
        id: id.to_string(),
        realm_id: "corp".to_string(),
        display_name: id.to_string(),
        members_json,
    }
}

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
    mark_break_glass(&mut user);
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

mod directory_http_truthfulness {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::{Method, Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use qid_core::config::{DirectoryConnectionConfig, DirectoryProviderConfig};
    use qid_core::models::{Admin, AdminElevation};
    use tower::ServiceExt;

    const ADMIN_SESSION_ID_HEADER: &str = "x-qid-admin-session-id";
    const CONFIGURED_PROVIDER_ID: &str = "ad-main";
    const CONFIGURED_CSV_PROVIDER_ID: &str = "hr-csv";
    const UNKNOWN_PROVIDER_ID: &str = "missing-provider";
    const DISABLED_PROVIDER_ID: &str = "ad-retired";

    fn provider(
        id: &str,
        provider_type: &str,
        enabled: bool,
        url: &str,
    ) -> DirectoryProviderConfig {
        DirectoryProviderConfig {
            webhook: None,
            id: id.to_string(),
            provider_type: provider_type.to_string(),
            enabled,
            connection: DirectoryConnectionConfig {
                url: url.to_string(),
                ..Default::default()
            },
            sync: Default::default(),
            attribute_mapping: Default::default(),
        }
    }

    async fn setup_routes() -> (Router, Arc<FileRepository>, String) {
        let path =
            std::env::temp_dir().join(format!("qid-directory-routes-{}.json", ulid::Ulid::new()));
        let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
        repo.migrate().await.unwrap();
        let mut config = test_helpers::test_config();
        config.realms[0].tenant_id = Some("test".to_string());
        let mut main = provider(
            CONFIGURED_PROVIDER_ID,
            "active-directory",
            true,
            "ldap://ad.example.com",
        );
        main.connection.base_dn = Some("dc=example,dc=com".to_string());
        config.realms[0].protocols.directory.providers = vec![
            main,
            provider(
                CONFIGURED_CSV_PROVIDER_ID,
                "csv",
                true,
                "/var/lib/qid/hr/workforce.csv",
            ),
            provider(
                DISABLED_PROVIDER_ID,
                "ldap",
                false,
                "ldaps://retired.example.com",
            ),
        ];
        let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
        let state =
            Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap());
        let repo = state.repo.clone();
        let now = qid_core::util::now_seconds();
        let admin = Admin {
            id: "directory-admin-id".to_string(),
            tenant_id: "test".to_string(),
            subject: "directory-admin".to_string(),
            roles: vec!["directory.admin".to_string()],
            created_at: now,
        };
        repo.upsert_admin(&admin).await.unwrap();
        repo.create_user(&qid_core::models::User {
            id: admin.subject.clone(),
            realm_id: "test".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
        repo.create_session(&qid_core::models::Session {
            id: "source".into(),
            realm_id: "test".into(),
            user_id: admin.subject.clone(),
            auth_time: now,
            acr: Some("phr".into()),
            amr: vec!["webauthn".into()],
            idle_expires_at: now + 600,
            absolute_expires_at: now + 600,
            revoked: false,
            created_at: now,
            cnf: None,
        })
        .await
        .unwrap();
        let elevation = AdminElevation {
            id: format!("admin-session-{}", ulid::Ulid::new()),
            tenant_id: "test".to_string(),
            admin_id: admin.id.clone(),
            source_session_id: Some("source".into()),
            acr: Some("phr".to_string()),
            amr: vec!["webauthn".to_string()],
            elevation_expires_at: now + 300,
            created_at: now,
        };
        repo.store_admin_elevation(&elevation).await.unwrap();
        let app = directory_routes::<FileRepository>().with_state(state);
        (app, repo, elevation.id)
    }

    async fn directory_call(
        app: Router,
        method: Method,
        uri: &str,
        session: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(session) = session {
            builder = builder.header(ADMIN_SESSION_ID_HEADER, session);
        }
        let response = app
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (status, body)
    }

    #[tokio::test]
    async fn unsupported_provider_operations_return_501_without_inventing_state() {
        let (app, repo, session) = setup_routes().await;
        for (method, suffix, detail, fabricated) in [
            (Method::PATCH, "", "configuration", "connected"),
            (
                Method::POST,
                "/sync",
                "qid-worker directory-sync",
                "sync_triggered",
            ),
            (Method::GET, "/sync/status", "does not track", "idle"),
        ] {
            let (status, body) = directory_call(
                app.clone(),
                method.clone(),
                &format!("/directory/v1/providers/{CONFIGURED_PROVIDER_ID}{suffix}"),
                Some(&session),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "for {suffix}");
            assert_eq!(body["error"], "unsupported", "for {suffix}");
            assert_eq!(body["id"], CONFIGURED_PROVIDER_ID, "for {suffix}");
            assert!(
                body["detail"].as_str().unwrap().contains(detail),
                "501 detail must explain {detail}: {body}"
            );
            assert!(
                !body.to_string().contains(fabricated),
                "must not fabricate {fabricated}: {body}"
            );
            if method == Method::POST {
                let events = repo.list_audit_events(None, 100).await.unwrap();
                assert!(
                    events.is_empty(),
                    "unsupported sync must not record an audit event"
                );
            }
        }
    }

    #[tokio::test]
    async fn unknown_provider_returns_404_for_unsupported_operations() {
        let (app, _repo, session) = setup_routes().await;
        for (method, uri) in [
            (
                Method::GET,
                format!("/directory/v1/providers/{UNKNOWN_PROVIDER_ID}"),
            ),
            (
                Method::PATCH,
                format!("/directory/v1/providers/{UNKNOWN_PROVIDER_ID}"),
            ),
            (
                Method::POST,
                format!("/directory/v1/providers/{UNKNOWN_PROVIDER_ID}/sync"),
            ),
            (
                Method::GET,
                format!("/directory/v1/providers/{UNKNOWN_PROVIDER_ID}/sync/status"),
            ),
        ] {
            let (status, body) = directory_call(app.clone(), method, &uri, Some(&session)).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "for {uri}");
            assert_eq!(body["error"], "provider not found", "for {uri}");
            assert_eq!(body["id"], UNKNOWN_PROVIDER_ID, "for {uri}");
        }
    }

    #[tokio::test]
    async fn the_provider_list_advertises_supported_pull_and_inbound_types() {
        let (app, _repo, session) = setup_routes().await;
        let (status, body) =
            directory_call(app, Method::GET, "/directory/v1/providers", Some(&session)).await;
        assert_eq!(status, StatusCode::OK);
        let supported = body["supported"]
            .as_array()
            .expect("the supported types are a list");
        let types: Vec<&str> = supported
            .iter()
            .filter_map(|value| value.as_str())
            .collect();
        assert_eq!(types, vec!["ldap", "active-directory", "csv", "webhook"]);
        // The list keeps the disabled providers, so the operator sees them.
        let listed = body["providers"]
            .as_array()
            .expect("the providers are a list");
        let entries: Vec<(&str, bool)> = listed
            .iter()
            .map(|provider| {
                (
                    provider["id"].as_str().unwrap_or_default(),
                    provider["enabled"].as_bool().unwrap_or_default(),
                )
            })
            .collect();
        assert!(entries.contains(&(CONFIGURED_PROVIDER_ID, true)));
        assert!(entries.contains(&(DISABLED_PROVIDER_ID, false)));
    }

    #[tokio::test]
    async fn get_provider_config_and_auth_boundaries_stay_intact() {
        let (app, _repo, session) = setup_routes().await;
        let (status, body) = directory_call(
            app.clone(),
            Method::GET,
            &format!("/directory/v1/providers/{CONFIGURED_PROVIDER_ID}"),
            Some(&session),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["id"], CONFIGURED_PROVIDER_ID);
        assert_eq!(body["type"], "active-directory");
        assert_eq!(body["url"], "ldap://ad.example.com");
        assert!(body.get("sync_interval_minutes").is_none());
        assert_eq!(body["deactivate_missing"], true);

        let (status, csv_body) = directory_call(
            app.clone(),
            Method::GET,
            &format!("/directory/v1/providers/{CONFIGURED_CSV_PROVIDER_ID}"),
            Some(&session),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(csv_body["deactivate_missing"], false);

        let (status, _) = directory_call(
            app,
            Method::POST,
            &format!("/directory/v1/providers/{CONFIGURED_PROVIDER_ID}/sync"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

#[test]
fn bind_dn_is_preserved_or_rejected_when_unusable() {
    use qid_core::config::DirectoryConnectionConfig;
    for bind_dn in [
        "CN=svc,OU=Users,DC=example,DC=com",
        "CN=svc\\,ou,OU=Users,DC=example,DC=com",
    ] {
        let config = DirectoryConnectionConfig {
            url: "ldaps://ad.example.com:636".to_string(),
            bind_dn: Some(bind_dn.to_string()),
            ..Default::default()
        };
        assert_eq!(
            crate::connector::bind_dn_for(&config).unwrap().as_deref(),
            Some(bind_dn),
            "a valid bind DN survives unchanged"
        );
    }
    let config = DirectoryConnectionConfig {
        url: "ldaps://ad.example.com:636".to_string(),
        bind_dn: Some("CN=svc\u{1},DC=example".to_string()),
        ..Default::default()
    };
    assert!(crate::connector::bind_dn_for(&config).is_err());
}

#[test]
fn paged_results_cookie_is_read_or_rejected() {
    use ldap3::controls::{Control, ControlType, PagedResults, RawControl};
    let err = crate::connector::paged_results_cookie(&[]).unwrap_err();
    assert!(err.message().contains("PagedResults"), "{}", err.message());
    let unrelated = Control(
        None,
        RawControl {
            ctype: "1.2.3".to_string(),
            crit: false,
            val: None,
        },
    );
    assert!(crate::connector::paged_results_cookie(&[unrelated]).is_err());

    let raw: RawControl = PagedResults {
        size: 1,
        cookie: vec![7],
    }
    .into();
    let ctrls = vec![Control(Some(ControlType::PagedResults), raw)];
    assert_eq!(
        crate::connector::paged_results_cookie(&ctrls).unwrap(),
        vec![7]
    );

    for val in [None, Some(b"not a paged results value".to_vec())] {
        let ctrls = vec![Control(
            Some(ControlType::PagedResults),
            RawControl {
                ctype: "1.2.840.113556.1.4.319".to_string(),
                crit: false,
                val,
            },
        )];
        let err = crate::connector::paged_results_cookie(&ctrls)
            .expect_err("an unusable control must fail closed");
        assert!(err.message().contains("unusable"), "{}", err.message());
    }
}

#[test]
fn bind_credentials_must_be_usable_in_both_directions() {
    for (dn, password, expected) in [
        (Some("CN=svc"), Some("secret"), Some(("CN=svc", "secret"))),
        (None, None, None),
        (None, Some("  "), None),
    ] {
        assert_eq!(
            qid_core::config::bind_credentials(dn, password).unwrap(),
            expected,
            "for {dn:?}/{password:?}"
        );
    }
    for (dn, password, named) in [
        (Some("CN=svc"), None, "bind password"),
        (Some("CN=svc"), Some(""), "bind password"),
        (Some("CN=svc"), Some("  "), "bind password"),
        (Some("  "), Some("secret"), "bind DN"),
        (None, Some("secret"), "bind DN"),
    ] {
        let err = qid_core::config::bind_credentials(dn, password)
            .expect_err("unusable credentials are a configuration fault");
        assert!(
            matches!(err, qid_core::error::QidError::Config { .. }),
            "expected a configuration error, got {err:?}"
        );
        assert!(err.message().contains(named), "{}", err.message());
    }
}

#[test]
fn paged_results_parses_never_leak_a_panic_or_the_hook() {
    use ldap3::controls::{Control, ControlType, RawControl};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, OnceLock};

    static PANICS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    static PANIC_SEEN: AtomicBool = AtomicBool::new(false);
    let owner = std::thread::current().id();
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().id() == owner {
            PANIC_SEEN.store(true, Ordering::SeqCst);
            PANICS
                .get_or_init(|| Mutex::new(Vec::new()))
                .lock()
                .expect("the panic record")
                .push(info.to_string());
        }
    }));

    // ldap3 panics on a malformed sequence; the parser must isolate that panic
    // and turn both shapes into an error, so this hook never sees them.
    for val in [Some(vec![0x30, 0x00]), None] {
        let ctrls = vec![Control(
            Some(ControlType::PagedResults),
            RawControl {
                ctype: "1.2.840.113556.1.4.319".to_string(),
                crit: false,
                val,
            },
        )];
        let err = crate::connector::paged_results_cookie(&ctrls)
            .expect_err("an unusable control is an error");
        assert!(
            err.message().contains("unusable PagedResults control"),
            "{}",
            err.message()
        );
    }
    assert!(
        PANICS
            .get_or_init(|| Mutex::new(Vec::new()))
            .lock()
            .expect("the panic record")
            .is_empty(),
        "an unusable control must not reach the panic hook"
    );

    // Many concurrent parses exercise the production serialization of the
    // global hook swap; afterwards the hook must be ours again.
    let handles: Vec<_> = (0..8)
        .map(|_| {
            std::thread::spawn(|| {
                for _ in 0..50 {
                    let raw = RawControl {
                        ctype: "1.2.840.113556.1.4.319".to_string(),
                        crit: false,
                        val: Some(vec![0x30, 0x00]),
                    };
                    let ctrls = vec![Control(Some(ControlType::PagedResults), raw)];
                    let _ = crate::connector::paged_results_cookie(&ctrls);
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("the parse thread finishes");
    }
    // Hold the production lock so no concurrent parse can transiently replace
    // the hook while the restoration is verified.
    let parser_guard = crate::connector::PAGED_RESULTS_PANIC_HOOK_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    PANIC_SEEN.store(false, Ordering::SeqCst);
    let _ = std::panic::catch_unwind(|| panic!("the test panic"));
    let restored = PANIC_SEEN.load(Ordering::SeqCst);
    std::panic::set_hook(previous);
    drop(parser_guard);
    assert!(
        restored,
        "the panic hook must be restored after concurrent parses"
    );
}

#[test]
fn csv_hr_parses_the_workforce_export() {
    let records = crate::csv::parse_csv_hr_records(
        "external_id,email,display_name,department,manager_external_id,event\nhr-1,hr-1@example.com,HR One,Research,hr-0,joiner\n",
    )
    .expect("the historical columns parse");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].external_id, "hr-1");
    assert_eq!(records[0].user_name, "hr-1");
    assert_eq!(records[0].email.as_deref(), Some("hr-1@example.com"));
    assert_eq!(records[0].display_name.as_deref(), Some("HR One"));
    assert_eq!(records[0].department.as_deref(), Some("Research"));
    assert_eq!(records[0].manager_external_id.as_deref(), Some("hr-0"));
    assert!(matches!(records[0].event, LifecycleEvent::Joiner));

    let records = crate::csv::parse_csv_hr_records(
        "EXTERNAL_ID,Email,Display_Name,Department,Manager_External_Id,Event\nhr-9,hr-9@example.com,HR Nine,,,LEAVER\n",
    )
    .expect("headers match case-insensitively and events read lowercased");
    assert_eq!(records.len(), 1);
    assert!(matches!(records[0].event, LifecycleEvent::Leaver));
    assert_eq!(records[0].department, None);

    let records = crate::csv::parse_csv_hr_records(
        "external_id,email,display_name,department,manager_external_id,event\nhr-1,hr-1@example.com,\"One, \"\"HR\"\"\",Research,,mover\n",
    )
    .expect("quoted fields parse");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].display_name.as_deref(), Some("One, \"HR\""));
    assert_eq!(records[0].manager_external_id, None);
    assert!(matches!(records[0].event, LifecycleEvent::Mover));

    // Without a username column the username stays the external_id; with it,
    // a non-blank value names the user and a blank one keeps the fallback.
    let records = crate::csv::parse_csv_hr_records(
        "external_id,email,display_name,department,manager_external_id,event\nhr-1,,,Research,,joiner\n",
    )
    .expect("the six-column shape still parses");
    assert_eq!(records[0].user_name, "hr-1");
    let records = crate::csv::parse_csv_hr_records(
        "external_id,username,email,display_name,department,manager_external_id,event\nhr-1,hr-one,hr-1@example.com,HR One,Research,,joiner\nhr-2,,hr-2@example.com,HR Two,Research,,joiner\n",
    )
    .expect("the compatible username column parses");
    assert_eq!(records[0].user_name, "hr-one");
    assert_eq!(records[1].user_name, "hr-2");
}

#[test]
fn csv_hr_rejects_a_bad_row_anywhere_in_the_batch() {
    for (content, key) in [
        (
            "external_id,email,display_name,department,manager_external_id,event\nhr-1,,,,,not-an-event\n",
            "event",
        ),
        (
            "external_id,email,display_name,department,manager_external_id,event\n,,,,,joiner\n",
            "external_id",
        ),
        (
            "external_id,email,display_name,department,event\nhr-1,,,,joiner\n",
            "manager_external_id",
        ),
        (
            "external_id,email,display_name,department,manager_external_id,event\nhr-1,,,Research\n",
            "columns",
        ),
        ("", "empty"),
        (
            "external_id,email,display_name,department,manager_external_id,event\nhr-1,,,,,\"joiner\n",
            "unterminated",
        ),
    ] {
        let err =
            crate::csv::parse_csv_hr_records(content).expect_err("a bad row fails the whole batch");
        assert!(
            err.message().contains(key),
            "the failure names {key}: {}",
            err.message()
        );
    }
}

#[tokio::test]
async fn ldap_sync_plan_predicts_without_writing() {
    let state = setup().await;
    let alice_dn = "uid=alice,ou=people,dc=example,dc=com";
    let bob_dn = "uid=bob,ou=people,dc=example,dc=com";
    let carol_dn = "uid=carol,ou=people,dc=example,dc=com";
    let dave_dn = "uid=dave,ou=people,dc=example,dc=com";
    let options = |plan| LdapSyncOptions {
        deactivate_missing: true,
        synced_at: 20,
        plan,
    };
    sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[
            LdapDirectoryEntry {
                department: Some("Engineering".to_string()),
                ..ldap_entry(alice_dn, "alice@example.com")
            },
            LdapDirectoryEntry {
                department: Some("Sales".to_string()),
                ..ldap_entry(bob_dn, "bob@example.com")
            },
            LdapDirectoryEntry {
                department: Some("Support".to_string()),
                ..ldap_entry(dave_dn, "dave@example.com")
            },
        ],
        options(false),
    )
    .await
    .unwrap();

    let planned_entries = [
        LdapDirectoryEntry {
            department: Some("Engineering".to_string()),
            ..ldap_entry(alice_dn, "alice@example.com")
        },
        LdapDirectoryEntry {
            department: Some("Platform".to_string()),
            ..ldap_entry(bob_dn, "bob@example.com")
        },
        LdapDirectoryEntry {
            department: Some("Research".to_string()),
            ..ldap_entry(carol_dn, "carol@example.com")
        },
    ];
    let before = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    let before_json = serde_json::to_value(&before).expect("serialize users");
    let planned = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &planned_entries,
        options(true),
    )
    .await
    .unwrap();
    assert_eq!(planned.created_user_ids.len(), 1);
    assert_eq!(planned.updated_user_ids.len(), 1);
    assert_eq!(planned.unchanged_user_ids.len(), 1);
    assert_eq!(planned.deactivated_user_ids.len(), 1);
    let after_plan = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&after_plan).expect("serialize users"),
        before_json,
        "a plan must leave stored users identical"
    );

    let applied = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &planned_entries,
        options(false),
    )
    .await
    .unwrap();
    assert_eq!(
        applied.created_user_ids.len(),
        planned.created_user_ids.len()
    );
    assert_eq!(
        applied.updated_user_ids.len(),
        planned.updated_user_ids.len()
    );
    assert_eq!(
        applied.unchanged_user_ids.len(),
        planned.unchanged_user_ids.len()
    );
    assert_eq!(
        applied.deactivated_user_ids.len(),
        planned.deactivated_user_ids.len()
    );
}

#[tokio::test]
async fn hr_import_plan_predicts_without_writing() {
    let state = setup().await;
    import_hr_records(
        &state,
        "corp",
        vec![
            HrRecord {
                email: Some("keep@example.com".to_string()),
                display_name: Some("Keep".to_string()),
                department: Some("Engineering".to_string()),
                ..hr_record("hr-keep", "keep@example.com", LifecycleEvent::Joiner)
            },
            HrRecord {
                email: Some("gone@example.com".to_string()),
                display_name: Some("Gone".to_string()),
                department: Some("Sales".to_string()),
                ..hr_record("hr-gone", "gone@example.com", LifecycleEvent::Joiner)
            },
        ],
        false,
    )
    .await
    .unwrap();

    let batch = || {
        vec![
            HrRecord {
                email: Some("keep@example.com".to_string()),
                display_name: Some("Keep".to_string()),
                department: Some("Platform".to_string()),
                ..hr_record("hr-keep", "keep@example.com", LifecycleEvent::Mover)
            },
            HrRecord {
                email: Some("new@example.com".to_string()),
                display_name: Some("New".to_string()),
                department: Some("Research".to_string()),
                ..hr_record("hr-new", "new@example.com", LifecycleEvent::Joiner)
            },
            hr_record("hr-gone", "gone@example.com", LifecycleEvent::Leaver),
        ]
    };
    let before = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    let before_json = serde_json::to_value(&before).expect("serialize users");
    let planned = import_hr_records(&state, "corp", batch(), true)
        .await
        .unwrap();
    let planned_actions: Vec<HrImportAction> = planned.iter().map(|r| r.action.clone()).collect();
    assert_eq!(
        planned_actions,
        vec![
            HrImportAction::Updated,
            HrImportAction::Created,
            HrImportAction::Deprovisioned
        ]
    );
    let after_plan = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&after_plan).expect("serialize users"),
        before_json,
        "an HR plan must leave stored users identical"
    );

    let applied = import_hr_records(&state, "corp", batch(), false)
        .await
        .unwrap();
    let applied_actions: Vec<HrImportAction> = applied.iter().map(|r| r.action.clone()).collect();
    assert_eq!(applied_actions, planned_actions);
}

#[tokio::test]
async fn ldap_sync_plan_conflicts_on_unavailable_user_names_without_writing() {
    // An existing user already owns the name a new entry would take.
    let state = setup().await;
    state
        .repo
        .create_scim_user(&ScimUser {
            external_id: Some("other".to_string()),
            user_name: "clash@example.com".to_string(),
            ..scim_user("user-clash")
        })
        .await
        .unwrap();
    let before = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    let before_json = serde_json::to_value(&before).expect("serialize users");
    let err = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[ldap_entry(
            "uid=new,ou=people,dc=example,dc=com",
            "clash@example.com",
        )],
        LdapSyncOptions {
            deactivate_missing: false,
            synced_at: 20,
            plan: true,
        },
    )
    .await
    .expect_err("a taken user_name must fail the plan");
    assert!(
        matches!(err, QidError::Conflict { .. }),
        "expected conflict, got {err:?}"
    );
    assert!(
        err.to_string().contains("clash@example.com") || err.to_string().contains("already exists"),
        "conflict must name the user_name: {err}"
    );
    let after = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&after).expect("serialize users"),
        before_json,
        "a conflicting plan must leave stored users identical"
    );

    // The batch itself reuses a name for two new entries.
    let state = setup().await;
    let err = sync_ldap_entries(
        &state,
        "corp",
        "provider-a",
        &[
            ldap_entry("uid=first,ou=people,dc=example,dc=com", "dup@example.com"),
            ldap_entry("uid=second,ou=people,dc=example,dc=com", "dup@example.com"),
        ],
        LdapSyncOptions {
            deactivate_missing: false,
            synced_at: 20,
            plan: true,
        },
    )
    .await
    .expect_err("a batch-internal user_name reuse must fail the plan");
    assert!(
        matches!(err, QidError::Conflict { .. }),
        "expected conflict, got {err:?}"
    );
    assert!(
        err.to_string().contains("dup@example.com") || err.to_string().contains("already exists"),
        "conflict must name the user_name: {err}"
    );
    let users = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    assert!(users.is_empty(), "a conflicting plan must write nothing");
}

#[tokio::test]
async fn hr_import_plan_conflicts_when_joiner_name_is_taken() {
    let state = setup().await;
    import_hr_records(
        &state,
        "corp",
        vec![HrRecord {
            external_id: "hr-other".to_string(),
            user_name: "taken@example.com".to_string(),
            email: Some("taken@example.com".to_string()),
            display_name: Some("Other".to_string()),
            department: None,
            manager_external_id: None,
            event: LifecycleEvent::Joiner,
        }],
        false,
    )
    .await
    .unwrap();
    let before = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    let before_json = serde_json::to_value(&before).expect("serialize users");
    let err = import_hr_records(
        &state,
        "corp",
        vec![HrRecord {
            external_id: "hr-new".to_string(),
            user_name: "taken@example.com".to_string(),
            email: Some("taken@example.com".to_string()),
            display_name: Some("New".to_string()),
            department: None,
            manager_external_id: None,
            event: LifecycleEvent::Joiner,
        }],
        true,
    )
    .await
    .expect_err("a taken user_name must fail the HR plan");
    assert!(
        matches!(err, QidError::Conflict { .. }),
        "expected conflict, got {err:?}"
    );
    assert!(
        err.to_string().contains("taken@example.com") || err.to_string().contains("already exists"),
        "conflict must name the user_name: {err}"
    );
    let after = state
        .repo
        .list_scim_users(&RealmId::from("corp".to_string()))
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&after).expect("serialize users"),
        before_json,
        "a conflicting HR plan must leave stored users identical"
    );
}
