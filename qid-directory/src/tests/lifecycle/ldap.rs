use super::*;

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
