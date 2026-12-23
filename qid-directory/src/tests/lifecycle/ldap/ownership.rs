use super::*;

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
