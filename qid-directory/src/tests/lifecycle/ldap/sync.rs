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
