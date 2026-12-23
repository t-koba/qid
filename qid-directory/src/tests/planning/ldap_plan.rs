use super::*;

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
