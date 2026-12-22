use super::*;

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
fn paged_results_parses_never_leak_a_panic() {
    use ldap3::controls::{Control, ControlType, RawControl};

    // ldap3 panics on some malformed values; the parser turns them into an
    // error instead of letting the panic escape.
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

    // Concurrent parses share no process-wide state and none of them panics.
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
