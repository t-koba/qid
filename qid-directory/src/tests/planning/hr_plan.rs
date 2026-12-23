use super::*;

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
