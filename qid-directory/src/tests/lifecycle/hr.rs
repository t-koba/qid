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
