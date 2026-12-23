use super::*;

#[tokio::test]
async fn test_concurrent_audit_appends_preserve_each_chain() {
    let repo = Arc::new(sql_repo().await);
    let events_per_stream = 32;
    let barrier = Arc::new(tokio::sync::Barrier::new(events_per_stream * 2 + 1));
    let mut tasks = tokio::task::JoinSet::new();

    for (stream, realm_id) in [("global", None), ("realm", Some("audit-concurrency"))] {
        for index in 0..events_per_stream {
            let repo = Arc::clone(&repo);
            let barrier = Arc::clone(&barrier);
            let realm_id = realm_id.map(str::to_string);
            tasks.spawn(async move {
                barrier.wait().await;
                let event = AuditEvent {
                    id: format!("audit-concurrent-{stream}-{index}"),
                    realm_id,
                    actor: "test".into(),
                    action: "test".into(),
                    target_type: "test".into(),
                    target_id: index.to_string(),
                    reason: "concurrent append regression".into(),
                    metadata_json: serde_json::json!({}),
                    created_at: 1_700_000_000,
                    previous_hash: None,
                    event_hash: None,
                };
                repo.append_audit_event(&event)
                    .await
                    .expect("append concurrent audit event");
            });
        }
    }

    barrier.wait().await;
    while let Some(result) = tasks.join_next().await {
        result.expect("audit append task panicked");
    }

    let verification = repo
        .verify_audit_chain(None)
        .await
        .expect("verify concurrent audit chains");
    assert!(
        verification.valid,
        "broken concurrent chain: {verification:?}"
    );
    assert_eq!(verification.checked_events, events_per_stream * 2);
}

#[tokio::test]
async fn test_audit_retention_config_crud() {
    let repo = sql_repo().await;

    let global = AuditRetentionConfig {
        realm_id: None,
        retention_days: 365,
        legal_hold: false,
        updated_by: "admin@example.com".to_string(),
        reason: "ticket-200".to_string(),
        updated_at: 2_000,
    };
    repo.set_audit_retention_config(&global)
        .await
        .expect("set global retention failed");
    let stored_global = repo
        .get_audit_retention_config(None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_global.retention_days, 365);
    assert!(!stored_global.legal_hold);

    let realm = AuditRetentionConfig {
        realm_id: Some("realm-retention".to_string()),
        retention_days: 90,
        legal_hold: true,
        updated_by: "auditor@example.com".to_string(),
        reason: "legal-hold-1".to_string(),
        updated_at: 2_100,
    };
    repo.set_audit_retention_config(&realm)
        .await
        .expect("set realm retention failed");
    let stored_realm = repo
        .get_audit_retention_config(Some(&"realm-retention".into()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_realm.realm_id.as_deref(), Some("realm-retention"));
    assert_eq!(stored_realm.retention_days, 90);
    assert!(stored_realm.legal_hold);

    let updated = AuditRetentionConfig {
        retention_days: 120,
        legal_hold: false,
        reason: "legal-hold-release".to_string(),
        updated_at: 2_200,
        ..realm
    };
    repo.set_audit_retention_config(&updated)
        .await
        .expect("update realm retention failed");
    let stored_updated = repo
        .get_audit_retention_config(Some(&"realm-retention".into()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_updated.retention_days, 120);
    assert!(!stored_updated.legal_hold);
    assert_eq!(stored_updated.reason, "legal-hold-release");
}

#[tokio::test]
async fn test_audit_retention_plan_respects_cutoff_and_legal_hold() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-retention-plan".into(),
        "https://id.example.com/realms/retention-plan",
        None,
    )
    .await
    .unwrap();

    for (id, created_at) in [("old", 10_u64), ("new", 200_u64)] {
        repo.append_audit_event(&AuditEvent {
            id: id.to_string(),
            realm_id: Some("realm-retention-plan".to_string()),
            actor: "admin@example.com".to_string(),
            action: "audit.test".to_string(),
            target_type: "audit".to_string(),
            target_id: id.to_string(),
            reason: "test".to_string(),
            metadata_json: serde_json::json!({}),
            created_at,
            previous_hash: None,
            event_hash: None,
        })
        .await
        .unwrap();
    }

    repo.set_audit_retention_config(&AuditRetentionConfig {
        realm_id: Some("realm-retention-plan".to_string()),
        retention_days: 0,
        legal_hold: false,
        updated_by: "admin@example.com".to_string(),
        reason: "retention-test".to_string(),
        updated_at: 300,
    })
    .await
    .unwrap();
    let plan = repo
        .plan_audit_retention(Some(&"realm-retention-plan".into()), 200)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(plan.cutoff_epoch, Some(200));
    assert_eq!(plan.expired_event_ids, vec!["old"]);
    assert_eq!(plan.retained_event_ids, vec!["new"]);

    repo.set_audit_retention_config(&AuditRetentionConfig {
        legal_hold: true,
        reason: "legal-hold".to_string(),
        updated_at: 301,
        ..repo
            .get_audit_retention_config(Some(&"realm-retention-plan".into()))
            .await
            .unwrap()
            .unwrap()
    })
    .await
    .unwrap();
    let held_plan = repo
        .plan_audit_retention(Some(&"realm-retention-plan".into()), 200)
        .await
        .unwrap()
        .unwrap();
    assert!(held_plan.legal_hold);
    assert_eq!(held_plan.cutoff_epoch, None);
    assert!(held_plan.expired_event_ids.is_empty());
    assert_eq!(held_plan.retained_event_ids, vec!["old", "new"]);
}
