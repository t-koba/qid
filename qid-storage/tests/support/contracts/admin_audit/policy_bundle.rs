use super::*;

/// The owner-bound contract of a policy bundle: a record ID names one bundle
/// globally and a name names one bundle in a realm, so a create that carries
/// either taken key is refused with `Conflict` and the incumbent is unchanged.
pub async fn assert_policy_bundle_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + PolicyRepository,
{
    let realm = RealmId("realm-policy-bundle".to_string());
    repo.create_realm(
        &TenantId("tenant-policy-bundle".to_string()),
        &realm,
        "https://policy-bundle.example.com",
        Some("Policy Bundle Realm"),
    )
    .await
    .expect("create policy bundle realm failed");
    let other_realm = RealmId("realm-policy-bundle-other".to_string());
    repo.create_realm(
        &TenantId("tenant-policy-bundle-other".to_string()),
        &other_realm,
        "https://policy-bundle-other.example.com",
        Some("Other Policy Bundle Realm"),
    )
    .await
    .expect("create other policy bundle realm failed");

    assert!(
        repo.get_active_policy_bundle(&realm)
            .await
            .unwrap()
            .is_none()
    );
    let bundle = PolicyBundle {
        id: "policy-bundle-a".to_string(),
        realm_id: realm.0.clone(),
        name: "allow".to_string(),
        source_hash: "hash-a".to_string(),
        compiled_json: serde_json::json!({"rules": []}),
        version: 1,
        active: true,
    };
    repo.create_policy_bundle(&bundle)
        .await
        .expect("create policy bundle failed");
    assert_eq!(
        serde_json::to_value(repo.get_active_policy_bundle(&realm).await.unwrap()).unwrap(),
        serde_json::json!(bundle),
        "one active bundle must be returned intact"
    );

    let replay = repo
        .create_policy_bundle(&bundle)
        .await
        .expect_err("even an identical create replay must be refused");
    assert!(
        matches!(replay, qid_core::error::QidError::Conflict { .. }),
        "an identical create replay must be a conflict, got: {}",
        replay.message()
    );
    assert_eq!(
        serde_json::to_value(repo.list_policy_bundles(&realm).await.unwrap()).unwrap(),
        serde_json::json!([bundle]),
        "an identical replay changed the incumbent"
    );

    // Refuse a taken name, a same-owner ID and a foreign-owner ID.
    for duplicate in [
        PolicyBundle {
            id: "policy-bundle-b".to_string(),
            ..bundle.clone()
        },
        PolicyBundle {
            name: "other".to_string(),
            ..bundle.clone()
        },
        PolicyBundle {
            realm_id: other_realm.0.clone(),
            name: "other".to_string(),
            ..bundle.clone()
        },
    ] {
        let changed = PolicyBundle {
            source_hash: "changed".to_string(),
            compiled_json: serde_json::json!({"rules": ["changed"]}),
            version: 2,
            active: false,
            ..duplicate
        };
        let err = repo
            .create_policy_bundle(&changed)
            .await
            .expect_err("taken key must fail");
        assert!(
            matches!(err, qid_core::error::QidError::Conflict { .. }),
            "{}",
            err.message()
        );
        let listed = repo.list_policy_bundles(&realm).await.unwrap();
        assert_eq!(
            serde_json::to_value(listed).unwrap(),
            serde_json::json!([bundle])
        );
        assert!(
            repo.list_policy_bundles(&other_realm)
                .await
                .unwrap()
                .is_empty()
        );
    }

    // The same name in another realm names another bundle, so it is allowed.
    let elsewhere = PolicyBundle {
        id: "policy-bundle-elsewhere".to_string(),
        realm_id: other_realm.0.clone(),
        ..bundle.clone()
    };
    repo.create_policy_bundle(&elsewhere)
        .await
        .expect("the same bundle name in another realm must be allowed");
    let listed_elsewhere = repo
        .list_policy_bundles(&other_realm)
        .await
        .expect("list other-realm bundles failed");
    assert_eq!(listed_elsewhere.len(), 1);
    assert_eq!(
        serde_json::to_value(listed_elsewhere).unwrap(),
        serde_json::json!([elsewhere]),
        "the allowed cross-realm create must persist the complete bundle"
    );

    // A distinct name in the same realm is another bundle, so it is allowed.
    let distinct = PolicyBundle {
        id: "policy-bundle-distinct".to_string(),
        name: "deny".to_string(),
        source_hash: "hash-deny".to_string(),
        ..bundle.clone()
    };
    repo.create_policy_bundle(&distinct)
        .await
        .expect("a distinct bundle name in the same realm must be allowed");
    let err = repo
        .get_active_policy_bundle(&realm)
        .await
        .expect_err("multiple active bundles must fail closed");
    assert!(matches!(err, qid_core::error::QidError::Conflict { .. }));
    assert_eq!(
        serde_json::to_value(repo.get_active_policy_bundle(&other_realm).await.unwrap()).unwrap(),
        serde_json::json!(elsewhere),
        "ambiguity must be scoped to the requested realm"
    );
    let listed = repo
        .list_policy_bundles(&realm)
        .await
        .expect("list policy bundles failed");
    assert_eq!(
        listed.len(),
        2,
        "both distinct realm bundles must be listed"
    );
    for expected in [&bundle, &distinct] {
        assert!(
            listed.iter().any(|stored| {
                serde_json::to_value(stored).unwrap() == serde_json::to_value(expected).unwrap()
            }),
            "the allowed same-realm create must persist the full bundle {}",
            expected.id
        );
    }
}

/// A rollout replaces configured state in one realm, preserves retired history,
/// deactivates omitted active records, versions changes, and rejects invalid
/// sets without changing the incumbent snapshot.
pub async fn assert_policy_bundle_rollout<R>(repo: &R)
where
    R: RealmRepository + PolicyRepository + AuditRepository,
{
    let realm = RealmId("realm-policy-rollout".to_string());
    repo.create_realm(
        &TenantId("tenant-policy-rollout".to_string()),
        &realm,
        "https://policy-rollout.example.com",
        Some("Policy Rollout Realm"),
    )
    .await
    .expect("create rollout realm failed");
    let other_realm = RealmId("realm-policy-rollout-other".to_string());
    repo.create_realm(
        &TenantId("tenant-policy-rollout-other".to_string()),
        &other_realm,
        "https://policy-rollout-other.example.com",
        Some("Other Policy Rollout Realm"),
    )
    .await
    .expect("create other rollout realm failed");
    let existing = PolicyBundle {
        id: "policy-rollout-managed".into(),
        realm_id: realm.0.clone(),
        name: "managed".into(),
        source_hash: "old-hash".into(),
        compiled_json: serde_json::json!({"rules": [{"effect": "old"}]}),
        version: 7,
        active: true,
    };
    let retired = PolicyBundle {
        id: "policy-rollout-retired".into(),
        realm_id: realm.0.clone(),
        name: "retired".into(),
        source_hash: "retired-hash".into(),
        compiled_json: serde_json::json!({"rules": []}),
        version: 3,
        active: false,
    };
    let elsewhere = PolicyBundle {
        id: "policy-rollout-elsewhere".into(),
        realm_id: other_realm.0.clone(),
        name: "managed".into(),
        source_hash: "foreign-hash".into(),
        compiled_json: serde_json::json!({"rules": []}),
        version: 4,
        active: true,
    };
    for bundle in [&existing, &retired, &elsewhere] {
        repo.create_policy_bundle(bundle)
            .await
            .expect("create incumbent bundle failed");
    }

    let rollout_event = |id: &str| AuditEvent {
        id: id.into(),
        realm_id: Some(realm.0.clone()),
        actor: "test-maintenance".into(),
        action: "policy_bundle.rollout".into(),
        target_type: "policy_bundle_set".into(),
        target_id: realm.0.clone(),
        reason: "contract test".into(),
        metadata_json: serde_json::json!({}),
        created_at: 1,
        previous_hash: None,
        event_hash: None,
    };
    let desired = vec![
        PolicyBundle {
            source_hash: "new-hash".into(),
            compiled_json: serde_json::json!({"rules": [{"effect": "new"}]}),
            active: false,
            ..existing.clone()
        },
        PolicyBundle {
            id: "policy-rollout-new".into(),
            realm_id: realm.0.clone(),
            name: "new".into(),
            source_hash: "new-bundle-hash".into(),
            compiled_json: serde_json::json!({"rules": [{"effect": "allow"}]}),
            version: 99,
            active: true,
        },
    ];
    let (applied, changed) = repo
        .replace_policy_bundles(&realm, &desired, &rollout_event("policy-rollout-event"))
        .await
        .expect("valid rollout should succeed");
    assert!(changed, "the first rollout changed stored bundles");
    let audit_events = repo.list_audit_events(Some(&realm), 10).await.unwrap();
    assert_eq!(
        audit_events.len(),
        1,
        "changed rollout is audited atomically"
    );
    assert_eq!(audit_events[0].metadata_json["bundles"][0]["version"], 8);
    let by_name: std::collections::HashMap<_, _> = applied
        .iter()
        .map(|bundle| (bundle.name.as_str(), bundle))
        .collect();
    let managed = by_name.get("managed").expect("managed bundle remains");
    assert_eq!(
        managed.version, 8,
        "rule and enforcement change bumps version"
    );
    assert_eq!(managed.source_hash, "new-hash");
    assert_eq!(managed.compiled_json, desired[0].compiled_json);
    assert!(
        !managed.active,
        "configured monitor mode must deactivate it"
    );
    let historical = by_name.get("retired").expect("inactive history remains");
    assert_eq!(historical.version, 3, "unchanged history keeps its version");
    assert!(!historical.active);
    let new_bundle = by_name.get("new").expect("new configured bundle is stored");
    assert_eq!(new_bundle.version, 1, "new records begin at version one");
    assert!(new_bundle.active);
    assert_eq!(
        serde_json::to_value(repo.list_policy_bundles(&other_realm).await.unwrap()).unwrap(),
        serde_json::json!([elsewhere]),
        "rollout must not affect another realm"
    );

    let (replay, changed) = repo
        .replace_policy_bundles(&realm, &desired, &rollout_event("policy-rollout-replay"))
        .await
        .expect("identical rollout is idempotent");
    assert!(!changed, "an identical rollout is not a storage change");
    assert_eq!(
        serde_json::to_value(replay).unwrap(),
        serde_json::to_value(applied.clone()).unwrap(),
        "an identical rollout must not increment versions"
    );

    let before_rejection = repo.list_policy_bundles(&realm).await.unwrap();
    let mut invalid = desired.clone();
    invalid[0].active = true;
    let error = repo
        .replace_policy_bundles(&realm, &invalid, &rollout_event("policy-rollout-invalid"))
        .await
        .expect_err("multiple configured enforcing bundles must be rejected");
    assert!(matches!(error, QidError::BadRequest { .. }));
    let after_rejection = repo.list_policy_bundles(&realm).await.unwrap();
    assert_eq!(
        serde_json::to_value(after_rejection).unwrap(),
        serde_json::to_value(&before_rejection).unwrap(),
        "a rejected rollout must leave the stored snapshot usable"
    );

    let mut changed_again = desired.clone();
    changed_again[0].compiled_json = serde_json::json!({"rules": [{"effect": "audit-collision"}]});
    let audit_collision = repo
        .replace_policy_bundles(
            &realm,
            &changed_again,
            &rollout_event("policy-rollout-event"),
        )
        .await
        .expect_err("duplicate audit identity must reject the policy change");
    assert!(matches!(audit_collision, QidError::Conflict { .. }));
    assert_eq!(
        serde_json::to_value(repo.list_policy_bundles(&realm).await.unwrap()).unwrap(),
        serde_json::to_value(&before_rejection).unwrap(),
        "audit failure must roll back the policy replacement"
    );
    assert_eq!(
        repo.list_audit_events(Some(&realm), 10)
            .await
            .unwrap()
            .len(),
        1,
        "a failed audit append must not leave an extra or missing event"
    );

    let wrong_realm = vec![PolicyBundle {
        realm_id: other_realm.0.clone(),
        ..desired[0].clone()
    }];
    assert!(matches!(
        repo.replace_policy_bundles(
            &realm,
            &wrong_realm,
            &rollout_event("policy-rollout-wrong-realm"),
        )
        .await,
        Err(QidError::BadRequest { .. })
    ));
    assert!(matches!(
        repo.replace_policy_bundles(
            &RealmId("missing-policy-rollout".into()),
            &desired,
            &AuditEvent {
                target_id: "missing-policy-rollout".into(),
                realm_id: Some("missing-policy-rollout".into()),
                ..rollout_event("policy-rollout-missing")
            },
        )
        .await,
        Err(QidError::NotFound { .. })
    ));
}
