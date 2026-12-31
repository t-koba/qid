use super::*;

/// Audit event IDs are globally unique even though each immutable event belongs
/// to one realm's append-only hash chain; collisions never change that history.
pub async fn assert_audit_event_identity_ownership<R>(repo: &R)
where
    R: AuditRepository + RealmRepository,
{
    let realm = RealmId("realm-audit-event-ownership".to_string());
    repo.create_realm(
        &TenantId("tenant-audit-event-ownership".to_string()),
        &realm,
        "https://audit-event-ownership.example.com",
        Some("Audit Event Ownership Realm"),
    )
    .await
    .expect("create audit event realm failed");
    let other_realm = RealmId("realm-audit-event-ownership-other".to_string());
    repo.create_realm(
        &TenantId("tenant-audit-event-ownership-other".to_string()),
        &other_realm,
        "https://audit-event-ownership-other.example.com",
        Some("Other Audit Event Ownership Realm"),
    )
    .await
    .expect("create other audit event realm failed");

    let incumbent = AuditEvent {
        id: "audit-event-ownership".to_string(),
        realm_id: Some(realm.0.clone()),
        actor: "incumbent-actor".to_string(),
        action: "incumbent-action".to_string(),
        target_type: "user".to_string(),
        target_id: "user-1".to_string(),
        reason: "original event".to_string(),
        metadata_json: serde_json::json!({"state": "original"}),
        created_at: 1_700_000_000,
        previous_hash: None,
        event_hash: None,
    };
    repo.append_audit_event(&incumbent)
        .await
        .expect("append incumbent audit event failed");

    // A duplicate ID in the same stream is refused and cannot replace the
    // immutable event or append a second history entry.
    let duplicate = AuditEvent {
        actor: "replacement-actor".to_string(),
        action: "replacement-action".to_string(),
        reason: "attempted replacement".to_string(),
        ..incumbent.clone()
    };
    let err = repo
        .append_audit_event(&duplicate)
        .await
        .expect_err("a duplicate audit event ID in one realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a duplicate audit event ID must be a conflict, got: {}",
        err.message()
    );

    // The database key is global, so another realm cannot claim the ID.
    let cross_owner = AuditEvent {
        realm_id: Some(other_realm.0.clone()),
        actor: "other-realm-actor".to_string(),
        ..duplicate
    };
    let err = repo
        .append_audit_event(&cross_owner)
        .await
        .expect_err("an audit event ID held by another realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-realm audit event ID must be a conflict, got: {}",
        err.message()
    );

    let events = repo
        .list_audit_events(Some(&realm), 10)
        .await
        .expect("list audit events failed");
    assert_eq!(
        events.len(),
        1,
        "a refused event changed append-only history"
    );
    assert_eq!(events[0].id, incumbent.id);
    assert_eq!(events[0].actor, incumbent.actor);
    assert_eq!(events[0].action, incumbent.action);
    assert_eq!(events[0].reason, incumbent.reason);
    assert_eq!(events[0].metadata_json, incumbent.metadata_json);
    assert!(
        repo.verify_audit_chain(Some(&realm))
            .await
            .expect("verify audit chain failed")
            .valid,
        "refused duplicate IDs must leave the audit chain valid"
    );
    assert!(
        repo.list_audit_events(Some(&other_realm), 10)
            .await
            .expect("list other realm audit events failed")
            .is_empty(),
        "a refused cross-realm ID collision created a foreign event"
    );
}

/// Recent audit lists are ordered, realm-scoped and limited consistently.
pub async fn assert_audit_list_order_and_limit<R>(repo: &R)
where
    R: AuditRepository + RealmRepository,
{
    let realm = RealmId("realm-audit-page".to_string());
    let other_realm = RealmId("realm-audit-page-other".to_string());
    repo.create_realm(
        &TenantId("tenant-audit-page".to_string()),
        &realm,
        "https://audit-page.example.com",
        Some("Audit Page Realm"),
    )
    .await
    .expect("create audit page realm failed");
    repo.create_realm(
        &TenantId("tenant-audit-page-other".to_string()),
        &other_realm,
        "https://audit-page-other.example.com",
        Some("Other Audit Page Realm"),
    )
    .await
    .expect("create other audit page realm failed");

    let event = |id: &str, realm_id: &RealmId, created_at| AuditEvent {
        id: id.to_string(),
        realm_id: Some(realm_id.0.clone()),
        actor: "audit-page-test".to_string(),
        action: "audit.page.test".to_string(),
        target_type: "test".to_string(),
        target_id: id.to_string(),
        reason: "audit page contract".to_string(),
        metadata_json: serde_json::json!({}),
        created_at,
        previous_hash: None,
        event_hash: None,
    };
    for event in [
        event("audit-page-old", &realm, 1),
        event("audit-page-tie-a", &realm, 9),
        event("audit-page-tie-z", &realm, 9),
        event("audit-page-other-newest", &other_realm, 10),
    ] {
        repo.append_audit_event(&event)
            .await
            .expect("append audit page event failed");
    }

    let page = repo
        .list_audit_events(Some(&realm), 2)
        .await
        .expect("list limited realm audit events failed");
    assert_eq!(
        page.iter()
            .map(|event| event.id.as_str())
            .collect::<Vec<_>>(),
        ["audit-page-tie-z", "audit-page-tie-a"]
    );
    assert!(
        repo.list_audit_events(Some(&realm), 0)
            .await
            .expect("list zero-sized audit page failed")
            .is_empty()
    );

    let all_realm_events = repo
        .list_audit_events(Some(&realm), 10)
        .await
        .expect("list full realm audit page failed");
    assert_eq!(
        all_realm_events
            .iter()
            .map(|event| event.id.as_str())
            .collect::<Vec<_>>(),
        ["audit-page-tie-z", "audit-page-tie-a", "audit-page-old"]
    );
    let global_page = repo
        .list_audit_events(None, 2)
        .await
        .expect("list limited global audit page failed");
    assert_eq!(
        global_page
            .iter()
            .map(|event| event.id.as_str())
            .collect::<Vec<_>>(),
        ["audit-page-other-newest", "audit-page-tie-z"]
    );
}

/// Retention replaces one stream without changing the global or other realm streams.
pub async fn assert_audit_retention_stream_identity<R: AuditRepository>(repo: &R) {
    let mut configs = [None, Some("realm-a"), Some("realm-b"), Some("__global__")].map(|realm| {
        AuditRetentionConfig {
            realm_id: realm.map(str::to_owned),
            retention_days: 30,
            legal_hold: false,
            updated_by: "admin".into(),
            reason: "initial".into(),
            updated_at: 100,
        }
    });
    for config in &configs {
        assert_eq!(
            repo.get_audit_retention_config(config.realm_id.as_deref().map(RealmId::from).as_ref())
                .await
                .unwrap(),
            None
        );
        repo.set_audit_retention_config(config).await.unwrap();
    }
    // Replace every stream, exercising both write orders of the former sentinel
    // collision, while comparing all stored fields on every unaffected stream.
    for index in [3, 2, 1, 0] {
        configs[index].retention_days = 90 + index as u64;
        configs[index].legal_hold = true;
        configs[index].updated_by = "replacement-admin".into();
        configs[index].reason = "replacement".into();
        configs[index].updated_at = 200 + index as u64;
        repo.set_audit_retention_config(&configs[index])
            .await
            .unwrap();
        for expected in &configs {
            let realm = expected.realm_id.as_deref().map(RealmId::from);
            assert_eq!(
                repo.get_audit_retention_config(realm.as_ref())
                    .await
                    .unwrap(),
                Some(expected.clone())
            );
        }
    }
}

/// The audit chain belongs to the repository: an appended event continues its
/// own stream from the stored tail, supplied hashes are ignored, and
/// verification covers one stream or the whole store.
pub async fn assert_audit_chain_integrity<R>(repo: &R)
where
    R: AuditRepository + RealmRepository,
{
    let realm = RealmId("realm-audit-chain".to_string());
    let other = RealmId("realm-audit-chain-other".to_string());
    for (tenant, realm_id) in [
        ("tenant-audit-chain", &realm),
        ("tenant-audit-chain-other", &other),
    ] {
        repo.create_realm(
            &TenantId(tenant.to_string()),
            realm_id,
            &format!("https://{}.example.com", realm_id.0),
            None,
        )
        .await
        .expect("create audit chain realm failed");
    }
    let event = |id: &str, realm: &RealmId, created_at: u64| AuditEvent {
        id: id.to_string(),
        realm_id: Some(realm.0.clone()),
        actor: "admin@example.com".to_string(),
        action: "user.create".to_string(),
        target_type: "user".to_string(),
        target_id: "user-1".to_string(),
        reason: format!("ticket-{id}"),
        metadata_json: serde_json::json!({ "id": id }),
        created_at,
        previous_hash: Some("supplied".to_string()),
        event_hash: Some("supplied".to_string()),
    };
    let first = event("audit-chain-1", &realm, 1_000);
    let other_first = event("audit-chain-other-1", &other, 1_001);
    let second = event("audit-chain-2", &realm, 1_002);
    for event in [&first, &other_first, &second] {
        repo.append_audit_event(event)
            .await
            .expect("append audit event failed");
    }

    let stored = repo
        .list_audit_events(Some(&realm), 10)
        .await
        .expect("list audit events failed");
    assert_eq!(stored.len(), 2, "only this stream is listed");
    let first_stored = stored
        .iter()
        .find(|event| event.id == first.id)
        .expect("first audit event missing");
    let second_stored = stored
        .iter()
        .find(|event| event.id == second.id)
        .expect("second audit event missing");
    assert_eq!(
        first_stored.previous_hash, None,
        "the first event of a stream starts the chain"
    );
    assert_ne!(
        first_stored.event_hash.as_deref(),
        Some("supplied"),
        "the repository computes the event hash"
    );
    assert_eq!(
        second_stored.previous_hash, first_stored.event_hash,
        "the next event continues its stream's chain"
    );
    assert_eq!(second_stored.metadata_json["id"], "audit-chain-2");
    let other_stored = repo
        .list_audit_events(Some(&other), 10)
        .await
        .expect("list other audit events failed");
    assert_eq!(
        other_stored[0].previous_hash, None,
        "another stream has its own chain"
    );

    let stream = repo
        .verify_audit_chain(Some(&realm))
        .await
        .expect("verify audit stream failed");
    assert!(stream.valid, "audit stream must verify: {stream:?}");
    assert_eq!(stream.checked_events, 2);
    assert_eq!(stream.last_event_id.as_deref(), Some("audit-chain-2"));
    let whole = repo
        .verify_audit_chain(None)
        .await
        .expect("verify whole audit chain failed");
    assert!(whole.valid, "whole audit chain must verify: {whole:?}");
    assert_eq!(whole.checked_events, 3);
}
