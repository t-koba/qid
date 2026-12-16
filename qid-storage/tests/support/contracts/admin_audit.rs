//! Administration and audit contracts: admins, elevations, delegated administration, audit events and policy bundles.

use qid_core::error::QidError;
use qid_core::models::{
    Admin, AdminApproval, AdminElevation, AuditEvent, AuditRetentionConfig, DelegatedTenantAdmin,
    PolicyBundle,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_storage::prelude::*;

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

/// Admin approval IDs are global and one-shot: collision retries must not
/// replace an approval or reset its consumed state.
pub async fn assert_admin_approval_identity_ownership<R>(repo: &R)
where
    R: AdminRepository,
{
    let incumbent_approver = Admin {
        id: "admin-approval-incumbent-approver".to_string(),
        tenant_id: "tenant-admin-approval-incumbent".to_string(),
        subject: "incumbent-approver".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    let incumbent_target = Admin {
        id: "admin-approval-incumbent-target".to_string(),
        tenant_id: incumbent_approver.tenant_id.clone(),
        subject: "incumbent-target".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&incumbent_approver)
        .await
        .expect("create incumbent approver failed");
    repo.upsert_admin(&incumbent_target)
        .await
        .expect("create incumbent target failed");

    let other_approver = Admin {
        id: "admin-approval-other-approver".to_string(),
        tenant_id: "tenant-admin-approval-other".to_string(),
        subject: "other-approver".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    let other_target = Admin {
        id: "admin-approval-other-target".to_string(),
        tenant_id: other_approver.tenant_id.clone(),
        subject: "other-target".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&other_approver)
        .await
        .expect("create other approver failed");
    repo.upsert_admin(&other_target)
        .await
        .expect("create other target failed");

    let approval = AdminApproval {
        id: "admin-approval-ownership".to_string(),
        tenant_id: incumbent_approver.tenant_id.clone(),
        approver_admin_id: incumbent_approver.id.clone(),
        target_admin_id: incumbent_target.id.clone(),
        reason: Some("original approval".to_string()),
        approved_at: 1_700_000_001,
        expires_at: 1_700_000_100,
        consumed: false,
    };
    repo.store_admin_approval(&approval)
        .await
        .expect("store incumbent approval failed");
    assert!(
        repo.consume_admin_approval_if_unconsumed(&approval.id)
            .await
            .expect("consume incumbent approval failed"),
        "the incumbent approval should be consumable once"
    );

    // Replaying its original unconsumed form cannot reset the lifecycle.
    let duplicate = AdminApproval {
        reason: Some("attempted replacement".to_string()),
        ..approval.clone()
    };
    let err = repo
        .store_admin_approval(&duplicate)
        .await
        .expect_err("a duplicate approval ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a duplicate approval ID must be a conflict, got: {}",
        err.message()
    );

    // Approval IDs are global; another tenant cannot claim the same ID.
    let cross_owner = AdminApproval {
        tenant_id: other_approver.tenant_id.clone(),
        approver_admin_id: other_approver.id,
        target_admin_id: other_target.id,
        consumed: false,
        ..duplicate
    };
    let err = repo
        .store_admin_approval(&cross_owner)
        .await
        .expect_err("an approval ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant approval ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .get_admin_approval(&approval.id)
        .await
        .expect("get incumbent approval failed")
        .expect("incumbent approval must remain stored");
    assert_eq!(stored.tenant_id, approval.tenant_id);
    assert_eq!(stored.approver_admin_id, approval.approver_admin_id);
    assert_eq!(stored.target_admin_id, approval.target_admin_id);
    assert_eq!(stored.reason, approval.reason);
    assert!(stored.consumed, "the duplicate store reset consumed state");
    assert!(
        !repo
            .consume_admin_approval_if_unconsumed(&approval.id)
            .await
            .expect("second consumption attempt failed"),
        "a duplicate store made the approval reusable"
    );
}

/// Admin IDs cannot move identities; membership updates change only roles and preserve references.
pub async fn assert_admin_upsert_preserves_identity<R>(repo: &R)
where
    R: AdminRepository,
{
    let incumbent = Admin {
        id: "admin-1".to_string(),
        tenant_id: "tenant-admin-upsert".to_string(),
        subject: "user-1".to_string(),
        roles: vec!["reader".to_string()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&incumbent).await.unwrap();
    let elevation = AdminElevation {
        id: "admin-upsert-elevation".to_string(),
        tenant_id: incumbent.tenant_id.clone(),
        admin_id: incumbent.id.clone(),
        source_session_id: None,
        acr: Some("urn:example:loa:2".to_string()),
        amr: vec!["pwd".to_string(), "otp".to_string()],
        elevation_expires_at: 1_700_000_100,
        created_at: 1_700_000_001,
    };
    repo.store_admin_elevation(&elevation).await.unwrap();
    let approval = AdminApproval {
        id: "admin-upsert-approval".to_string(),
        tenant_id: incumbent.tenant_id.clone(),
        approver_admin_id: incumbent.id.clone(),
        target_admin_id: incumbent.id.clone(),
        reason: Some("preserve both references".to_string()),
        approved_at: 1_700_000_001,
        expires_at: 1_700_000_100,
        consumed: true,
    };
    repo.store_admin_approval(&approval).await.unwrap();
    for (index, (tenant_id, subject)) in [
        ("other-tenant", incumbent.subject.as_str()),
        (incumbent.tenant_id.as_str(), "other-subject"),
        ("other-tenant", "other-subject"),
    ]
    .into_iter()
    .enumerate()
    {
        let collision = Admin {
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            roles: vec!["admin".to_string()],
            created_at: 1_700_000_002,
            ..incumbent.clone()
        };
        // Exercise both a new natural identity (PK violation) and an existing
        // natural identity (the upsert must not silently update its roles).
        let other = Admin {
            id: format!("admin-other-{index}"),
            roles: vec!["reader".to_string()],
            ..collision.clone()
        };
        for natural_identity_exists in [false, true] {
            if natural_identity_exists {
                repo.upsert_admin(&other).await.unwrap();
            }
            let err = repo.upsert_admin(&collision).await.unwrap_err();
            assert!(matches!(err, QidError::Conflict { .. }), "{err:?}");
            assert_eq!(
                serde_json::to_value(repo.get_admin_by_id(&incumbent.id).await.unwrap()).unwrap(),
                serde_json::to_value(Some(&incumbent)).unwrap(),
            );
            assert_eq!(
                serde_json::to_value(repo.get_admin(tenant_id, subject).await.unwrap()).unwrap(),
                serde_json::to_value(natural_identity_exists.then_some(&other)).unwrap(),
            );
            assert_eq!(
                serde_json::to_value(repo.get_admin_elevation(&elevation.id).await.unwrap())
                    .unwrap(),
                serde_json::to_value(Some(&elevation)).unwrap(),
            );
            assert_eq!(
                serde_json::to_value(repo.get_admin_approval(&approval.id).await.unwrap()).unwrap(),
                serde_json::to_value(Some(&approval)).unwrap(),
            );
        }
    }
    // Supplying the incumbent ID is also a role-only update, not replacement.
    let same_id = Admin {
        roles: vec!["auditor".to_string()],
        created_at: 1_700_000_002,
        ..incumbent.clone()
    };
    repo.upsert_admin(&same_id).await.unwrap();
    let same_id_stored = repo.get_admin_by_id(&incumbent.id).await.unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(same_id_stored).unwrap(),
        serde_json::to_value(Admin {
            roles: same_id.roles,
            ..incumbent.clone()
        })
        .unwrap(),
    );
    let incoming = Admin {
        id: "admin-2".to_string(),
        roles: vec!["admin".to_string(), "auditor".to_string()],
        created_at: 1_700_000_002,
        ..incumbent.clone()
    };
    assert!(repo.get_admin_by_id(&incoming.id).await.unwrap().is_none());
    repo.upsert_admin(&incoming).await.unwrap();

    let stored = repo
        .get_admin(&incumbent.tenant_id, &incumbent.subject)
        .await
        .unwrap()
        .expect("membership must remain stored");
    assert_eq!(stored.id, incumbent.id);
    assert_eq!(stored.tenant_id, incumbent.tenant_id);
    assert_eq!(stored.subject, incumbent.subject);
    assert_eq!(stored.created_at, incumbent.created_at);
    assert_eq!(stored.roles, incoming.roles);
    assert!(repo.get_admin_by_id(&incoming.id).await.unwrap().is_none());
    let stored_elevation = repo
        .get_admin_elevation(&elevation.id)
        .await
        .unwrap()
        .expect("elevation must remain stored");
    assert_eq!(stored_elevation.admin_id, incumbent.id);
    let owner = repo
        .get_admin_by_id(&stored_elevation.admin_id)
        .await
        .unwrap()
        .expect("elevation owner must still resolve");
    assert_eq!(owner.id, incumbent.id);
    assert_eq!(owner.tenant_id, incumbent.tenant_id);
    assert_eq!(owner.subject, incumbent.subject);
    assert_eq!(owner.created_at, incumbent.created_at);
    assert_eq!(owner.roles, incoming.roles);
    assert_eq!(
        serde_json::to_value(repo.get_admin_elevation(&elevation.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&elevation)).unwrap(),
    );
    assert_eq!(
        serde_json::to_value(repo.get_admin_approval(&approval.id).await.unwrap()).unwrap(),
        serde_json::to_value(Some(&approval)).unwrap(),
    );
}

/// An admin-elevation ID names one identity-bound context and must never
/// replace or move the incumbent to another tenant.
pub async fn assert_admin_elevation_identity_ownership<R>(repo: &R)
where
    R: AdminRepository,
{
    let admin = Admin {
        id: "admin-elevation-owner".to_string(),
        tenant_id: "tenant-admin-elevation".to_string(),
        subject: "owner".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&admin)
        .await
        .expect("create admin elevation owner failed");
    let other_admin = Admin {
        id: "admin-elevation-other-owner".to_string(),
        tenant_id: "tenant-admin-elevation-other".to_string(),
        subject: "other-owner".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&other_admin)
        .await
        .expect("create other admin elevation owner failed");

    let elevation = AdminElevation {
        id: "admin-elevation-identity".to_string(),
        tenant_id: admin.tenant_id.clone(),
        admin_id: admin.id.clone(),
        source_session_id: Some("browser-session-admin-elevation".to_string()),
        acr: Some("urn:example:loa:2".to_string()),
        amr: vec!["pwd".to_string(), "otp".to_string()],
        elevation_expires_at: 1_700_000_100,
        created_at: 1_700_000_001,
    };
    repo.store_admin_elevation(&elevation)
        .await
        .expect("store incumbent admin elevation failed");

    let duplicate = AdminElevation {
        acr: Some("urn:example:loa:1".to_string()),
        amr: vec!["pwd".to_string()],
        elevation_expires_at: 1_700_000_200,
        ..elevation.clone()
    };
    let err = repo
        .store_admin_elevation(&duplicate)
        .await
        .expect_err("a duplicate admin elevation ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a duplicate admin elevation ID must be a conflict, got: {}",
        err.message()
    );

    let cross_owner = AdminElevation {
        tenant_id: other_admin.tenant_id.clone(),
        admin_id: other_admin.id,
        acr: Some("urn:example:loa:3".to_string()),
        ..duplicate
    };
    let err = repo
        .store_admin_elevation(&cross_owner)
        .await
        .expect_err("an elevation ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant admin elevation ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .get_admin_elevation(&elevation.id)
        .await
        .expect("get incumbent admin elevation failed")
        .expect("incumbent admin elevation must remain stored");
    assert_eq!(stored.tenant_id, elevation.tenant_id);
    assert_eq!(stored.admin_id, elevation.admin_id);
    assert_eq!(stored.source_session_id, elevation.source_session_id);
    assert_eq!(stored.acr, elevation.acr);
    assert_eq!(stored.amr, elevation.amr);
    assert_eq!(stored.elevation_expires_at, elevation.elevation_expires_at);
    assert_eq!(stored.created_at, elevation.created_at);
}

/// Missing elevation provenance remains unavailable in both storage backends.
pub async fn assert_admin_elevation_without_source_session<R>(repo: &R)
where
    R: AdminRepository,
{
    let admin = Admin {
        id: "admin-elevation-unbound-owner".to_string(),
        tenant_id: "tenant-admin-elevation-unbound".to_string(),
        subject: "unbound-owner".to_string(),
        roles: vec!["admin".to_string()],
        created_at: 1_700_000_000,
    };
    repo.upsert_admin(&admin)
        .await
        .expect("create unbound elevation owner failed");
    let elevation = AdminElevation {
        id: "admin-elevation-unbound".to_string(),
        tenant_id: admin.tenant_id,
        admin_id: admin.id,
        source_session_id: None,
        acr: None,
        amr: Vec::new(),
        elevation_expires_at: 1_700_000_100,
        created_at: 1_700_000_001,
    };
    repo.store_admin_elevation(&elevation)
        .await
        .expect("store unbound elevation failed");
    let stored = repo
        .get_admin_elevation(&elevation.id)
        .await
        .expect("get unbound elevation failed")
        .expect("unbound elevation must remain stored");
    assert_eq!(
        stored.source_session_id, None,
        "storage must not invent source-session provenance"
    );
}

/// Custom-domain IDs remain tenant-owned through lifecycle updates and deletes.
pub async fn assert_delegated_admin_lifecycle<R>(repo: &R)
where
    R: SaasRepository + RealmRepository,
{
    let tenant_a = "tenant-delegated-a";
    let tenant_b = "tenant-delegated-b";
    let realm_a = "realm-delegated-a";
    let realm_b = "realm-delegated-b";
    for (tenant, realm, issuer) in [
        (tenant_a, realm_a, "https://delegated-a.example.com"),
        (tenant_b, realm_b, "https://delegated-b.example.com"),
    ] {
        repo.create_realm(
            &TenantId::from(tenant),
            &RealmId::from(realm),
            issuer,
            Some("Delegated-admin ownership realm"),
        )
        .await
        .expect("create delegated-admin ownership realm failed");
    }

    let admin = DelegatedTenantAdmin {
        id: "delegated-admin-shared".into(),
        tenant_id: tenant_a.into(),
        subject: "admin@example.com".into(),
        roles: vec!["app.admin".into(), "auditor".into()],
        allowed_realm_ids: vec![realm_a.into()],
        granted_by: "owner@example.com".into(),
        granted_at: 1_800_000_000,
        expires_at: Some(1_860_000_000),
        revoked: false,
    };
    repo.store_delegated_tenant_admin(&admin)
        .await
        .expect("store delegated admin failed");
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![admin.clone()]
    );

    // A same-owner active update replaces every mutable field.
    let mut updated = admin.clone();
    updated.subject = "updated@example.com".into();
    updated.roles = vec!["realm.admin".into()];
    updated.granted_at = 1_800_000_100;
    updated.expires_at = None;
    repo.store_delegated_tenant_admin(&updated)
        .await
        .expect("same-owner delegated admin update failed");
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![updated.clone()]
    );

    // Reusing the global ID under another tenant is refused and leaves the incumbent.
    let mut foreign = updated.clone();
    foreign.tenant_id = tenant_b.into();
    foreign.allowed_realm_ids = vec![realm_b.into()];
    let error = repo
        .store_delegated_tenant_admin(&foreign)
        .await
        .expect_err("cross-tenant delegated admin ID must conflict");
    assert!(matches!(error, QidError::Conflict { .. }), "{error:?}");
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![updated.clone()]
    );
    assert!(
        repo.list_delegated_tenant_admins(tenant_b)
            .await
            .unwrap()
            .is_empty()
    );

    // Allowed realms must exist and belong to the granting tenant.
    let mut cross_tenant = updated.clone();
    cross_tenant.allowed_realm_ids = vec![realm_b.into()];
    let error = repo
        .store_delegated_tenant_admin(&cross_tenant)
        .await
        .expect_err("cross-tenant allowed realm must fail");
    assert!(
        matches!(error, QidError::BadRequest { ref message } if message.contains("belongs to another tenant")),
        "{error:?}"
    );
    let mut missing = updated.clone();
    missing.allowed_realm_ids = vec!["realm-delegated-missing".into()];
    let error = repo
        .store_delegated_tenant_admin(&missing)
        .await
        .expect_err("missing allowed realm must fail");
    assert!(
        matches!(error, QidError::BadRequest { ref message } if message.contains("does not exist")),
        "{error:?}"
    );
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![updated.clone()]
    );

    // Revocation is tenant-scoped, idempotent, and terminal for the grant ID.
    let error = repo
        .revoke_delegated_tenant_admin(tenant_b, &updated.id)
        .await
        .expect_err("cross-tenant delegated admin revoke must fail");
    assert!(matches!(error, QidError::NotFound { .. }), "{error:?}");
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![updated.clone()]
    );
    repo.revoke_delegated_tenant_admin(tenant_a, &updated.id)
        .await
        .expect("delegated admin revoke failed");
    repo.revoke_delegated_tenant_admin(tenant_a, &updated.id)
        .await
        .expect("repeated delegated admin revoke must succeed");
    let mut revoked = updated.clone();
    revoked.revoked = true;
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![revoked.clone()]
    );
    let error = repo
        .store_delegated_tenant_admin(&updated)
        .await
        .expect_err("a revoked delegated admin ID must not be reusable");
    assert!(matches!(error, QidError::Conflict { .. }), "{error:?}");
    assert_eq!(
        repo.list_delegated_tenant_admins(tenant_a).await.unwrap(),
        vec![revoked]
    );
}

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
