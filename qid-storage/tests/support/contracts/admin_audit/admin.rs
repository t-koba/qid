use super::*;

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
