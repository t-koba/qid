//! Governance contracts: IGA records and ReBAC tuples.

use qid_core::models::{
    IgaAccessGrantRecord, IgaAccessRequestRecord, IgaAccessReviewCampaignRecord,
    IgaAccessReviewDecisionRecord, IgaApprovalRecord, IgaCertificationRecord, IgaFindingRecord,
    IgaJitPrivilegeGrantRecord, RelationshipTuple,
};
use qid_storage::prelude::*;

/// A review-decision ID is immutable so a retry cannot rewrite an audited decision.
pub async fn assert_iga_access_review_decision_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let decision = IgaAccessReviewDecisionRecord {
        id: "iga-review-decision-identity".to_string(),
        tenant_id: "tenant-iga-review".to_string(),
        campaign_id: "campaign-iga-review".to_string(),
        subject: "user-reviewed".to_string(),
        reviewer: "admin-reviewer".to_string(),
        decision: "revoke".to_string(),
        reason: Some("Access is no longer required".to_string()),
        decided_at_epoch_seconds: 1_700_000_000,
    };
    repo.store_iga_access_review_decision(&decision)
        .await
        .expect("store incumbent IGA review decision failed");

    let same_tenant_duplicate = IgaAccessReviewDecisionRecord {
        subject: "different-user".to_string(),
        decision: "certify".to_string(),
        reason: Some("Replacement decision".to_string()),
        decided_at_epoch_seconds: 1_700_000_100,
        ..decision.clone()
    };
    let err = repo
        .store_iga_access_review_decision(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate review-decision ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant review-decision ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaAccessReviewDecisionRecord {
        tenant_id: "tenant-iga-review-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_access_review_decision(&cross_tenant_duplicate)
        .await
        .expect_err("a review-decision ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant review-decision ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .list_iga_access_review_decisions(&decision.tenant_id, &decision.campaign_id)
        .await
        .expect("list incumbent IGA review decisions failed");
    assert_eq!(stored, vec![decision]);
    assert!(
        repo.list_iga_access_review_decisions("tenant-iga-review-other", "campaign-iga-review")
            .await
            .expect("list other-tenant IGA review decisions failed")
            .is_empty()
    );
}

/// A certification ID is immutable so retries cannot rewrite evidence or decisions.
pub async fn assert_iga_certification_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let certification = IgaCertificationRecord {
        id: "iga-certification-identity".to_string(),
        tenant_id: "tenant-iga-certification".to_string(),
        certification_type: "manager".to_string(),
        campaign_id: Some("campaign-iga-certification".to_string()),
        subject: "user-certified".to_string(),
        entitlement: "crm:admin".to_string(),
        certifier: "manager-certifier".to_string(),
        decision: "certify".to_string(),
        reason: Some("Access remains required".to_string()),
        evidence_json: serde_json::json!({"source": "original"}),
        decided_at_epoch_seconds: 1_700_000_000,
    };
    repo.store_iga_certification(&certification)
        .await
        .expect("store incumbent IGA certification failed");

    let same_tenant_duplicate = IgaCertificationRecord {
        decision: "revoke".to_string(),
        reason: Some("Replacement certification".to_string()),
        evidence_json: serde_json::json!({"source": "replacement"}),
        decided_at_epoch_seconds: 1_700_000_100,
        ..certification.clone()
    };
    let err = repo
        .store_iga_certification(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate certification ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant certification ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaCertificationRecord {
        tenant_id: "tenant-iga-certification-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_certification(&cross_tenant_duplicate)
        .await
        .expect_err("a certification ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant certification ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .list_iga_certifications(&certification.tenant_id, Some("manager"))
        .await
        .expect("list incumbent IGA certifications failed");
    assert_eq!(stored, vec![certification]);
    assert!(
        repo.list_iga_certifications("tenant-iga-certification-other", Some("manager"))
            .await
            .expect("list other-tenant IGA certifications failed")
            .is_empty()
    );
}

/// Duplicate stores cannot reset the monotonic resolved state or replace finding evidence.
pub async fn assert_iga_finding_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let finding = IgaFindingRecord {
        id: "iga-finding-identity".to_string(),
        tenant_id: "tenant-iga-finding".to_string(),
        finding_type: "dormant_account".to_string(),
        subject: "user-flagged".to_string(),
        severity: "high".to_string(),
        evidence_json: serde_json::json!({"source": "original"}),
        detected_at_epoch_seconds: 1_700_000_000,
        resolved: false,
    };
    repo.store_iga_finding(&finding)
        .await
        .expect("store incumbent IGA finding failed");
    repo.resolve_iga_finding("tenant-iga-finding-other", &finding.id)
        .await
        .expect("wrong-tenant resolve of IGA finding failed");
    let stored = repo
        .list_iga_findings(&finding.tenant_id, Some("dormant_account"))
        .await
        .expect("list IGA findings after wrong-tenant resolve failed");
    assert_eq!(
        stored,
        vec![finding.clone()],
        "a wrong-tenant resolve must leave the incumbent unchanged"
    );
    repo.resolve_iga_finding(&finding.tenant_id, "no-such-finding")
        .await
        .expect("unknown-ID resolve of IGA finding failed");
    let stored = repo
        .list_iga_findings(&finding.tenant_id, Some("dormant_account"))
        .await
        .expect("list IGA findings after unknown-ID resolve failed");
    assert_eq!(
        stored,
        vec![finding.clone()],
        "an unknown-ID resolve must leave the incumbent unchanged"
    );
    repo.resolve_iga_finding(&finding.tenant_id, &finding.id)
        .await
        .expect("resolve incumbent IGA finding failed");
    repo.resolve_iga_finding("tenant-iga-finding-other", &finding.id)
        .await
        .expect("wrong-tenant resolve after resolution failed");
    let stored = repo
        .list_iga_findings(&finding.tenant_id, Some("dormant_account"))
        .await
        .expect("list IGA findings after correct resolve failed");
    let mut resolved = finding.clone();
    resolved.resolved = true;
    assert_eq!(
        stored,
        vec![resolved],
        "the owning tenant resolves the finding exactly once"
    );
    repo.resolve_iga_finding(&finding.tenant_id, &finding.id)
        .await
        .expect("repeat resolve of IGA finding failed");

    let same_tenant_duplicate = IgaFindingRecord {
        subject: "different-user".to_string(),
        evidence_json: serde_json::json!({"source": "replacement"}),
        detected_at_epoch_seconds: 1_700_000_100,
        resolved: false,
        ..finding.clone()
    };
    let err = repo
        .store_iga_finding(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate finding ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant finding ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaFindingRecord {
        tenant_id: "tenant-iga-finding-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_finding(&cross_tenant_duplicate)
        .await
        .expect_err("a finding ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant finding ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .list_iga_findings(&finding.tenant_id, Some("dormant_account"))
        .await
        .expect("list incumbent IGA findings failed");
    let mut incumbent = finding;
    incumbent.resolved = true;
    assert_eq!(stored, vec![incumbent]);
    assert!(
        repo.list_iga_findings("tenant-iga-finding-other", Some("dormant_account"))
            .await
            .expect("list other-tenant IGA findings failed")
            .is_empty()
    );
}

/// Duplicate access-request stores cannot erase lifecycle or approval state.
pub async fn assert_iga_access_request_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let request = IgaAccessRequestRecord {
        id: "iga-access-request-identity".to_string(),
        tenant_id: "tenant-iga-access-request".to_string(),
        subject: "user-requesting".to_string(),
        entitlement: "crm:admin".to_string(),
        reason: Some("Need elevated access".to_string()),
        status: "pending".to_string(),
        approval_steps_json: serde_json::json!([{"approver": "manager", "status": "pending"}]),
        violations_json: serde_json::json!([{"policy": "separation-of-duties"}]),
        package_entitlement_ids_json: serde_json::json!(["entitlement-package-entry"]),
        expires_at_epoch_seconds: Some(1_700_086_400),
        created_at_epoch_seconds: 1_700_000_000,
    };
    repo.store_iga_access_request(&request)
        .await
        .expect("store incumbent IGA access request failed");
    repo.update_iga_access_request_status(&request.tenant_id, &request.id, "approved")
        .await
        .expect("advance incumbent IGA access request status failed");

    let same_tenant_duplicate = IgaAccessRequestRecord {
        subject: "replacement-user".to_string(),
        status: "pending".to_string(),
        approval_steps_json: serde_json::json!([]),
        violations_json: serde_json::json!([]),
        package_entitlement_ids_json: serde_json::json!([]),
        ..request.clone()
    };
    let err = repo
        .store_iga_access_request(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate access-request ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant access-request ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaAccessRequestRecord {
        tenant_id: "tenant-iga-access-request-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_access_request(&cross_tenant_duplicate)
        .await
        .expect_err("an access-request ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant access-request ID must be a conflict, got: {}",
        err.message()
    );

    let mut incumbent = request;
    incumbent.status = "approved".to_string();
    assert_eq!(
        repo.get_iga_access_request(&incumbent.tenant_id, &incumbent.id)
            .await
            .expect("get incumbent IGA access request failed"),
        Some(incumbent)
    );
    assert!(
        repo.get_iga_access_request(
            "tenant-iga-access-request-other",
            "iga-access-request-identity"
        )
        .await
        .expect("get other-tenant IGA access request failed")
        .is_none()
    );
}

/// Duplicate IGA approvals cannot replace immutable decision evidence.
pub async fn assert_iga_approval_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let approval = IgaApprovalRecord {
        id: "iga-approval-identity".to_string(),
        tenant_id: "tenant-iga-approval".to_string(),
        request_id: "request-iga-approval".to_string(),
        approver: "manager".to_string(),
        decision: "approved".to_string(),
        approved_at_epoch_seconds: 1_700_000_000,
        expires_at_epoch_seconds: Some(1_700_086_400),
        reason: Some("Approved for the requested work".to_string()),
    };
    repo.store_iga_approval(&approval)
        .await
        .expect("store incumbent IGA approval failed");

    let same_tenant_duplicate = IgaApprovalRecord {
        decision: "rejected".to_string(),
        approver: "replacement-approver".to_string(),
        reason: Some("Replacement evidence".to_string()),
        ..approval.clone()
    };
    let err = repo
        .store_iga_approval(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate approval ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant approval ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaApprovalRecord {
        tenant_id: "tenant-iga-approval-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_approval(&cross_tenant_duplicate)
        .await
        .expect_err("an approval ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant approval ID must be a conflict, got: {}",
        err.message()
    );

    assert_eq!(
        repo.list_iga_approvals(&approval.tenant_id, &approval.request_id)
            .await
            .expect("list incumbent IGA approvals failed"),
        vec![approval]
    );
    assert!(
        repo.list_iga_approvals("tenant-iga-approval-other", "request-iga-approval")
            .await
            .expect("list other-tenant IGA approvals failed")
            .is_empty()
    );
}

/// Duplicate stores cannot undo a grant's revoked state.
pub async fn assert_iga_access_grant_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let grant = IgaAccessGrantRecord {
        id: "iga-access-grant-identity".to_string(),
        tenant_id: "tenant-iga-access-grant".to_string(),
        request_id: "request-iga-access-grant".to_string(),
        subject: "user-iga-access-grant".to_string(),
        entitlement: "crm:admin".to_string(),
        granted_at_epoch_seconds: 1_700_000_000,
        expires_at_epoch_seconds: Some(1_700_086_400),
        approval_ids: vec!["approval-iga-access-grant".to_string()],
        revoked: false,
    };
    repo.store_iga_access_grant(&grant)
        .await
        .expect("store incumbent IGA access grant failed");
    repo.revoke_iga_access_grant(&grant.tenant_id, &grant.id)
        .await
        .expect("revoke incumbent IGA access grant failed");

    let same_tenant_duplicate = IgaAccessGrantRecord {
        revoked: false,
        entitlement: "replacement-entitlement".to_string(),
        ..grant.clone()
    };
    let err = repo
        .store_iga_access_grant(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate access-grant ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant access-grant ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaAccessGrantRecord {
        tenant_id: "tenant-iga-access-grant-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_access_grant(&cross_tenant_duplicate)
        .await
        .expect_err("an access-grant ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant access-grant ID must be a conflict, got: {}",
        err.message()
    );

    let mut incumbent = grant;
    incumbent.revoked = true;
    assert_eq!(
        repo.list_iga_access_grants(&incumbent.tenant_id, Some(&incumbent.subject))
            .await
            .expect("list incumbent IGA access grant failed"),
        vec![incumbent]
    );
    assert!(
        repo.list_iga_access_grants("tenant-iga-access-grant-other", None)
            .await
            .expect("list other-tenant IGA access grants failed")
            .is_empty()
    );
}

/// Duplicate stores cannot undo a JIT privilege grant's revoked state.
pub async fn assert_iga_jit_privilege_grant_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let grant = IgaJitPrivilegeGrantRecord {
        id: "iga-jit-grant-identity".to_string(),
        tenant_id: "tenant-iga-jit-grant".to_string(),
        subject: "user-iga-jit-grant".to_string(),
        entitlement: "crm:admin".to_string(),
        requested_by: "user-iga-jit-grant".to_string(),
        approved_by: Some("manager-iga-jit-grant".to_string()),
        reason: "Emergency access".to_string(),
        issued_at_epoch_seconds: 1_700_000_000,
        expires_at_epoch_seconds: 1_700_000_900,
        revoked: false,
        constraints_json: serde_json::json!({"ticket": "INC-jit"}),
    };
    repo.store_iga_jit_privilege_grant(&grant)
        .await
        .expect("store incumbent IGA JIT grant failed");
    repo.revoke_iga_jit_privilege_grant(&grant.tenant_id, &grant.id)
        .await
        .expect("revoke incumbent IGA JIT grant failed");

    let same_tenant_duplicate = IgaJitPrivilegeGrantRecord {
        revoked: false,
        entitlement: "replacement-entitlement".to_string(),
        ..grant.clone()
    };
    let err = repo
        .store_iga_jit_privilege_grant(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate JIT grant ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant JIT grant ID must be a conflict, got: {}",
        err.message()
    );

    let cross_tenant_duplicate = IgaJitPrivilegeGrantRecord {
        tenant_id: "tenant-iga-jit-grant-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_jit_privilege_grant(&cross_tenant_duplicate)
        .await
        .expect_err("a JIT grant ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant JIT grant ID must be a conflict, got: {}",
        err.message()
    );

    let mut incumbent = grant;
    incumbent.revoked = true;
    assert_eq!(
        repo.list_iga_jit_privilege_grants(&incumbent.tenant_id, Some(&incumbent.subject))
            .await
            .expect("list incumbent IGA JIT grant failed"),
        vec![incumbent]
    );
    assert!(
        repo.list_iga_jit_privilege_grants("tenant-iga-jit-grant-other", None)
            .await
            .expect("list other-tenant IGA JIT grants failed")
            .is_empty()
    );
}

/// Duplicate campaign IDs cannot reopen a closed campaign in either tenant.
pub async fn assert_iga_access_review_campaign_identity_ownership<R>(repo: &R)
where
    R: IgaRepository,
{
    let campaign = IgaAccessReviewCampaignRecord {
        id: "iga-campaign-identity".to_string(),
        tenant_id: "tenant-iga-campaign".to_string(),
        reviewer: "reviewer-iga-campaign".to_string(),
        subjects_json: serde_json::json!(["user-iga-campaign"]),
        status: "open".to_string(),
        created_at_epoch_seconds: 1_700_000_000,
        due_at_epoch_seconds: Some(1_700_086_400),
    };
    repo.store_iga_access_review_campaign(&campaign)
        .await
        .expect("store incumbent IGA campaign failed");
    assert!(
        repo.close_iga_access_review_campaign(&campaign.tenant_id, &campaign.id)
            .await
            .expect("close incumbent IGA campaign failed")
    );
    let same_tenant_duplicate = IgaAccessReviewCampaignRecord {
        status: "open".to_string(),
        ..campaign.clone()
    };
    let err = repo
        .store_iga_access_review_campaign(&same_tenant_duplicate)
        .await
        .expect_err("a duplicate campaign ID in one tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-tenant campaign ID must be a conflict, got: {}",
        err.message()
    );
    let cross_tenant_duplicate = IgaAccessReviewCampaignRecord {
        tenant_id: "tenant-iga-campaign-other".to_string(),
        ..same_tenant_duplicate
    };
    let err = repo
        .store_iga_access_review_campaign(&cross_tenant_duplicate)
        .await
        .expect_err("a campaign ID held by another tenant must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-tenant campaign ID must be a conflict, got: {}",
        err.message()
    );
    let mut incumbent = campaign;
    incumbent.status = "closed".to_string();
    assert_eq!(
        repo.get_iga_access_review_campaign(&incumbent.tenant_id, &incumbent.id)
            .await
            .expect("get incumbent IGA campaign failed"),
        Some(incumbent.clone())
    );
    assert_eq!(
        repo.list_iga_access_review_campaigns(&incumbent.tenant_id)
            .await
            .expect("list incumbent IGA campaigns failed"),
        vec![incumbent]
    );
    assert!(
        repo.get_iga_access_review_campaign("tenant-iga-campaign-other", "iga-campaign-identity")
            .await
            .expect("get other-tenant IGA campaign failed")
            .is_none()
    );
    assert!(
        repo.list_iga_access_review_campaigns("tenant-iga-campaign-other")
            .await
            .expect("list other-tenant IGA campaigns failed")
            .is_empty()
    );
}

pub async fn assert_rebac_tuple_identity_conflict<R>(repo: &R)
where
    R: RebacRepository,
{
    let tuple = RelationshipTuple {
        namespace: "rebac-contract".into(),
        object_id: "document-1".into(),
        relation: "viewer".into(),
        subject_namespace: "user".into(),
        subject_id: "user-1".into(),
        subject_relation: String::new(),
        created_at_epoch_seconds: 1,
    };
    repo.create_relationship_tuple(&tuple)
        .await
        .expect("create initial relationship tuple");

    let mut duplicate = tuple.clone();
    duplicate.created_at_epoch_seconds = 2;
    let error = repo
        .create_relationship_tuple(&duplicate)
        .await
        .expect_err("duplicate tuple identity must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate tuple identity returned {error:?}"
    );

    let stored = repo
        .list_relationship_tuples("rebac-contract", "document-1", Some("viewer"))
        .await
        .expect("list relationship tuples");
    assert_eq!(stored, vec![tuple], "duplicate changed the incumbent tuple");
}

pub async fn assert_rebac_tuple_delete_namespace_isolated<R>(repo: &R)
where
    R: RebacRepository,
{
    let tenant_a = RelationshipTuple {
        namespace: "tenant-a::document".into(),
        object_id: "document-1".into(),
        relation: "viewer".into(),
        subject_namespace: "tenant-a::user".into(),
        subject_id: "user-1".into(),
        subject_relation: String::new(),
        created_at_epoch_seconds: 1,
    };
    let tenant_a_other_subject = RelationshipTuple {
        subject_id: "user-2".into(),
        created_at_epoch_seconds: 2,
        ..tenant_a.clone()
    };
    let tenant_b = RelationshipTuple {
        namespace: "tenant-b::document".into(),
        subject_namespace: "tenant-b::user".into(),
        ..tenant_a.clone()
    };

    for tuple in [&tenant_a, &tenant_a_other_subject, &tenant_b] {
        repo.create_relationship_tuple(tuple)
            .await
            .expect("create relationship tuple for deletion contract");
    }

    repo.delete_relationship_tuple(&tenant_a)
        .await
        .expect("delete exact tenant A relationship tuple");

    let tenant_a_remaining = repo
        .list_relationship_tuples("tenant-a::document", "document-1", None)
        .await
        .expect("list tenant A relationship tuples after deletion");
    assert_eq!(
        tenant_a_remaining,
        vec![tenant_a_other_subject],
        "deleting one tuple must preserve other identities in the same namespace"
    );

    let tenant_b_remaining = repo
        .list_relationship_tuples("tenant-b::document", "document-1", None)
        .await
        .expect("list tenant B relationship tuples after tenant A deletion");
    assert_eq!(
        tenant_b_remaining,
        vec![tenant_b],
        "deleting tenant A's tuple must preserve the same-shaped tenant B tuple"
    );
}
