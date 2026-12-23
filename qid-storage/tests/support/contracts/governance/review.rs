use super::*;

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
