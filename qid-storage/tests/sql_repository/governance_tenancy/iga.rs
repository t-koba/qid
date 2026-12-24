use super::*;

fn sample_iga_access_request(id: &str, created_at: u64) -> IgaAccessRequestRecord {
    IgaAccessRequestRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        subject: "user-1".to_string(),
        entitlement: "crm:admin".to_string(),
        reason: Some("Need emergency access".to_string()),
        status: "pending".to_string(),
        approval_steps_json: serde_json::json!([
            {"approver":"manager-1","decision":"approved"},
            {"approver":"security-1","decision":"pending"}
        ]),
        violations_json: serde_json::json!([]),
        package_entitlement_ids_json: serde_json::json!([]),
        expires_at_epoch_seconds: Some(created_at + 86_400),
        created_at_epoch_seconds: created_at,
    }
}

fn sample_iga_entitlement(id: &str, risk_level: &str) -> IgaEntitlementRecord {
    IgaEntitlementRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        display_name: format!("{id} entitlement"),
        owner: "owner-1".to_string(),
        risk_level: risk_level.to_string(),
        conflicting_entitlements: vec!["crm:audit".to_string()],
        max_duration_seconds: Some(3600),
        active: true,
    }
}

fn sample_iga_access_package(id: &str) -> IgaAccessPackageRecord {
    IgaAccessPackageRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        display_name: format!("{id} package"),
        owner: "owner-1".to_string(),
        entitlement_ids: vec!["crm:admin".to_string(), "crm:reporting".to_string()],
        approval_policy_json: serde_json::json!({
            "steps": [
                {"approver": "manager"},
                {"approver": "app_owner"}
            ]
        }),
        max_duration_seconds: Some(7200),
        active: true,
    }
}

fn sample_iga_approval(id: &str, decision: &str, approved_at: u64) -> IgaApprovalRecord {
    IgaApprovalRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        request_id: "req-1".to_string(),
        approver: format!("{id}-approver"),
        decision: decision.to_string(),
        approved_at_epoch_seconds: approved_at,
        expires_at_epoch_seconds: Some(approved_at + 86_400),
        reason: Some("Approved by policy".to_string()),
    }
}

fn sample_iga_access_grant() -> IgaAccessGrantRecord {
    IgaAccessGrantRecord {
        id: "grant-1".to_string(),
        tenant_id: "tenant-iga".to_string(),
        request_id: "req-1".to_string(),
        subject: "user-1".to_string(),
        entitlement: "crm:admin".to_string(),
        granted_at_epoch_seconds: 1_700_000_200,
        expires_at_epoch_seconds: Some(1_700_086_400),
        approval_ids: vec!["approval-1".to_string(), "approval-2".to_string()],
        revoked: false,
    }
}

fn sample_iga_jit_privilege_grant(id: &str, issued_at: u64) -> IgaJitPrivilegeGrantRecord {
    IgaJitPrivilegeGrantRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        subject: "user-1".to_string(),
        entitlement: "crm:admin".to_string(),
        requested_by: "user-1".to_string(),
        approved_by: Some("manager-1".to_string()),
        reason: "Emergency database maintenance".to_string(),
        issued_at_epoch_seconds: issued_at,
        expires_at_epoch_seconds: issued_at + 900,
        revoked: false,
        constraints_json: serde_json::json!({"ticket": "INC-1"}),
    }
}

fn sample_iga_access_review_campaign(id: &str, created_at: u64) -> IgaAccessReviewCampaignRecord {
    IgaAccessReviewCampaignRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        reviewer: "auditor-1".to_string(),
        subjects_json: serde_json::json!([
            {
                "subject": "user-1",
                "entitlements": ["crm:admin"],
                "recommendation": "revoke",
                "reasons": ["sod_conflict:crm:admin+crm:audit"]
            }
        ]),
        status: "open".to_string(),
        created_at_epoch_seconds: created_at,
        due_at_epoch_seconds: Some(created_at + 86_400),
    }
}

fn sample_iga_access_review_decision(id: &str, decided_at: u64) -> IgaAccessReviewDecisionRecord {
    IgaAccessReviewDecisionRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        campaign_id: "review-1".to_string(),
        subject: "user-1".to_string(),
        reviewer: "auditor-1".to_string(),
        decision: "certify".to_string(),
        reason: Some("Access is still required".to_string()),
        decided_at_epoch_seconds: decided_at,
    }
}

fn sample_iga_certification(
    id: &str,
    certification_type: &str,
    decided_at: u64,
) -> IgaCertificationRecord {
    IgaCertificationRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        certification_type: certification_type.to_string(),
        campaign_id: Some("review-1".to_string()),
        subject: "user-1".to_string(),
        entitlement: "crm:admin".to_string(),
        certifier: "manager-1".to_string(),
        decision: "certify".to_string(),
        reason: Some("Access is still required".to_string()),
        evidence_json: serde_json::json!({"source": certification_type}),
        decided_at_epoch_seconds: decided_at,
    }
}

fn sample_iga_finding(id: &str, finding_type: &str, detected_at: u64) -> IgaFindingRecord {
    IgaFindingRecord {
        id: id.to_string(),
        tenant_id: "tenant-iga".to_string(),
        finding_type: finding_type.to_string(),
        subject: "user-1".to_string(),
        severity: "high".to_string(),
        evidence_json: serde_json::json!({"source": finding_type}),
        detected_at_epoch_seconds: detected_at,
        resolved: false,
    }
}

async fn assert_iga_repository_round_trip(repo: &impl IgaRepository) {
    let entitlement = sample_iga_entitlement("crm:admin", "high");
    repo.store_iga_entitlement(&entitlement)
        .await
        .expect("store IGA entitlement failed");
    let entitlements = repo
        .list_iga_entitlements("tenant-iga")
        .await
        .expect("list IGA entitlements failed");
    assert_eq!(entitlements, vec![entitlement.clone()]);

    let mut invalid_entitlement = entitlement.clone();
    invalid_entitlement.id = "crm:invalid".to_string();
    invalid_entitlement.risk_level = "severe".to_string();
    assert!(
        repo.store_iga_entitlement(&invalid_entitlement)
            .await
            .is_err()
    );

    let package = sample_iga_access_package("pkg-admin");
    repo.store_iga_access_package(&package)
        .await
        .expect("store IGA access package failed");
    let packages = repo
        .list_iga_access_packages("tenant-iga")
        .await
        .expect("list IGA access packages failed");
    assert_eq!(packages, vec![package.clone()]);

    let mut invalid_package = package.clone();
    invalid_package.id = "pkg-invalid".to_string();
    invalid_package.approval_policy_json = serde_json::json!([]);
    assert!(
        repo.store_iga_access_package(&invalid_package)
            .await
            .is_err()
    );

    let older_request = sample_iga_access_request("req-older", 1_699_999_000);
    repo.store_iga_access_request(&older_request)
        .await
        .expect("store older IGA access request failed");

    let request = sample_iga_access_request("req-1", 1_700_000_000);
    repo.store_iga_access_request(&request)
        .await
        .expect("store IGA access request failed");
    assert_eq!(
        repo.get_iga_access_request("tenant-iga", "req-1")
            .await
            .expect("get IGA access request failed"),
        Some(request.clone())
    );
    let requests = repo
        .list_iga_access_requests("tenant-iga")
        .await
        .expect("list IGA access requests failed");
    assert_eq!(requests, vec![request.clone(), older_request]);

    let mut invalid_request = request.clone();
    invalid_request.id = "req-invalid".to_string();
    invalid_request.violations_json = serde_json::json!({});
    assert!(
        repo.store_iga_access_request(&invalid_request)
            .await
            .is_err()
    );

    let approval_1 = sample_iga_approval("approval-1", "approved", 1_700_000_100);
    let approval_2 = sample_iga_approval("approval-2", "approved", 1_700_000_110);
    repo.store_iga_approval(&approval_2)
        .await
        .expect("store second IGA approval failed");
    repo.store_iga_approval(&approval_1)
        .await
        .expect("store first IGA approval failed");
    let approvals = repo
        .list_iga_approvals("tenant-iga", "req-1")
        .await
        .expect("list IGA approvals failed");
    assert_eq!(approvals, vec![approval_1.clone(), approval_2]);

    let mut invalid_approval = approval_1;
    invalid_approval.id = "approval-invalid".to_string();
    invalid_approval.expires_at_epoch_seconds = Some(invalid_approval.approved_at_epoch_seconds);
    assert!(repo.store_iga_approval(&invalid_approval).await.is_err());

    let grant = sample_iga_access_grant();
    repo.store_iga_access_grant(&grant)
        .await
        .expect("store IGA access grant failed");
    let grants = repo
        .list_iga_access_grants("tenant-iga", Some("user-1"))
        .await
        .expect("list IGA access grants by subject failed");
    assert_eq!(grants, vec![grant.clone()]);
    assert!(
        repo.list_iga_access_grants("tenant-iga", Some("user-2"))
            .await
            .expect("list IGA access grants for unrelated subject failed")
            .is_empty()
    );

    repo.revoke_iga_access_grant("tenant-iga", "grant-1")
        .await
        .expect("revoke IGA access grant failed");
    let grants = repo
        .list_iga_access_grants("tenant-iga", None)
        .await
        .expect("list IGA access grants after revoke failed");
    assert_eq!(grants.len(), 1);
    assert!(grants[0].revoked);

    let older_jit = sample_iga_jit_privilege_grant("jit-older", 1_700_000_250);
    repo.store_iga_jit_privilege_grant(&older_jit)
        .await
        .expect("store older IGA JIT privilege grant failed");
    let jit = sample_iga_jit_privilege_grant("jit-1", 1_700_000_300);
    repo.store_iga_jit_privilege_grant(&jit)
        .await
        .expect("store IGA JIT privilege grant failed");
    let jit_grants = repo
        .list_iga_jit_privilege_grants("tenant-iga", Some("user-1"))
        .await
        .expect("list IGA JIT privilege grants by subject failed");
    assert_eq!(jit_grants, vec![jit.clone(), older_jit]);
    assert!(
        repo.list_iga_jit_privilege_grants("tenant-iga", Some("user-2"))
            .await
            .expect("list IGA JIT privilege grants for unrelated subject failed")
            .is_empty()
    );

    let mut invalid_jit = jit.clone();
    invalid_jit.id = "jit-invalid".to_string();
    invalid_jit.constraints_json = serde_json::json!([]);
    assert!(
        repo.store_iga_jit_privilege_grant(&invalid_jit)
            .await
            .is_err()
    );

    repo.revoke_iga_jit_privilege_grant("tenant-iga", "jit-1")
        .await
        .expect("revoke IGA JIT privilege grant failed");
    let jit_grants = repo
        .list_iga_jit_privilege_grants("tenant-iga", None)
        .await
        .expect("list IGA JIT privilege grants after revoke failed");
    assert_eq!(jit_grants.len(), 2);
    assert!(jit_grants[0].revoked);

    let older_campaign = sample_iga_access_review_campaign("review-older", 1_699_999_000);
    repo.store_iga_access_review_campaign(&older_campaign)
        .await
        .expect("store older IGA access review campaign failed");
    let campaign = sample_iga_access_review_campaign("review-1", 1_700_000_300);
    repo.store_iga_access_review_campaign(&campaign)
        .await
        .expect("store IGA access review campaign failed");
    assert_eq!(
        repo.get_iga_access_review_campaign("tenant-iga", "review-1")
            .await
            .expect("get IGA access review campaign failed"),
        Some(campaign.clone())
    );
    let campaigns = repo
        .list_iga_access_review_campaigns("tenant-iga")
        .await
        .expect("list IGA access review campaigns failed");
    assert_eq!(campaigns, vec![campaign.clone(), older_campaign]);

    let mut invalid_campaign = campaign;
    invalid_campaign.id = "review-invalid".to_string();
    invalid_campaign.subjects_json = serde_json::json!({});
    assert!(
        repo.store_iga_access_review_campaign(&invalid_campaign)
            .await
            .is_err()
    );

    assert!(
        repo.close_iga_access_review_campaign("tenant-iga", "review-1")
            .await
            .expect("close IGA access review campaign failed"),
        "closing an open campaign must report success"
    );
    let closed = repo
        .get_iga_access_review_campaign("tenant-iga", "review-1")
        .await
        .expect("get closed IGA access review campaign failed")
        .expect("closed IGA access review campaign missing");
    assert_eq!(closed.status, "closed");
    assert!(
        repo.close_iga_access_review_campaign("tenant-iga", "review-1")
            .await
            .expect("re-closing a closed campaign failed"),
        "closing an already-closed campaign must stay successful and idempotent"
    );
    assert!(
        !repo
            .close_iga_access_review_campaign("tenant-iga", "review-missing")
            .await
            .expect("close missing IGA access review campaign failed"),
        "missing campaign close must report absent"
    );
    assert!(
        repo.get_iga_access_review_campaign("tenant-iga", "review-missing")
            .await
            .expect("get missing IGA access review campaign failed")
            .is_none()
    );
    let mut other_tenant_campaign =
        sample_iga_access_review_campaign("review-other-tenant", 1_700_000_310);
    other_tenant_campaign.tenant_id = "tenant-other".to_string();
    repo.store_iga_access_review_campaign(&other_tenant_campaign)
        .await
        .expect("store other tenant IGA access review campaign failed");
    assert!(
        !repo
            .close_iga_access_review_campaign("tenant-iga", "review-other-tenant")
            .await
            .expect("close other tenant IGA access review campaign failed"),
        "other-tenant campaign close must report absent like a missing ID"
    );
    assert_eq!(
        repo.get_iga_access_review_campaign("tenant-other", "review-other-tenant")
            .await
            .expect("get other tenant IGA access review campaign failed")
            .expect("other tenant campaign must remain")
            .status,
        "open",
        "other-tenant close must not mutate the campaign"
    );

    let decision_2 = sample_iga_access_review_decision("decision-2", 1_700_000_500);
    repo.store_iga_access_review_decision(&decision_2)
        .await
        .expect("store second IGA access review decision failed");
    let decision_1 = sample_iga_access_review_decision("decision-1", 1_700_000_400);
    repo.store_iga_access_review_decision(&decision_1)
        .await
        .expect("store first IGA access review decision failed");
    let decisions = repo
        .list_iga_access_review_decisions("tenant-iga", "review-1")
        .await
        .expect("list IGA access review decisions failed");
    assert_eq!(decisions, vec![decision_1.clone(), decision_2]);

    let mut invalid_decision = decision_1;
    invalid_decision.id = "decision-invalid".to_string();
    invalid_decision.decision = "maybe".to_string();
    assert!(
        repo.store_iga_access_review_decision(&invalid_decision)
            .await
            .is_err()
    );

    let certification_2 =
        sample_iga_certification("certification-2", "application_owner", 1_700_000_700);
    repo.store_iga_certification(&certification_2)
        .await
        .expect("store second IGA certification failed");
    let certification_1 = sample_iga_certification("certification-1", "manager", 1_700_000_600);
    repo.store_iga_certification(&certification_1)
        .await
        .expect("store first IGA certification failed");
    let certifications = repo
        .list_iga_certifications("tenant-iga", None)
        .await
        .expect("list IGA certifications failed");
    assert_eq!(
        certifications,
        vec![certification_2.clone(), certification_1.clone()]
    );
    let manager_certifications = repo
        .list_iga_certifications("tenant-iga", Some("manager"))
        .await
        .expect("list IGA manager certifications failed");
    assert_eq!(manager_certifications, vec![certification_1.clone()]);

    let mut invalid_certification = certification_1;
    invalid_certification.id = "certification-invalid".to_string();
    invalid_certification.certification_type = "peer".to_string();
    assert!(
        repo.store_iga_certification(&invalid_certification)
            .await
            .is_err()
    );

    let finding_2 = sample_iga_finding("finding-2", "orphaned_service_account", 1_700_000_900);
    repo.store_iga_finding(&finding_2)
        .await
        .expect("store second IGA finding failed");
    let finding_1 = sample_iga_finding("finding-1", "dormant_account", 1_700_000_800);
    repo.store_iga_finding(&finding_1)
        .await
        .expect("store first IGA finding failed");
    let findings = repo
        .list_iga_findings("tenant-iga", None)
        .await
        .expect("list IGA findings failed");
    assert_eq!(findings, vec![finding_2.clone(), finding_1.clone()]);
    let dormant_findings = repo
        .list_iga_findings("tenant-iga", Some("dormant_account"))
        .await
        .expect("list IGA dormant findings failed");
    assert_eq!(dormant_findings, vec![finding_1.clone()]);
    repo.resolve_iga_finding("tenant-iga", "finding-1")
        .await
        .expect("resolve IGA finding failed");
    let dormant_findings = repo
        .list_iga_findings("tenant-iga", Some("dormant_account"))
        .await
        .expect("list IGA dormant findings after resolve failed");
    assert!(dormant_findings[0].resolved);

    let mut other_entitlement = entitlement.clone();
    other_entitlement.tenant_id = "tenant-iga-other".to_string();
    repo.store_iga_entitlement(&other_entitlement)
        .await
        .expect("store same-ID IGA entitlement for another tenant");
    assert_eq!(
        repo.list_iga_entitlements("tenant-iga")
            .await
            .expect("list incumbent IGA entitlement after foreign insert"),
        vec![entitlement.clone()]
    );
    repo.delete_iga_entitlement("tenant-iga-other", "crm:admin")
        .await
        .expect("delete foreign-tenant IGA entitlement");
    assert_eq!(
        repo.list_iga_entitlements("tenant-iga")
            .await
            .expect("list incumbent IGA entitlement after foreign delete"),
        vec![entitlement.clone()],
        "foreign-tenant deletion must preserve the incumbent entitlement"
    );
    assert!(
        repo.list_iga_entitlements("tenant-iga-other")
            .await
            .expect("list foreign-tenant IGA entitlements after deletion")
            .is_empty()
    );
    repo.delete_iga_entitlement("tenant-iga", "crm:admin")
        .await
        .expect("delete owning-tenant IGA entitlement");
    assert!(
        repo.list_iga_entitlements("tenant-iga")
            .await
            .expect("list IGA entitlements after owner delete failed")
            .is_empty()
    );

    let mut other_package = package.clone();
    other_package.tenant_id = "tenant-iga-other".to_string();
    repo.store_iga_access_package(&other_package)
        .await
        .expect("store same-ID IGA access package for another tenant");
    assert_eq!(
        repo.list_iga_access_packages("tenant-iga")
            .await
            .expect("list incumbent IGA access package after foreign insert"),
        vec![package.clone()]
    );
    repo.delete_iga_access_package("tenant-iga-other", "pkg-admin")
        .await
        .expect("delete foreign-tenant IGA access package");
    assert_eq!(
        repo.list_iga_access_packages("tenant-iga")
            .await
            .expect("list incumbent IGA access package after foreign delete"),
        vec![package.clone()],
        "foreign-tenant deletion must preserve the incumbent access package"
    );
    assert!(
        repo.list_iga_access_packages("tenant-iga-other")
            .await
            .expect("list foreign-tenant IGA access packages after deletion")
            .is_empty()
    );
    repo.delete_iga_access_package("tenant-iga", "pkg-admin")
        .await
        .expect("delete owning-tenant IGA access package");
    assert!(
        repo.list_iga_access_packages("tenant-iga")
            .await
            .expect("list IGA access packages after owner delete failed")
            .is_empty()
    );
}

#[tokio::test]
async fn test_sql_iga_repository_round_trip() {
    let repo = sql_repo().await;
    assert_iga_repository_round_trip(&repo).await;
}

#[tokio::test]
async fn test_file_iga_repository_round_trip() {
    let repo = file_repo("test_iga").await;
    assert_iga_repository_round_trip(&repo).await;
}

#[tokio::test]
async fn sql_iga_entitlement_with_malformed_conflicts_is_an_error_not_empty() {
    let url = db_url();
    let repo = SqlRepository::connect(&url)
        .await
        .expect("connect fixture database");
    repo.migrate().await.expect("migrate fixture database");
    repo.store_iga_entitlement(&sample_iga_entitlement("crm:malformed", "high"))
        .await
        .expect("store IGA entitlement failed");

    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("connect fixture pool");
    sqlx::query(
        "UPDATE iga_entitlements SET conflicting_entitlements_json = 'not json' WHERE id = $1",
    )
    .bind("crm:malformed")
    .execute(&pool)
    .await
    .expect("corrupt stored conflicting_entitlements_json");
    pool.close().await;

    let error = repo
        .list_iga_entitlements("tenant-iga")
        .await
        .expect_err("malformed stored JSON must fail closed");
    assert!(
        matches!(error, qid_core::QidError::Storage { .. }),
        "expected a storage error, got {error:?}"
    );
    repo.close().await;
}
