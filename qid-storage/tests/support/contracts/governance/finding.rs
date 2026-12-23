use super::*;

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
