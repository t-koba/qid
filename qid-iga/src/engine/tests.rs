use super::*;

fn overflow_probe_entitlement() -> Entitlement {
    Entitlement {
        id: "app:test:overflow".to_string(),
        display_name: "Overflow probe".to_string(),
        owner: "test".to_string(),
        risk_level: EntitlementRiskLevel::Low,
        conflicting_entitlements: Vec::new(),
        max_duration_seconds: None,
    }
}

#[test]
fn unrepresentable_duration_rejects_instead_of_granting_without_expiry() {
    let catalog = vec![overflow_probe_entitlement()];
    let evaluation =
        evaluate_access_request("user-1", "app:test:overflow", &[], Some(u64::MAX), &catalog);
    assert_eq!(evaluation.status, AccessRequestStatus::Rejected);
    assert!(
        evaluation
            .violations
            .iter()
            .any(|violation| violation == "duration_overflow")
    );
    assert_eq!(evaluation.expires_at_epoch_seconds, None);
}

#[test]
fn largest_representable_duration_still_evaluates() {
    let catalog = vec![overflow_probe_entitlement()];
    let evaluation = evaluate_access_request(
        "user-1",
        "app:test:overflow",
        &[],
        Some(u64::MAX - now_seconds() - 3_600),
        &catalog,
    );
    assert!(
        !evaluation
            .violations
            .iter()
            .any(|violation| violation == "duration_overflow")
    );
    assert!(evaluation.expires_at_epoch_seconds.is_some());
}
