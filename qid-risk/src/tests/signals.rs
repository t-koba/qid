use super::*;

#[test]
fn malicious_destination_and_compromised_device_deny() {
    let input = RiskInput {
        realm_id: None,
        subject: Some("user-1".to_string()),
        previous_login: None,
        current_login: None,
        device_trust: DeviceTrustState::Compromised,
        high_risk_asn: true,
        anonymous_network: true,
        destination_reputation: DestinationReputation::Malicious,
        phishing_resistant_mfa_satisfied: false,
        step_up_succeeded: false,
        new_device: false,
        impossible_travel: false,
        unmanaged_device: false,
        malicious_destination: false,
        ..RiskInput::default()
    };

    let evaluation = evaluate_risk(&input);

    assert_eq!(evaluation.score, 100);
    assert_eq!(evaluation.outcome, RiskOutcome::Deny);
    assert!(evaluation.required_acr.is_none());
    assert!(evaluation.required_amr.is_empty());
    assert!(
        evaluation
            .labels
            .contains(&"admin-review-required".to_string())
    );
}

#[test]
fn phishing_resistant_mfa_reduces_step_up_risk() {
    let input = RiskInput {
        realm_id: None,
        subject: None,
        previous_login: None,
        current_login: None,
        device_trust: DeviceTrustState::Unknown,
        high_risk_asn: false,
        anonymous_network: false,
        destination_reputation: DestinationReputation::Suspicious,
        phishing_resistant_mfa_satisfied: true,
        step_up_succeeded: false,
        new_device: false,
        impossible_travel: false,
        unmanaged_device: false,
        malicious_destination: false,
        ..RiskInput::default()
    };

    let evaluation = evaluate_risk(&input);

    assert_eq!(evaluation.outcome, RiskOutcome::Allow);
    assert!(evaluation.required_amr.is_empty());
}

#[test]
fn tenant_token_and_posture_signals_can_rate_limit_or_quarantine() {
    let rate_limited = evaluate_risk(&RiskInput {
        anonymous_network: true,
        destination_reputation: DestinationReputation::Unknown,
        device_trust: DeviceTrustState::Managed,
        ..RiskInput::default()
    });
    assert_eq!(rate_limited.outcome, RiskOutcome::RateLimit);
    assert_eq!(
        rate_limited.rate_limit_profile.as_deref(),
        Some("pep-standard")
    );

    let denied = evaluate_risk(&RiskInput {
        device_trust: DeviceTrustState::Managed,
        destination_reputation: DestinationReputation::KnownGood,
        device_posture: Some(DevicePostureSignal {
            managed: true,
            encrypted: true,
            edr: true,
            os_outdated: false,
            jailbreak_or_root: true,
        }),
        tenant_policy: Some(TenantPolicySignal {
            current_country: Some("ZZ".to_string()),
            allowed_countries: vec!["JP".to_string(), "US".to_string()],
            network_allowed: Some(false),
            working_hours_allowed: Some(false),
        }),
        ..RiskInput::default()
    });
    assert_eq!(denied.outcome, RiskOutcome::Deny);
    assert!(denied.labels.contains(&"country-not-allowed".to_string()));
    assert!(denied.labels.contains(&"network-not-allowed".to_string()));
    assert!(
        denied
            .labels
            .contains(&"posture-jailbreak-or-root".to_string())
    );
}
