use super::*;

#[test]
fn impossible_travel_is_derived_from_login_locations() {
    let input = RiskInput {
        realm_id: None,
        previous_login: Some(LoginSignal {
            epoch_seconds: 100,
            location: Some(location(35.6762, 139.6503)),
            ip: Some("192.0.2.1".to_string()),
            asn: Some(64500),
        }),
        current_login: Some(LoginSignal {
            epoch_seconds: 3700,
            location: Some(location(40.7128, -74.0060)),
            ip: Some("198.51.100.1".to_string()),
            asn: Some(64501),
        }),
        device_trust: DeviceTrustState::Managed,
        destination_reputation: DestinationReputation::KnownGood,
        phishing_resistant_mfa_satisfied: false,
        step_up_succeeded: false,
        subject: Some("user-1".to_string()),
        high_risk_asn: false,
        anonymous_network: false,
        new_device: false,
        impossible_travel: false,
        unmanaged_device: false,
        malicious_destination: false,
        ..RiskInput::default()
    };

    let evaluation = evaluate_risk(&input);

    assert_eq!(evaluation.outcome, RiskOutcome::StepUp);
    assert!(evaluation.labels.contains(&"impossible-travel".to_string()));
    assert_eq!(evaluation.required_acr.as_deref(), Some("phr"));
}
