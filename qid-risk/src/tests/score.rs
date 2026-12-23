use super::*;

#[test]
fn risk_score_is_clamped_at_100() {
    // Multiple high-risk signals should be capped at score=100.
    let input = RiskInput {
        device_trust: DeviceTrustState::Compromised,
        high_risk_asn: true,
        anonymous_network: true,
        destination_reputation: DestinationReputation::Malicious,
        malicious_destination: true,
        device_posture: Some(DevicePostureSignal {
            managed: false,
            encrypted: false,
            edr: false,
            os_outdated: true,
            jailbreak_or_root: true,
        }),
        ..RiskInput::default()
    };
    let evaluation = evaluate_risk(&input);
    assert_eq!(evaluation.score, 100);
    assert_eq!(evaluation.outcome, RiskOutcome::Deny);
}

#[test]
fn risk_score_can_be_zero() {
    // All safe signals should result in score=10 (the baseline).
    let input = RiskInput {
        device_trust: DeviceTrustState::Managed,
        destination_reputation: DestinationReputation::KnownGood,
        phishing_resistant_mfa_satisfied: true,
        token: Some(TokenSignal {
            sender_constrained: true,
            acr: Some("phr".to_string()),
            amr: vec!["webauthn".to_string()],
            ..TokenSignal::default()
        }),
        ..RiskInput::default()
    };
    let evaluation = evaluate_risk(&input);
    // Baseline 10 - 10 (sender-constrained) - 20 (phishing-resistant mfa) - 10
    // (strong-token-auth) = too low, but min via saturating_sub gives 0.
    assert!(evaluation.score <= 10);
    assert_eq!(evaluation.outcome, RiskOutcome::Allow);
}

#[test]
fn risk_saturating_sub_never_underflows() {
    // The baseline (10) with sender-constrained (-10) and phishing-resistant
    // mfa (-20) should result in 0, not underflow.
    let input = RiskInput {
        device_trust: DeviceTrustState::Managed,
        destination_reputation: DestinationReputation::KnownGood,
        phishing_resistant_mfa_satisfied: true,
        token: Some(TokenSignal {
            sender_constrained: true,
            acr: Some("phr".to_string()),
            amr: vec!["webauthn".to_string()],
            ..TokenSignal::default()
        }),
        ..RiskInput::default()
    };
    let evaluation = evaluate_risk(&input);
    assert_eq!(evaluation.score, 0);
}
