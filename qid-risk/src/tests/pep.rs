use super::*;

#[test]
fn pep_destination_signals_drive_edge_actions() {
    let inspect = evaluate_risk(&RiskInput {
        subject: Some("user-1".to_string()),
        device_trust: DeviceTrustState::Managed,
        destination_reputation: DestinationReputation::KnownGood,
        pep: Some(PepSignal {
            edge_name: Some("egress-main".to_string()),
            route: Some("forward.direct".to_string()),
            destination_category: Some("newly-registered-domain".to_string()),
            destination_reputation: Some(DestinationReputation::Suspicious),
            host: Some("download.example.test".to_string()),
            ..PepSignal::default()
        }),
        token: Some(TokenSignal {
            sender_constrained: true,
            acr: Some("phr".to_string()),
            amr: vec!["webauthn".to_string()],
            ..TokenSignal::default()
        }),
        ..RiskInput::default()
    });
    assert_eq!(inspect.outcome, RiskOutcome::ForceInspect);
    assert!(inspect.pep_force_inspect);
    assert_eq!(inspect.audit_level.as_deref(), Some("high"));
    assert!(
        inspect
            .labels
            .contains(&"pep-suspicious-destination".to_string())
    );

    let tunnel = evaluate_risk(&RiskInput {
        device_trust: DeviceTrustState::Managed,
        destination_reputation: DestinationReputation::KnownGood,
        pep: Some(PepSignal {
            destination_category: Some("privacy".to_string()),
            destination_reputation: Some(DestinationReputation::KnownGood),
            ..PepSignal::default()
        }),
        ..RiskInput::default()
    });
    assert_eq!(tunnel.outcome, RiskOutcome::ForceTunnel);
    assert!(tunnel.pep_force_tunnel);
}

#[test]
fn pep_signal_does_not_rescore_destination_reputation() {
    for (reputation, label) in [
        (DestinationReputation::Unknown, "pep-unknown-destination"),
        (
            DestinationReputation::Suspicious,
            "pep-suspicious-destination",
        ),
        (
            DestinationReputation::Malicious,
            "pep-malicious-destination",
        ),
    ] {
        let base = evaluate_risk(&RiskInput {
            device_trust: DeviceTrustState::Managed,
            destination_reputation: reputation.clone(),
            ..RiskInput::default()
        });
        let repeated = evaluate_risk(&RiskInput {
            device_trust: DeviceTrustState::Managed,
            destination_reputation: reputation.clone(),
            pep: Some(PepSignal {
                destination_reputation: Some(reputation.clone()),
                ..PepSignal::default()
            }),
            ..RiskInput::default()
        });
        assert_eq!(repeated.score, base.score, "{reputation:?}");
        assert!(
            repeated.labels.contains(&label.to_string()),
            "{reputation:?}"
        );
    }

    let base = evaluate_risk(&RiskInput {
        device_trust: DeviceTrustState::Managed,
        destination_reputation: DestinationReputation::Unknown,
        ..RiskInput::default()
    });
    let omitted = evaluate_risk(&RiskInput {
        device_trust: DeviceTrustState::Managed,
        destination_reputation: DestinationReputation::Unknown,
        pep: Some(PepSignal {
            edge_name: Some("egress-main".to_string()),
            ..PepSignal::default()
        }),
        ..RiskInput::default()
    });
    assert_eq!(omitted.score, base.score);
    assert!(
        !omitted
            .labels
            .contains(&"pep-unknown-destination".to_string())
    );
}

#[test]
fn risk_input_accepts_pep_signal() {
    let input: RiskInput = serde_json::from_value(serde_json::json!({
        "device_trust": "managed",
        "destination_reputation": "known_good",
        "pep": {
            "edge_name": "egress-main",
            "destination_category": "privacy",
            "destination_reputation": "known_good"
        }
    }))
    .expect("risk input with PEP signal");

    assert_eq!(
        input
            .pep
            .as_ref()
            .and_then(|signal| signal.edge_name.as_deref()),
        Some("egress-main")
    );
    assert_eq!(evaluate_risk(&input).outcome, RiskOutcome::ForceTunnel);
}
