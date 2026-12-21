use super::*;
use axum::http::header;

fn location(latitude: f64, longitude: f64) -> GeoPoint {
    GeoPoint {
        latitude,
        longitude,
    }
}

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

#[test]
fn risk_events_are_scoped_to_the_requested_realm() {
    let suffix = ulid::Ulid::new().to_string();
    let realm = format!("realm-{suffix}");
    let other_realm = format!("other-realm-{suffix}");
    let mine = format!("mine-{suffix}");
    let other = format!("other-{suffix}");
    record_risk_event(RiskEventRecord {
        realm_id: realm.clone(),
        eval_id: mine.clone(),
        score: 20,
        labels: vec!["mine".to_string()],
        outcome: RiskOutcome::Allow,
        subject: Some("my-subject".to_string()),
        created_at: 2,
    });
    record_risk_event(RiskEventRecord {
        realm_id: other_realm.clone(),
        eval_id: other.clone(),
        score: 75,
        labels: vec!["other".to_string()],
        outcome: RiskOutcome::StepUp,
        subject: Some("other-subject".to_string()),
        created_at: 1,
    });

    let mine_events = risk_events(&realm);
    assert!(mine_events.iter().any(|event| event.eval_id == mine));
    assert!(!mine_events.iter().any(|event| event.eval_id == other));

    let other_events = risk_events(&other_realm);
    assert!(other_events.iter().any(|event| event.eval_id == other));
    assert!(!other_events.iter().any(|event| event.eval_id == mine));
}

fn risk_adapter_config() -> qid_core::config::QidConfig {
    serde_json::from_value(serde_json::json!({
        "server": {"listen": "127.0.0.1:1", "public_base_url": "https://proxy.example.com"},
        "realms": [{
            "id": "test",
            "issuer": "https://proxy.example.com/realm-test",
            "pep_registrations": {
                "enabled": true,
                "registrations": [{
                    "name": "egress-main",
                    "audience": "urn:qid:pep:test/egress-main",
                    "capabilities": [{"effect": "local_response"}],
                    "decision": {"fail_policy": "deny"}
                }]
            }
        }]
    }))
    .expect("test config must deserialize")
}

fn bearer_headers(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}")
            .parse()
            .expect("authorization header"),
    );
    headers
}

fn sign_risk_adapter_token(
    state: &qid_core::state::SharedState<qid_storage::FileRepository>,
    extra: std::collections::HashMap<String, serde_json::Value>,
) -> String {
    let now = qid_core::util::now_seconds();
    state
        .signer
        .sign(&qid_core::jwt::JwtClaims {
            iss: Some("https://proxy.example.com".to_string()),
            sub: Some("egress-main".to_string()),
            aud: Some(qid_core::jwt::Audience::single(
                "urn:qid:pep:test/egress-main".to_string(),
            )),
            exp: Some((now + 60) as usize),
            nbf: Some((now - 5) as usize),
            iat: Some(now as usize),
            jti: Some(format!("risk-adapter-{}", ulid::Ulid::new())),
            extra,
        })
        .expect("adapter token")
}

#[tokio::test]
async fn duplicate_authorization_fields_fail_closed() {
    let dir = tempfile::tempdir().expect("temp dir");
    let repo = qid_storage::FileRepository::new(
        dir.path().join("store.json").to_str().expect("temp path"),
    )
    .await
    .expect("file repository");
    repo.migrate().await.expect("file repository migration");
    let signer = std::sync::Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-duplicate-authorization",
    ));
    let state = qid_core::state::SharedState::new(
        risk_adapter_config(),
        std::sync::Arc::new(repo),
        signer,
        serde_json::json!({}),
    )
    .expect("shared state");

    let token = sign_risk_adapter_token(&state, std::collections::HashMap::new());
    let mut headers = bearer_headers(&token);
    headers.append(
        header::AUTHORIZATION,
        format!("Bearer {token}")
            .parse()
            .expect("duplicate authorization header"),
    );
    let err = authenticate_risk_adapter(&headers, &state)
        .expect_err("duplicate authorization fields must be rejected");
    assert!(
        err.message()
            .contains("multiple authorization headers are not allowed"),
        "{err:?}"
    );
}

#[tokio::test]
async fn risk_adapter_tokens_are_realm_scoped_and_unambiguous() {
    let mut config = risk_adapter_config();
    let mut other_realm = config.realms[0].clone();
    other_realm.id = "other".to_string();
    other_realm.issuer = "https://proxy.example.com/realm-other".to_string();
    config.realms.insert(0, other_realm);

    let dir = tempfile::tempdir().expect("temp dir");
    let repo = qid_storage::FileRepository::new(
        dir.path().join("store.json").to_str().expect("temp path"),
    )
    .await
    .expect("file repository");
    repo.migrate().await.expect("file repository migration");
    let signer = std::sync::Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-risk-adapter-realms",
    ));
    let state = qid_core::state::SharedState::new(
        config,
        std::sync::Arc::new(repo),
        signer,
        serde_json::json!({}),
    )
    .expect("shared state");

    let test_token = sign_risk_adapter_token(
        &state,
        std::collections::HashMap::from([("realm_id".to_string(), serde_json::json!("test"))]),
    );
    let auth = authenticate_risk_adapter(&bearer_headers(&test_token), &state)
        .expect("realm-bound token authenticates its realm");
    assert_eq!(auth.realm_id, "test");

    let other_token = sign_risk_adapter_token(
        &state,
        std::collections::HashMap::from([("realm_id".to_string(), serde_json::json!("other"))]),
    );
    let auth = authenticate_risk_adapter(&bearer_headers(&other_token), &state)
        .expect("realm-bound token authenticates the other realm");
    assert_eq!(auth.realm_id, "other");

    let unqualified = sign_risk_adapter_token(&state, std::collections::HashMap::new());
    let err = authenticate_risk_adapter(&bearer_headers(&unqualified), &state)
        .expect_err("ambiguous cross-realm adapter match must fail closed");
    assert!(err.message().contains("ambiguous across realms"), "{err:?}");
}

#[tokio::test]
async fn sender_constrained_tokens_are_not_risk_adapter_credentials() {
    let dir = tempfile::tempdir().expect("temp dir");
    let repo = qid_storage::FileRepository::new(
        dir.path().join("store.json").to_str().expect("temp path"),
    )
    .await
    .expect("file repository");
    repo.migrate().await.expect("file repository migration");
    let signer = std::sync::Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-risk-adapter-cnf",
    ));
    let state = qid_core::state::SharedState::new(
        risk_adapter_config(),
        std::sync::Arc::new(repo),
        signer,
        serde_json::json!({}),
    )
    .expect("shared state");

    let headers = bearer_headers(&sign_risk_adapter_token(
        &state,
        std::collections::HashMap::new(),
    ));
    assert!(
        authenticate_risk_adapter(&headers, &state).is_ok(),
        "unbound token authenticates risk evaluation"
    );

    for cnf in [
        serde_json::json!({"jkt": "thumbprint"}),
        serde_json::json!({"x5t#S256": "thumbprint"}),
    ] {
        let headers = bearer_headers(&sign_risk_adapter_token(
            &state,
            std::collections::HashMap::from([("cnf".to_string(), cnf)]),
        ));
        let err = authenticate_risk_adapter(&headers, &state)
            .expect_err("sender-constrained token must not authenticate risk evaluation");
        assert!(
            err.message()
                .contains("invalid risk evaluation adapter token"),
            "{err:?}"
        );
    }
}
