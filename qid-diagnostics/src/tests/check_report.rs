use super::*;

#[test]
fn check_report_covers_policy_pep_metrics_and_keyrings() {
    let dir = temp_config_dir("ok");
    std::fs::create_dir_all(dir.join("policies")).expect("temp dir");
    std::fs::write(
        dir.join("policies/authenticated-read.json"),
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "allow-authenticated-read",
                "type": "allow",
                "action": "read",
                "resource_host": "*"
            }]
        })
        .to_string(),
    )
    .expect("policy file");
    let mut config = qid_core::test_helpers::corp_config();
    config.realms[0].policy.bundles = vec![PolicyBundleConfig {
        name: "authenticated-read".to_string(),
        source: "file://./policies/authenticated-read.json".to_string(),
        mode: "enforce".to_string(),
    }];
    config.realms[0].clients = vec![StaticClientConfig {
        client_id: "web".to_string(),
        id: Some("client-web".to_string()),
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".to_string(),
        client_secret: None,
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
    }];
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("urn:qid:pep:qpx:corp/egress-main".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    config.crypto.keyrings.push(KeyringConfig {
        name: "corp-pep-assertion".to_string(),
        realm_id: Some("corp".to_string()),
        purposes: vec!["pep_assertion".to_string()],
        signer: SignerConfig::default(),
        rotation: RotationConfig::default(),
    });
    config.realms[0].authentication.mfa.totp.enabled = true;
    config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://corp/payments".to_string(),
        resources: vec!["https://api.example.com/payments".to_string()],
        scopes: vec!["payments".to_string()],
        introspection_client_ids: vec!["payments-gateway".to_string()],
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: true,
        high_risk: true,
    }];
    let plan = qid_core::plan::RuntimePlan::from_config(&config).expect("runtime plan");

    let report = build_check_report(&config, &plan, &dir.join("qid.yaml"));

    assert_eq!(report.status, "ok");
    assert_eq!(report.summary.realms, 1);
    assert_eq!(report.summary.pep_registrations, 1);
    assert_eq!(report.summary.pep_registrations_count, 1);
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.name == "profile.oidc" && check.status == CheckStatus::Ok)
    );
    assert!(report.checks.iter().any(|check| check.name
        == "policy_bundle.corp.authenticated-read"
        && check.status == CheckStatus::Ok));
    assert!(report.checks.iter().any(|check| {
        check.name == "pep_registration.corp.egress-main" && check.status == CheckStatus::Ok
    }));
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.name == "keyring.corp-main" && check.status == CheckStatus::Ok)
    );
    assert!(report.checks.iter().any(|check| {
        check.name == "keyring.corp.pep_assertion" && check.status == CheckStatus::Ok
    }));
    assert!(report.checks.iter().any(|check| check.name
        == "resource_server.corp.api://corp/payments"
        && check.status == CheckStatus::Ok));
    std::fs::remove_dir_all(&dir).ok();
}
#[test]
fn check_report_warns_for_resource_server_policy_gaps() {
    let dir = temp_config_dir("resource-server-warning");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let mut config = qid_core::test_helpers::corp_config();
    config.realms[0].authentication.mfa.totp.enabled = true;
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://open".to_string(),
            resources: vec!["https://api.example.com/open".to_string()],
            scopes: Vec::new(),
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://payments".to_string(),
            resources: vec!["https://api.example.com/payments".to_string()],
            scopes: vec!["payments".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: true,
        },
    ];
    let plan = qid_core::plan::RuntimePlan::from_config(&config).expect("runtime plan");

    let report = build_check_report(&config, &plan, &dir.join("qid.yaml"));

    assert_eq!(report.status, "warning");
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.name == "resource_server.corp.api://open"
                && check.status == CheckStatus::Warning)
    );
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.name == "resource_server.corp.api://payments"
                && check.status == CheckStatus::Warning)
    );
    std::fs::remove_dir_all(&dir).ok();
}
#[test]
fn check_report_errors_when_pep_realm_lacks_dedicated_assertion_keyring() {
    let dir = temp_config_dir("missing-pep-keyring");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let mut config = qid_core::test_helpers::corp_config();
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("urn:qid:pep:qpx:corp/egress-main".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    config.crypto.keyrings[0].purposes =
        vec!["oidc_token".to_string(), "pep_assertion".to_string()];
    let plan = qid_core::plan::RuntimePlan::from_config(&config).expect("runtime plan");

    let report = build_check_report(&config, &plan, &dir.join("qid.yaml"));

    assert_eq!(report.status, "error");
    assert!(report.checks.iter().any(|check| {
        check.name == "keyring.corp.pep_assertion"
            && check.status == CheckStatus::Error
            && check.message.contains("must be dedicated")
    }));
    std::fs::remove_dir_all(&dir).ok();
}
#[test]
fn check_report_warns_for_misaligned_issuer_and_missing_policy_source() {
    let dir = temp_config_dir("warn");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let mut config = qid_core::test_helpers::corp_config();
    config.realms[0].issuer = "https://issuer.other.example/realms/corp".to_string();
    config.realms[0].policy.bundles = vec![PolicyBundleConfig {
        name: "missing".to_string(),
        source: "file://./policies/missing.json".to_string(),
        mode: "enforce".to_string(),
    }];
    let plan = qid_core::plan::RuntimePlan::from_config(&config).expect("runtime plan");

    let report = build_check_report(&config, &plan, &dir.join("qid.yaml"));

    assert_eq!(report.status, "warning");
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.name == "issuer.corp" && check.status == CheckStatus::Warning)
    );
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.name == "policy_bundle.corp.missing"
                && check.status == CheckStatus::Warning)
    );
    std::fs::remove_dir_all(&dir).ok();
}
#[test]
fn high_risk_mfa_requires_an_enabled_factor() {
    fn high_risk_config() -> QidConfig {
        let mut config = qid_core::test_helpers::corp_config();
        config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
            audience: "api://corp/payments".to_string(),
            resources: vec!["https://api.example.com/payments".to_string()],
            scopes: vec!["payments".to_string()],
            introspection_client_ids: Vec::new(),
            token_exchange_requester_client_ids: Vec::new(),
            require_sender_constraint: false,
            high_risk: true,
        }];
        config
    }
    fn weak_mfa_status(config: &QidConfig) -> (CheckStatus, String) {
        let check = check_weak_flows(config)
            .into_iter()
            .find(|check| check.name == "weak_mfa.corp")
            .expect("weak_mfa.corp check");
        (check.status, check.message)
    }

    // With every factor disabled the realm has no strong MFA.
    let config = high_risk_config();
    assert!(!config.realms[0].authentication.mfa.totp.enabled);
    assert!(!config.realms[0].authentication.passkeys.enabled);
    let (status, message) = weak_mfa_status(&config);
    assert_eq!(status, CheckStatus::Error);
    assert!(message.contains("no MFA"), "unexpected message: {message}");
    assert!(message.contains("TOTP"), "unexpected message: {message}");
    assert!(
        message.contains("passkeys"),
        "unexpected message: {message}"
    );

    // Each factor the product can perform satisfies the diagnostic, and the
    // check names the factors the realm can actually use.
    let mut config = high_risk_config();
    config.realms[0].authentication.mfa.totp.enabled = true;
    let (status, message) = weak_mfa_status(&config);
    assert_eq!(status, CheckStatus::Ok);
    assert!(message.contains("TOTP"), "unexpected message: {message}");

    let mut config = high_risk_config();
    config.realms[0].authentication.passkeys.enabled = true;
    let (status, message) = weak_mfa_status(&config);
    assert_eq!(status, CheckStatus::Ok);
    assert!(
        message.contains("passkeys"),
        "unexpected message: {message}"
    );
}
