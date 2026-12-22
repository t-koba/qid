use super::*;

fn pep_capability(effect: &str) -> PepCapabilityConfig {
    PepCapabilityConfig {
        effect: effect.to_string(),
    }
}
#[test]
fn ciam_profile_diagnostics_follow_shared_inbound_provider_requirement() {
    let mut config = qid_core::test_helpers::corp_config();
    config.profile = DeploymentProfile::Ciam;
    config.realms[0].protocols.federation.enabled = true;
    config.realms[0]
        .protocols
        .federation
        .inbound_providers
        .push(InboundProviderConfig {
            id: "social-google".to_string(),
            kind: "social".to_string(),
            issuer: "https://accounts.google.com".to_string(),
            authorization_response_iss_parameter_supported: false,
            enabled: true,
            domains: vec!["example.com".to_string()],
            social_provider: Some("google".to_string()),
            client_id: Some("google-client".to_string()),
            client_secret: Some("secret://google".to_string()),
            token_url: None,
            userinfo_url: None,
            jit_provisioning: true,
            account_linking: true,
            claim_mappings: Vec::new(),
            jwks_uri: None,
            jwks: None,
            saml_signing_certificates: Vec::new(),
            trusted_audiences: Vec::new(),
            kerberos_spnego: None,
        });
    let federation_status = |config: &QidConfig| {
        check_profile_obligations(config)
            .into_iter()
            .find(|check| check.name == "profile.ciam.federation.realm.corp")
            .expect("CIAM federation profile check")
            .status
    };
    assert_eq!(federation_status(&config), CheckStatus::Ok);

    config.realms[0].protocols.federation.inbound_providers[0].client_secret = None;
    assert_eq!(federation_status(&config), CheckStatus::Error);
}
#[test]
fn network_aaa_diagnostics_check_only_enabled_transports_and_optional_coa() {
    let mut config = qid_core::test_helpers::corp_config();
    config.profile = DeploymentProfile::NetworkAaa;
    let radsec_fields = [
        "radius_tls_bind",
        "radius_tls_certificate_path",
        "radius_tls_private_key_path",
        "radius_tls_client_ca_path",
        "radius_tls_client_fingerprints",
    ];
    for (udp, radsec) in [(false, false), (true, false), (false, true), (true, true)] {
        let aaa = &mut config.realms[0].protocols.network_aaa;
        aaa.radius = udp;
        aaa.radius_tls = radsec;
        let checks = check_profile_obligations(&config);
        let status = |field| {
            let name = format!("profile.network-aaa.{field}.realm.corp");
            checks
                .iter()
                .find(|check| check.name == name)
                .map(|check| &check.status)
        };
        assert_eq!(
            status("radius_authentication_transport"),
            Some(if udp || radsec {
                &CheckStatus::Ok
            } else {
                &CheckStatus::Error
            })
        );
        assert_eq!(
            status("radius_authentication_bind"),
            udp.then_some(&CheckStatus::Error)
        );
        for field in radsec_fields {
            assert_eq!(
                status(field),
                radsec.then_some(&CheckStatus::Error),
                "{field}"
            );
        }
    }
    config.realms[0].protocols.network_aaa.coa = false;
    config.realms[0].protocols.network_aaa.coa_bind = None;
    let checks = check_profile_obligations(&config);
    assert!(!checks.iter().any(|check| {
        check.name == "profile.network-aaa.coa_bind.realm.corp"
            || check.name == "profile.network-aaa.RADIUS CoA.realm.corp"
    }));

    config.realms[0].protocols.network_aaa.coa = true;
    let checks = check_profile_obligations(&config);
    assert!(checks.iter().any(|check| {
        check.name == "profile.network-aaa.coa_bind.realm.corp"
            && check.status == CheckStatus::Error
    }));
    config.realms[0].protocols.network_aaa.coa_bind = Some("127.0.0.1:3799".to_string());
    let checks = check_profile_obligations(&config);
    assert!(checks.iter().any(|check| {
        check.name == "profile.network-aaa.coa_bind.realm.corp" && check.status == CheckStatus::Ok
    }));
}
#[test]
fn edge_pep_profile_diagnostics_match_core_required_surface() {
    let dir = temp_config_dir("edge-pep-profile");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let mut config = qid_core::test_helpers::corp_config();
    config.profile = DeploymentProfile::EdgePep;
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("urn:qid:pep:qpx:corp/egress-main".to_string()),
        capabilities: vec![pep_capability("challenge")],
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    let plan_config = qid_core::test_helpers::corp_config();
    let plan = qid_core::plan::RuntimePlan::from_config(&plan_config).expect("runtime plan");

    let report = build_check_report(&config, &plan, &dir.join("qid.yaml"));

    assert_eq!(report.status, "error");
    assert!(report.checks.iter().any(|check| check.name
        == "profile.edge-pep.http_message_signatures"
        && check.status == CheckStatus::Error));
    assert!(report.checks.iter().any(|check| check.name
        == "profile.edge-pep.capability.realm.corp.egress-main.inject_headers"
        && check.status == CheckStatus::Error));
    assert!(report.checks.iter().any(|check| check.name
        == "profile.edge-pep.capability.realm.corp.egress-main.challenge"
        && check.status == CheckStatus::Ok));
    std::fs::remove_dir_all(&dir).ok();
}
#[test]
fn pep_registration_diagnostics_report_only_the_registrations_a_realm_serves() {
    let dir = temp_config_dir("pep-registration-served");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let mut config = qid_core::test_helpers::corp_config();
    config.realms[0].pep_registrations.enabled = false;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("urn:qid:pep:qpx:corp/egress-main".to_string()),
        capabilities: Vec::new(),
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    let plan = qid_core::plan::RuntimePlan::from_config(&config).expect("runtime plan");

    let report = build_check_report(&config, &plan, &dir.join("qid.yaml"));

    assert_eq!(report.summary.pep_registrations, 0);
    // The report names the registration as declared but not served, and
    // never as a healthy registration of the realm.
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.name == "pep_registration.corp"
                && check.status == CheckStatus::NotApplicable
                && check.message.contains("not served"))
    );
    assert!(
        !report
            .checks
            .iter()
            .any(|check| check.name == "pep_registration.corp.egress-main"
                && check.status == CheckStatus::Ok)
    );
    std::fs::remove_dir_all(&dir).ok();
}
#[test]
fn edge_pep_profile_diagnostics_ignore_disabled_registration_realms() {
    let dir = temp_config_dir("edge-pep-disabled-profile");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let mut config = qid_core::test_helpers::corp_config();
    config.profile = DeploymentProfile::EdgePep;
    config.server.http_message_signatures.enabled = true;
    config.realms[0].pep_registrations.enabled = false;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("urn:qid:pep:qpx:corp/egress-main".to_string()),
        capabilities: vec![pep_capability("challenge")],
        assertion: Default::default(),
        decision: Default::default(),
        auth: Default::default(),
    }];
    let plan_config = qid_core::test_helpers::corp_config();
    let plan = qid_core::plan::RuntimePlan::from_config(&plan_config).expect("runtime plan");

    let report = build_check_report(&config, &plan, &dir.join("qid.yaml"));

    assert!(
        report
            .checks
            .iter()
            .any(|check| check.name == "profile.edge-pep.registrations"
                && check.status == CheckStatus::Error)
    );
    std::fs::remove_dir_all(&dir).ok();
}
#[test]
fn vc_profile_diagnostics_include_fapi_prerequisites() {
    let dir = temp_config_dir("vc-profile");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let mut config = qid_core::test_helpers::corp_config();
    config.profile = DeploymentProfile::Vc;
    config.realms[0].protocols.vc.issuer_key_ref = Some("kms://qid/vc".to_string());
    let plan_config = qid_core::test_helpers::corp_config();
    let plan = qid_core::plan::RuntimePlan::from_config(&plan_config).expect("runtime plan");

    let report = build_check_report(&config, &plan, &dir.join("qid.yaml"));

    assert_eq!(report.status, "error");
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.name == "profile.vc.http_message_signatures"
                && check.status == CheckStatus::Error)
    );
    assert!(report.checks.iter().any(
        |check| check.name == "profile.vc.rar.realm.corp" && check.status == CheckStatus::Error
    ));
    assert!(report.checks.iter().any(|check| check.name
        == "profile.vc.sender_constrained_resource_servers.realm.corp"
        && check.status == CheckStatus::Error));
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.name == "profile.vc.issuer_key_ref.realm.corp"
                && check.status == CheckStatus::Ok)
    );
    std::fs::remove_dir_all(&dir).ok();
}
#[test]
fn high_assurance_profile_diagnostics_include_fapi_prerequisites() {
    let dir = temp_config_dir("high-assurance-profile");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let mut config = qid_core::test_helpers::corp_config();
    config.profile = DeploymentProfile::HighAssurance;
    config.crypto.keyrings[0].signer.r#type = "kms".to_string();
    config.admin.security.require_approval = true;
    config.admin.security.require_step_up = true;
    config.ops.backup.enabled = true;
    config.ops.backup.object_store_uri = Some("s3://qid-test-backups/ha".to_string());
    config.ops.backup.migration_version = Some("20250628000002".to_string());
    config.realms[0].authentication.passkeys.enabled = true;
    config.realms[0].authentication.passwordless_only = true;
    let plan_config = qid_core::test_helpers::corp_config();
    let plan = qid_core::plan::RuntimePlan::from_config(&plan_config).expect("runtime plan");

    let report = build_check_report(&config, &plan, &dir.join("qid.yaml"));

    assert_eq!(report.status, "error");
    assert!(report.checks.iter().any(|check| check.name
        == "profile.high-assurance.http_message_signatures"
        && check.status == CheckStatus::Error));
    assert!(report.checks.iter().any(|check| check.name
        == "profile.high-assurance.par.realm.corp"
        && check.status == CheckStatus::Error));
    assert!(
        report
            .checks
            .iter()
            .any(|check| check.name == "profile.high-assurance.keyrings"
                && check.status == CheckStatus::Ok)
    );
    assert!(report.checks.iter().any(|check| check.name
        == "profile.high-assurance.passwordless.realm.corp"
        && check.status == CheckStatus::Ok));
    std::fs::remove_dir_all(&dir).ok();
}
