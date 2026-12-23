use super::super::*;
/// Scoped store path for a file-repository fixture: dropping the returned

#[test]
fn assertion_audience_requires_edge_config_audience() {
    let edge = qid_core::config::PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: None,
        capabilities: Vec::new(),
        assertion: qid_core::config::ProxyAssertionConfig::default(),
        decision: qid_core::config::PepDecisionConfig::default(),
        auth: qid_core::config::PepRegistrationAuthConfig::default(),
    };
    let err = assertion_audience(&edge, &edge.name).unwrap_err();
    assert!(err.message().contains("must declare audience"));

    let edge = qid_core::config::PepRegistrationConfig {
        audience: Some("urn:qid:pep:qpx:corp/egress-main".to_string()),
        ..edge
    };
    assert_eq!(
        assertion_audience(&edge, &edge.name).unwrap(),
        "urn:qid:pep:qpx:corp/egress-main"
    );
}
