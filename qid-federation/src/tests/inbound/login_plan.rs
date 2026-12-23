use super::*;

#[test]
fn inbound_login_plan_normalizes_claims_and_uses_jit_or_account_linking() {
    let providers = inbound_providers();
    let external = ExternalIdentityClaims {
        issuer: "https://login.corp.example".to_string(),
        subject: "external-alice".to_string(),
        claims: BTreeMap::from([
            (
                "email".to_string(),
                serde_json::Value::String("alice@corp.example".to_string()),
            ),
            (
                "groups".to_string(),
                serde_json::json!(["engineering", "admins"]),
            ),
        ]),
    };

    let plan = plan_inbound_login(
        &providers,
        &HomeRealmDiscoveryRequest {
            domain: Some("corp.example".to_string()),
            ..Default::default()
        },
        &external,
        &[],
    )
    .unwrap();

    assert_eq!(plan.route.provider_id, "corp-oidc");
    assert!(plan.create_subject);
    assert_eq!(plan.linked_subject, None);
    assert_eq!(
        plan.normalized_claims["email"],
        serde_json::Value::String("alice@corp.example".to_string())
    );
    assert_eq!(plan.normalized_claims["provider_id"], "corp-oidc");
}

#[test]
fn inbound_login_plan_requires_existing_link_when_jit_is_disabled() {
    let providers = inbound_providers();
    let external = ExternalIdentityClaims {
        issuer: "https://idp.partner.example/metadata".to_string(),
        subject: "partner-bob".to_string(),
        claims: BTreeMap::from([(
            "NameID".to_string(),
            serde_json::Value::String("partner-bob".to_string()),
        )]),
    };
    let request = HomeRealmDiscoveryRequest {
        domain: Some("partner.example".to_string()),
        ..Default::default()
    };

    let err = plan_inbound_login(&providers, &request, &external, &[]).unwrap_err();
    assert_eq!(federation_error_code(&err), "jit_disabled");

    let plan = plan_inbound_login(
        &providers,
        &request,
        &external,
        &[BrokerAccountLink {
            provider_id: "partner-saml".to_string(),
            external_subject: "partner-bob".to_string(),
            local_subject: "user-bob".to_string(),
        }],
    )
    .unwrap();

    assert!(!plan.create_subject);
    assert_eq!(plan.linked_subject.as_deref(), Some("user-bob"));
    assert_eq!(plan.normalized_claims["name_id"], "partner-bob");
}

#[test]
fn inbound_login_plan_fails_closed_on_issuer_or_required_claim_mismatch() {
    let providers = inbound_providers();
    let request = HomeRealmDiscoveryRequest {
        domain: Some("corp.example".to_string()),
        ..Default::default()
    };
    let external = |issuer: &str| ExternalIdentityClaims {
        issuer: issuer.to_string(),
        subject: "external-alice".to_string(),
        claims: BTreeMap::new(),
    };
    for (issuer, expected) in [
        ("https://evil.example", "issuer_mismatch"),
        ("https://login.corp.example", "required_claim_missing"),
    ] {
        let err = plan_inbound_login(&providers, &request, &external(issuer), &[]).unwrap_err();
        assert_eq!(federation_error_code(&err), expected);
    }
}
