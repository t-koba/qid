use super::*;

#[test]
fn inbound_broker_rejects_unstable_social_aliases_and_keeps_case_insensitive_routes() {
    for alias in ["", " google", "google ", ".", "..", "%2e"] {
        let mut providers = inbound_providers();
        providers[2].social_provider = Some(alias.to_string());
        let err = route_inbound_provider(
            &providers,
            &HomeRealmDiscoveryRequest {
                idp_hint: Some("partner-saml".to_string()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(
            federation_error_code(&err),
            "invalid_social_provider",
            "alias {alias:?} must be rejected: {}",
            err.message()
        );
    }

    let mut providers = inbound_providers();
    providers[2].social_provider = None;
    let err = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            idp_hint: Some("partner-saml".to_string()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        federation_error_code(&err) == "invalid_social_provider"
            && err.message().contains("requires social_provider"),
        "missing alias must keep its own error: {}",
        err.message()
    );

    let mut providers = inbound_providers();
    providers[2].social_provider = Some("GoOgLe".to_string());
    let route = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            social_provider: Some("gOoGlE".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(route.provider_id, "google-social");
    assert_eq!(route.reason, "social_provider");
}

#[test]
fn inbound_broker_routes_by_signal_or_rejects_invalid_input() {
    use InboundProviderKind::{EntraId, Oidc, Saml, Social};

    fn idp_hint(hint: &str) -> HomeRealmDiscoveryRequest {
        HomeRealmDiscoveryRequest {
            idp_hint: Some(hint.to_string()),
            ..Default::default()
        }
    }
    fn social_hint(provider: &str) -> HomeRealmDiscoveryRequest {
        HomeRealmDiscoveryRequest {
            social_provider: Some(provider.to_string()),
            ..Default::default()
        }
    }
    fn login_hint(hint: &str) -> HomeRealmDiscoveryRequest {
        HomeRealmDiscoveryRequest {
            login_hint: Some(hint.to_string()),
            ..Default::default()
        }
    }

    type Providers = Vec<InboundIdentityProvider>;
    type Setup = fn(&mut Providers);
    fn unchanged(_: &mut Providers) {}
    fn duplicate_domain(providers: &mut Providers) {
        let base = providers[0].clone();
        providers.push(InboundIdentityProvider {
            id: "corp-entra".to_string(),
            kind: EntraId,
            issuer: "https://login.microsoftonline.com/corp/v2.0".to_string(),
            domains: vec!["corp.example".to_string()],
            ..base
        });
    }
    fn second_social(providers: &mut Providers) {
        let mut second = providers[2].clone();
        second.id = "google-social-2".to_string();
        second.social_provider = Some("GOOGLE".to_string());
        providers.push(second);
    }
    fn unstable_id(providers: &mut Providers) {
        providers[0].id = "%2E%2e".to_string();
    }

    type Expected = Result<(&'static str, InboundProviderKind, &'static str), &'static str>;
    #[rustfmt::skip]
    let cases: [(Setup, HomeRealmDiscoveryRequest, Expected); 10] = [
        // idp hint selects the exact provider
        (unchanged, idp_hint("partner-saml"), Ok(("partner-saml", Saml, "idp_hint"))),
        // idp hint keeps exact selection beside a case-insensitive social alias
        (second_social, idp_hint("google-social-2"), Ok(("google-social-2", Social, "idp_hint"))),
        // idp hint is byte-exact: surrounding whitespace is not trimmed
        (unchanged, idp_hint(" partner-saml"), Err("unknown_idp_hint")),
        (unchanged, idp_hint("partner-saml "), Err("unknown_idp_hint")),
        // social hints match case-insensitively and must be unique
        (unchanged, social_hint("Google"), Ok(("google-social", Social, "social_provider"))),
        (unchanged, social_hint("github"), Err("unknown_social_provider")),
        (second_social, social_hint("Google"), Err("ambiguous_social_provider")),
        // login hints route by domain, which must be unambiguous
        (unchanged, login_hint("alice@corp.example"), Ok(("corp-oidc", Oidc, "domain_discovery"))),
        (duplicate_domain, login_hint("alice@corp.example"), Err("duplicate_domain")),
        // provider ids must be canonical and callback-safe
        (unstable_id, idp_hint("partner-saml"), Err("invalid_provider")),
    ];

    for (index, (setup, request, expected)) in cases.into_iter().enumerate() {
        let mut providers = inbound_providers();
        setup(&mut providers);
        let actual = route_inbound_provider(&providers, &request)
            .map(|route| (route.provider_id, route.provider_kind, route.reason))
            .map_err(|error| federation_error_code(&error).to_string());
        let expected = expected
            .map(|(id, kind, reason)| (id.to_string(), kind, reason.to_string()))
            .map_err(str::to_string);
        assert_eq!(actual, expected, "case {index}");
    }
}
