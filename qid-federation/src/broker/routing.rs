use qid_core::error::QidError;

use super::claims::normalize_enterprise_claims;
use super::error::broker_error;
use super::types::{
    BrokerAccountLink, BrokerLoginPlan, BrokerRouteDecision, ExternalIdentityClaims,
    HomeRealmDiscoveryRequest, InboundIdentityProvider, InboundProviderKind,
};
use super::validation::validate_inbound_providers;

pub fn route_inbound_provider(
    providers: &[InboundIdentityProvider],
    request: &HomeRealmDiscoveryRequest,
) -> Result<BrokerRouteDecision, QidError> {
    validate_inbound_providers(providers)?;
    if let Some(idp_hint) = request.idp_hint.as_deref() {
        let provider = providers
            .iter()
            .find(|provider| provider.enabled && provider.id == idp_hint)
            .ok_or_else(|| {
                broker_error(
                    "unknown_idp_hint",
                    "IdP hint does not match an enabled provider",
                )
            })?;
        return Ok(route_decision(provider, "idp_hint"));
    }

    if let Some(social_provider) = normalized_optional(&request.social_provider) {
        let mut matches = providers.iter().filter(|provider| {
            provider.enabled
                && provider.kind == InboundProviderKind::Social
                && provider
                    .social_provider
                    .as_deref()
                    .is_some_and(|value| value.eq_ignore_ascii_case(&social_provider))
        });
        let Some(provider) = matches.next() else {
            return Err(broker_error(
                "unknown_social_provider",
                "Social provider is not configured",
            ));
        };
        if matches.next().is_some() {
            return Err(broker_error(
                "ambiguous_social_provider",
                "Social provider hint matches more than one enabled provider",
            ));
        }
        return Ok(route_decision(provider, "social_provider"));
    }

    let domain = request
        .domain
        .as_deref()
        .and_then(normalized_domain)
        .or_else(|| {
            request
                .login_hint
                .as_deref()
                .and_then(domain_from_login_hint)
        })
        .ok_or_else(|| broker_error("home_realm_not_found", "No routing signal was provided"))?;

    let matches = providers
        .iter()
        .filter(|provider| provider.enabled)
        .filter(|provider| {
            provider
                .domains
                .iter()
                .any(|candidate| domain_matches(candidate, &domain))
        })
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [provider] => Ok(route_decision(provider, "domain_discovery")),
        [] => Err(broker_error(
            "home_realm_not_found",
            "No enabled provider matches the requested domain",
        )),
        _ => Err(broker_error(
            "ambiguous_home_realm",
            "Multiple enabled providers match the requested domain",
        )),
    }
}
pub fn plan_inbound_login(
    providers: &[InboundIdentityProvider],
    request: &HomeRealmDiscoveryRequest,
    external: &ExternalIdentityClaims,
    links: &[BrokerAccountLink],
) -> Result<BrokerLoginPlan, QidError> {
    let route = route_inbound_provider(providers, request)?;
    let provider = providers
        .iter()
        .find(|provider| provider.id == route.provider_id)
        .ok_or_else(|| broker_error("provider_not_found", "Selected provider is missing"))?;
    if provider.issuer != external.issuer {
        return Err(broker_error(
            "issuer_mismatch",
            "External identity issuer does not match selected provider",
        ));
    }

    let normalized_claims = normalize_enterprise_claims(provider, external)?;
    let linked_subject = links
        .iter()
        .find(|link| link.provider_id == provider.id && link.external_subject == external.subject)
        .map(|link| link.local_subject.clone());
    if linked_subject.is_none() && !provider.jit_provisioning {
        return Err(broker_error(
            "jit_disabled",
            "Provider requires an existing account link",
        ));
    }
    if linked_subject.is_some() && !provider.account_linking {
        return Err(broker_error(
            "account_linking_disabled",
            "Provider does not permit account linking",
        ));
    }

    Ok(BrokerLoginPlan {
        route,
        normalized_claims,
        create_subject: linked_subject.is_none(),
        linked_subject,
    })
}
fn route_decision(provider: &InboundIdentityProvider, reason: &str) -> BrokerRouteDecision {
    BrokerRouteDecision {
        provider_id: provider.id.clone(),
        provider_kind: provider.kind.clone(),
        reason: reason.to_string(),
        jit_provisioning: provider.jit_provisioning,
        account_linking: provider.account_linking,
    }
}
fn domain_matches(candidate: &str, domain: &str) -> bool {
    normalized_domain(candidate)
        .as_deref()
        .is_some_and(|candidate| candidate == domain)
}
fn domain_from_login_hint(login_hint: &str) -> Option<String> {
    let (_, domain) = login_hint.rsplit_once('@')?;
    normalized_domain(domain)
}
pub(super) fn normalized_domain(value: &str) -> Option<String> {
    let normalized = value.trim().trim_start_matches('@').to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.contains('/')
        || normalized.contains(':')
        || !normalized.contains('.')
    {
        return None;
    }
    Some(normalized)
}
fn normalized_optional(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}
