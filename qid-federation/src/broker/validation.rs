use qid_core::error::QidError;
use std::collections::{HashMap, HashSet};

use super::error::broker_error;
use super::routing::normalized_domain;
use super::types::{InboundIdentityProvider, InboundProviderKind};

pub(super) fn validate_inbound_providers(
    providers: &[InboundIdentityProvider],
) -> Result<(), QidError> {
    let mut ids = HashSet::new();
    let mut domains: HashMap<String, String> = HashMap::new();
    for provider in providers {
        if provider.id.trim().is_empty() {
            return Err(broker_error(
                "invalid_provider",
                "Provider id must not be empty",
            ));
        }
        if !qid_core::config::is_stable_provider_id(&provider.id) {
            return Err(broker_error(
                "invalid_provider",
                "Provider id must be canonical and callback-safe",
            ));
        }
        if !ids.insert(provider.id.as_str()) {
            return Err(broker_error(
                "duplicate_provider",
                "Provider id must be unique",
            ));
        }
        if provider.enabled && provider.issuer.trim().is_empty() {
            return Err(broker_error(
                "invalid_provider",
                "Enabled provider issuer must not be empty",
            ));
        }
        if provider.enabled && provider.kind == InboundProviderKind::Social {
            let Some(alias) = provider.social_provider.as_deref() else {
                return Err(broker_error(
                    "invalid_social_provider",
                    "Social provider routing requires social_provider",
                ));
            };
            if !qid_core::config::is_stable_provider_id(alias) {
                return Err(broker_error(
                    "invalid_social_provider",
                    "Social provider alias must be exact and callback-safe",
                ));
            }
        }
        if !provider.trusted_audiences.is_empty()
            && !matches!(
                &provider.kind,
                InboundProviderKind::Oidc
                    | InboundProviderKind::EntraId
                    | InboundProviderKind::GoogleWorkspace
                    | InboundProviderKind::Okta
                    | InboundProviderKind::Social
            )
        {
            return Err(broker_error(
                "unsupported_trusted_audiences",
                "Provider trusted_audiences is supported only for OIDC ID-token providers",
            ));
        }
        {
            let mut seen = HashSet::new();
            for audience in &provider.trusted_audiences {
                if audience.trim().is_empty() {
                    return Err(broker_error(
                        "invalid_trusted_audience",
                        "Provider trusted_audiences must not contain empty entries",
                    ));
                }
                if !seen.insert(audience) {
                    return Err(broker_error(
                        "duplicate_trusted_audience",
                        "Provider trusted_audiences must not contain duplicates",
                    ));
                }
            }
        }
        for domain in &provider.domains {
            let Some(normalized) = normalized_domain(domain) else {
                return Err(broker_error("invalid_domain", "Provider domain is invalid"));
            };
            if provider.enabled
                && let Some(existing) = domains.insert(normalized.clone(), provider.id.clone())
            {
                return Err(broker_error(
                    "duplicate_domain",
                    &format!(
                        "Domain {normalized} is configured for both {existing} and {}",
                        provider.id
                    ),
                ));
            }
        }
    }
    Ok(())
}
