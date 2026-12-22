use super::super::*;

/// Canonical set of inbound federation provider `kind` strings accepted at
/// configuration load. An unrecognized kind is a configuration error rather
/// than a silently dropped provider. Keep in sync with
/// `qid_federation::InboundProviderKind::from_kind_str`; a cross-crate test
/// guards that agreement.
pub fn is_known_inbound_provider_kind(kind: &str) -> bool {
    matches!(
        kind,
        "oidc"
            | "saml"
            | "entra_id"
            | "entra"
            | "azure_ad"
            | "google_workspace"
            | "google"
            | "okta"
            | "ldap_ad_bind"
            | "ldap"
            | "social"
            | "kerberos_spnego"
            | "kerberos"
    )
}

/// Inbound provider kinds that complete a front-channel authorization code
/// flow and therefore rely on the configured issuer for RFC 9207 binding.
/// Aliases accepted by configuration load are included because they map to the
/// same broker behavior as their canonical spellings.
pub fn is_front_channel_inbound_provider_kind(kind: &str) -> bool {
    [
        "oidc",
        "entra_id",
        "entra",
        "azure_ad",
        "google_workspace",
        "google",
        "okta",
        "social",
    ]
    .iter()
    .any(|candidate| kind.eq_ignore_ascii_case(candidate))
}

/// An issuer identifier is an HTTPS URL used as an exact value for RFC 9207
/// binding and RFC 8414 metadata. Reject syntax that cannot represent one such
/// identifier at config load, including credentials, query and fragment parts.
fn validate_inbound_provider_issuer_syntax(
    realm_id: &str,
    providers: &[InboundProviderConfig],
) -> QidResult<()> {
    for provider in providers.iter().filter(|provider| {
        provider.enabled && is_front_channel_inbound_provider_kind(&provider.kind)
    }) {
        if !is_exact_secure_https_issuer(&provider.issuer) {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} inbound provider {} issuer must be an exact ASCII HTTPS URL with a host, well-formed percent escapes, and no dot-path segments, whitespace, control characters, credentials, query, or fragment",
                    provider.id
                ),
            });
        }
    }
    Ok(())
}

/// RFC 9207 §4 requires one issuer identifier to designate one authorization
/// server. Multiple client registrations at that server are valid; different
/// upstream endpoints configured for the same issuer are not.
pub(crate) fn validate_inbound_provider_issuer_uniqueness(
    realm_id: &str,
    providers: &[InboundProviderConfig],
) -> QidResult<()> {
    type UpstreamEndpoints<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>);
    let mut by_issuer: std::collections::HashMap<
        &str,
        (&InboundProviderConfig, UpstreamEndpoints<'_>),
    > = std::collections::HashMap::new();
    for provider in providers.iter().filter(|provider| {
        provider.enabled && is_front_channel_inbound_provider_kind(&provider.kind)
    }) {
        let endpoints: UpstreamEndpoints<'_> = (
            provider.token_url.as_deref(),
            provider.userinfo_url.as_deref(),
            provider.jwks_uri.as_deref(),
        );
        if let Some((first, first_endpoints)) = by_issuer.get(provider.issuer.as_str())
            && *first_endpoints != endpoints
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} inbound providers {} and {} share issuer {} but configure different upstream endpoints",
                    first.id, provider.id, provider.issuer
                ),
            });
        }
        by_issuer
            .entry(&provider.issuer)
            .or_insert((provider, endpoints));
    }
    Ok(())
}

impl RealmConfig {
    /// Whether this realm has an inbound provider meeting the CIAM profile requirements.
    pub fn has_ciam_compatible_inbound_provider(&self) -> bool {
        self.protocols
            .federation
            .inbound_providers
            .iter()
            .any(|provider| {
                provider.enabled
                    && matches!(provider.kind.as_str(), "oidc" | "social")
                    && provider
                        .client_id
                        .as_deref()
                        .is_some_and(|value| !value.is_empty())
                    && provider
                        .client_secret
                        .as_deref()
                        .is_some_and(|value| !value.is_empty())
                    && !provider.domains.is_empty()
                    && provider.account_linking
                    && provider.jit_provisioning
                    && (provider.kind == "oidc" || provider.social_provider.is_some())
            })
    }

    pub(super) fn validate_inbound_providers(&self) -> QidResult<()> {
        for provider in &self.protocols.federation.inbound_providers {
            if !is_stable_provider_id(&provider.id) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} inbound provider {} has an unstable id; canonical provider ids must be exact and callback-safe",
                        self.id, provider.id
                    ),
                });
            }
            if !is_known_inbound_provider_kind(&provider.kind) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} inbound provider {} has unknown kind '{}'",
                        self.id, provider.id, provider.kind
                    ),
                });
            }
            if provider.enabled
                && provider.kind == "social"
                && provider
                    .social_provider
                    .as_deref()
                    .is_some_and(|alias| !is_stable_provider_id(alias))
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} inbound provider {} social_provider alias must be exact and callback-safe",
                        self.id, provider.id
                    ),
                });
            }
            if provider.enabled
                && provider.kind.eq_ignore_ascii_case("saml")
                && provider.saml_signing_certificates.is_empty()
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} inbound SAML provider {} must include saml_signing_certificates",
                        self.id, provider.id
                    ),
                });
            }
            if provider.enabled
                && (provider.kind.eq_ignore_ascii_case("kerberos_spnego")
                    || provider.kind.eq_ignore_ascii_case("kerberos"))
            {
                let Some(kerberos) = &provider.kerberos_spnego else {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} inbound Kerberos provider {} requires kerberos_spnego configuration",
                            self.id, provider.id
                        ),
                    });
                };
                if kerberos.realm.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} inbound Kerberos provider {} requires a non-empty realm",
                            self.id, provider.id
                        ),
                    });
                }
                if kerberos.service_principal.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} inbound Kerberos provider {} requires a non-empty service principal",
                            self.id, provider.id
                        ),
                    });
                }
                if kerberos.keytab_path.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} inbound Kerberos provider {} requires a non-empty keytab_path",
                            self.id, provider.id
                        ),
                    });
                }
                for (field, limit) in [
                    ("keytab_max_bytes", kerberos.keytab_max_bytes),
                    (
                        "negotiate_token_max_bytes",
                        kerberos.negotiate_token_max_bytes,
                    ),
                ] {
                    if limit == 0 {
                        return Err(QidError::Config {
                            message: format!(
                                "realm {} inbound Kerberos provider {} {field} must be positive",
                                self.id, provider.id
                            ),
                        });
                    }
                }
            }
            if provider.kind.eq_ignore_ascii_case("saml") {
                for certificate in &provider.saml_signing_certificates {
                    if certificate.trim().is_empty() {
                        return Err(QidError::Config {
                            message: format!(
                                "realm {} inbound SAML provider {} has an empty signing certificate",
                                self.id, provider.id
                            ),
                        });
                    }
                }
            }
            if !provider.trusted_audiences.is_empty()
                && !matches!(
                    provider.kind.as_str(),
                    "oidc"
                        | "social"
                        | "entra_id"
                        | "entra"
                        | "azure_ad"
                        | "google_workspace"
                        | "google"
                        | "okta"
                )
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} inbound provider {} supports trusted_audiences only for OIDC ID-token providers",
                        self.id, provider.id
                    ),
                });
            }
            {
                let mut seen = std::collections::HashSet::new();
                for audience in &provider.trusted_audiences {
                    if audience.trim().is_empty() {
                        return Err(QidError::Config {
                            message: format!(
                                "realm {} inbound provider {} has an empty trusted_audiences entry",
                                self.id, provider.id
                            ),
                        });
                    }
                    if !seen.insert(audience) {
                        return Err(QidError::Config {
                            message: format!(
                                "realm {} inbound provider {} has duplicate trusted_audiences entry {audience}",
                                self.id, provider.id
                            ),
                        });
                    }
                }
            }
        }
        validate_inbound_provider_issuer_syntax(
            &self.id,
            &self.protocols.federation.inbound_providers,
        )?;
        validate_inbound_provider_issuer_uniqueness(
            &self.id,
            &self.protocols.federation.inbound_providers,
        )?;
        Ok(())
    }
}
