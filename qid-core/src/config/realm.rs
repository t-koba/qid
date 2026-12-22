//! Realm configuration and its validation.

use super::*;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RealmConfig {
    #[serde(default)]
    pub client_callback_destinations: ClientCallbackDestinationsConfig,
    pub id: String,
    pub issuer: String,
    /// Secret that keys pairwise subjects. Absent means this realm cannot
    /// issue pairwise subjects; public subjects are unaffected.
    #[serde(default)]
    pub pairwise_subject_secret: Option<PairwiseSubjectSecret>,
    /// Trusted mapping from the exact immutable client record ID (`Client.id`)
    /// to canonical sector host. Empty by default; each pairwise client
    /// record must be listed by its record ID, never by the caller-chosen
    /// public `client_id`.
    #[serde(default)]
    pub pairwise_sector_memberships: HashMap<String, String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub clients: Vec<StaticClientConfig>,
    #[serde(default)]
    pub protocols: ProtocolConfig,
    #[serde(default)]
    pub authentication: AuthenticationConfig,
    #[serde(default)]
    pub sessions: SessionConfig,
    #[serde(default)]
    pub pep_registrations: PepRegistrationsConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
}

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
    pub(crate) fn validate_iga_access_request(&self) -> QidResult<()> {
        if let Some(target) = &self.protocols.iga.access_request_audience
            && (target.is_empty()
                || target
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
                || !self.protocols.oauth.resource_servers.iter().any(|server| {
                    server.audience == *target
                        && server
                            .scopes
                            .iter()
                            .any(|scope| scope == IGA_ACCESS_REQUEST_SCOPE)
                }))
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} IGA access_request_audience must be nonempty, contain no whitespace or controls, and name an OAuth resource server with scope {IGA_ACCESS_REQUEST_SCOPE}",
                    self.id
                ),
            });
        }
        Ok(())
    }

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

    pub(super) fn validate(&self) -> QidResult<()> {
        self.validate_oidc_logout()?;
        self.client_callback_destinations.validate(&self.id)?;
        self.protocols.workload.validate(&self.id)?;
        self.protocols.aauth.validate(&self.id)?;
        self.protocols.ciam.attestation.validate(&self.id)?;
        self.validate_network_aaa()?;
        self.validate_realm_identity()?;
        self.validate_pairwise_subjects()?;
        self.validate_policy_bundles()?;
        self.validate_oidc_flows()?;
        self.validate_iga_access_request()?;
        self.validate_oauth()?;
        self.validate_clients()?;
        self.validate_directory()?;
        self.validate_saml()?;
        self.validate_federation()?;
        self.validate_inbound_providers()?;
        self.validate_scim()?;
        self.validate_pep_registrations()?;
        self.validate_sessions()?;
        self.validate_authentication()?;
        self.validate_vc()?;
        Ok(())
    }

    fn validate_oidc_logout(&self) -> QidResult<()> {
        if self.protocols.oidc.logout.max_pending_deliveries == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.oidc.logout.max_pending_deliveries must be positive",
                    self.id
                ),
            });
        }
        Ok(())
    }

    fn validate_network_aaa(&self) -> QidResult<()> {
        let network_aaa = &self.protocols.network_aaa;
        if network_aaa.radius {
            network_aaa
                .radius_udp_duplicate_cache
                .validated_ttl()
                .map_err(|reason| QidError::Config {
                    message: format!(
                        "realm {} protocols.network_aaa.radius_udp_duplicate_cache.{reason}",
                        self.id
                    ),
                })?;
        }
        if !network_aaa.radius_tls && network_aaa.radius_tls_profile != RadiusTlsProfile::default()
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.network_aaa.radius_tls_profile requires radius_tls to be enabled",
                    self.id
                ),
            });
        }
        network_aaa.radius_tls_client_pins(&self.id)?;
        network_aaa.validate_radius_tls_connection_limits(&self.id)?;
        network_aaa.eap_tls_material(&self.id)?;
        network_aaa.validate_eap_tls_session_limits(&self.id)?;
        network_aaa.validate_tacacs_plus_max_priv_lvl(&self.id)?;
        network_aaa.validate_tacacs_plus_single_connect_idle_timeout(&self.id)?;
        network_aaa.validate_accounting_sink_queue_capacity(&self.id)?;
        network_aaa.validate_accounting_sink_record_timeout_seconds(&self.id)?;
        network_aaa.validate_coa_tls(&self.id)?;
        network_aaa.eap_tls_users_by_fingerprint(&self.id)?;
        Ok(())
    }

    fn validate_realm_identity(&self) -> QidResult<()> {
        if self.id.trim().is_empty() {
            return Err(QidError::Config {
                message: "realm id must not be empty".to_string(),
            });
        }
        if !is_url_safe_realm_id(&self.id) {
            return Err(QidError::Config {
                message: format!(
                    "realm {} id must be a non-dot-segment URL path segment of unreserved characters [A-Za-z0-9._~-]",
                    self.id
                ),
            });
        }
        if self.issuer.trim().is_empty() {
            return Err(QidError::Config {
                message: format!("realm {} issuer must not be empty", self.id),
            });
        }
        if let Err(e) = url::Url::parse(&self.issuer) {
            return Err(QidError::Config {
                message: format!("realm {} issuer is not a valid URL: {e}", self.id),
            });
        }
        Ok(())
    }

    fn validate_pairwise_subjects(&self) -> QidResult<()> {
        if let Some(secret) = &self.pairwise_subject_secret
            && secret.as_bytes().len() < PAIRWISE_SUBJECT_SECRET_MIN_BYTES
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} pairwise_subject_secret must be at least {} bytes",
                    self.id, PAIRWISE_SUBJECT_SECRET_MIN_BYTES
                ),
            });
        }
        for (record_id, host) in &self.pairwise_sector_memberships {
            if record_id.is_empty()
                || record_id.trim() != record_id
                || record_id
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} pairwise_sector_memberships has an invalid client record ID",
                        self.id
                    ),
                });
            }
            if !url::Host::parse(host).is_ok_and(|parsed| parsed.to_string() == *host) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} pairwise_sector_memberships entry for {record_id:?} must be a canonical host",
                        self.id
                    ),
                });
            }
        }
        Ok(())
    }

    fn validate_policy_bundles(&self) -> QidResult<()> {
        if self
            .policy
            .bundles
            .iter()
            .filter(|bundle| bundle.mode == "enforce")
            .count()
            > 1
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} configures multiple enforcing policy bundles",
                    self.id
                ),
            });
        }
        Ok(())
    }

    fn validate_oidc_flows(&self) -> QidResult<()> {
        if self.protocols.oidc.implicit.enabled {
            return Err(QidError::Config {
                message: format!("realm {} enables forbidden implicit flow", self.id),
            });
        }
        if self.protocols.oidc.ropc.enabled {
            return Err(QidError::Config {
                message: format!("realm {} enables forbidden ROPC flow", self.id),
            });
        }
        if self.protocols.oidc.authorization_code.enabled
            && !self.protocols.oidc.authorization_code.pkce_required
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} must require PKCE for authorization code flow",
                    self.id
                ),
            });
        }
        Ok(())
    }

    fn validate_oauth(&self) -> QidResult<()> {
        self.protocols.oauth.validate(&self.id)?;
        // Audiences and resource indicators share one identifier space:
        // discovery resolves a bare identifier against both, so an
        // identifier claimed as one server's resource and another's
        // audience would resolve to different servers per surface.
        let mut seen_resource_server_identifiers = std::collections::HashSet::new();
        for resource_server in &self.protocols.oauth.resource_servers {
            resource_server.validate(&self.id)?;
            if !seen_resource_server_identifiers.insert(&resource_server.audience) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate OAuth resource server audience: {}",
                        self.id, resource_server.audience
                    ),
                });
            }
            for resource in &resource_server.resources {
                if !seen_resource_server_identifiers.insert(resource) {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} has duplicate OAuth resource indicator: {resource}",
                            self.id
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_clients(&self) -> QidResult<()> {
        let mut seen_client_ids = std::collections::HashSet::new();
        let mut seen_registration_ids = std::collections::HashSet::new();
        for client in &self.clients {
            client.validate(&self.id)?;
            if !seen_client_ids.insert(&client.client_id) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate static client_id: {}",
                        self.id, client.client_id
                    ),
                });
            }
            let registration_id = client.registration_id(&self.id);
            if !seen_registration_ids.insert(registration_id.clone()) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate static client registration id: {}",
                        self.id, registration_id
                    ),
                });
            }
        }
        Ok(())
    }

    fn validate_directory(&self) -> QidResult<()> {
        if self.protocols.directory.enabled {
            let mut seen_provider_ids = std::collections::HashSet::new();
            for p in &self.protocols.directory.providers {
                if p.id.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} directory provider id must not be empty",
                            self.id
                        ),
                    });
                }
                if !seen_provider_ids.insert(&p.id) {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} has duplicate directory provider id: {}",
                            self.id, p.id
                        ),
                    });
                }
                if p.provider_type != "webhook" && p.connection.url.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} directory provider {} connection.url is required",
                            self.id, p.id
                        ),
                    });
                }
                if !DIRECTORY_PROVIDER_TYPES.contains(&p.provider_type.as_str()) {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} directory provider {} has unsupported type: {}",
                            self.id, p.id, p.provider_type
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_saml(&self) -> QidResult<()> {
        let mut seen_saml_sp_entity_ids = std::collections::HashSet::new();
        if self.protocols.saml.sign_metadata
            && self
                .protocols
                .saml
                .idp_signing_key_pem_path
                .as_deref()
                .is_none_or(|path| path.trim().is_empty())
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} SAML metadata signing requires idp_signing_key_pem_path for XMLDSig",
                    self.id
                ),
            });
        }
        if self.protocols.saml.sign_assertions
            && self
                .protocols
                .saml
                .idp_signing_key_pem_path
                .as_deref()
                .is_none_or(|path| path.trim().is_empty())
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} SAML assertion signing requires idp_signing_key_pem_path for XMLDSig",
                    self.id
                ),
            });
        }
        for sp in &self.protocols.saml.service_providers {
            if sp.entity_id.trim().is_empty() {
                return Err(QidError::Config {
                    message: format!("realm {} SAML SP entity_id must not be empty", self.id),
                });
            }
            if !seen_saml_sp_entity_ids.insert(&sp.entity_id) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate SAML SP entity_id: {}",
                        self.id, sp.entity_id
                    ),
                });
            }
            if let Err(e) = url::Url::parse(&sp.entity_id) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} SAML SP entity_id is not a valid URL: {e}",
                        self.id
                    ),
                });
            }
            if let Err(e) = url::Url::parse(&sp.acs_url) {
                return Err(QidError::Config {
                    message: format!("realm {} SAML SP ACS URL is not valid: {e}", self.id),
                });
            }
            if let Some(slo_url) = &sp.slo_url
                && let Err(e) = url::Url::parse(slo_url)
            {
                return Err(QidError::Config {
                    message: format!("realm {} SAML SP SLO URL is not valid: {e}", self.id),
                });
            }
            if sp.signing_certificates.is_empty() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} SAML SP {} must include signing_certificates",
                        self.id, sp.entity_id
                    ),
                });
            }
            if sp.want_assertions_signed
                && self
                    .protocols
                    .saml
                    .idp_signing_key_pem_path
                    .as_deref()
                    .is_none_or(|path| path.trim().is_empty())
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} SAML SP {} requires idp_signing_key_pem_path for XMLDSig",
                        self.id, sp.entity_id
                    ),
                });
            }
            if self.protocols.saml.encrypt_assertions.as_deref() == Some("required")
                && sp.encryption_certificates.is_empty()
            {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} SAML SP {} must include encryption_certificates when encrypted assertions are required",
                        self.id, sp.entity_id
                    ),
                });
            }
        }
        if self
            .protocols
            .saml
            .decrypt_rate_limit_max_attempts
            .is_some_and(|max| max == 0)
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.saml.decrypt_rate_limit_max_attempts must be positive",
                    self.id
                ),
            });
        }
        if self
            .protocols
            .saml
            .decrypt_rate_limit_window_seconds
            .is_some_and(|window| window == 0)
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.saml.decrypt_rate_limit_window_seconds must be positive",
                    self.id
                ),
            });
        }
        if self.protocols.saml.enabled
            && self
                .protocols
                .saml
                .idp_signing_key_pem_path
                .as_deref()
                .is_none_or(|path| path.trim().is_empty())
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} SAML SSO/SLO SessionIndex binding requires idp_signing_key_pem_path",
                    self.id
                ),
            });
        }
        Ok(())
    }

    fn validate_federation(&self) -> QidResult<()> {
        if self.protocols.federation.transaction_ttl_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} federation.transaction_ttl_seconds must be positive",
                    self.id
                ),
            });
        }
        let fetch = &self.protocols.federation.jwks_fetch;
        // Fetch bounds are deployment policy: any positive value is enforced
        // exactly as configured (the client saturates the byte bound to
        // usize; cache writes are best-effort with checked deadlines).
        if fetch.timeout_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} federation.jwks_fetch.timeout_seconds must be positive",
                    self.id
                ),
            });
        }
        if fetch.max_response_bytes == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} federation.jwks_fetch.max_response_bytes must be positive",
                    self.id
                ),
            });
        }
        if fetch.refresh_cooldown_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} federation.jwks_fetch.refresh_cooldown_seconds must be greater than zero",
                    self.id
                ),
            });
        }
        if self.protocols.federation.provider_response_max_bytes == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} federation.provider_response_max_bytes must be positive",
                    self.id
                ),
            });
        }
        Ok(())
    }

    fn validate_inbound_providers(&self) -> QidResult<()> {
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

    fn validate_scim(&self) -> QidResult<()> {
        let scim = &self.protocols.scim;
        for (key, limit) in [
            ("max_bulk_operations", scim.max_bulk_operations),
            (
                "max_bulk_payload_size_bytes",
                scim.max_bulk_payload_size_bytes,
            ),
        ] {
            if limit == 0 {
                return Err(QidError::Config {
                    message: format!("realm {} SCIM {key} must be greater than zero", self.id),
                });
            }
        }
        scim.validate_custom_schemas(&self.id)?;
        if scim.enabled {
            let Some(cursor_secret) = scim.cursor_secret.as_deref() else {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} SCIM cursor_secret is required when SCIM is enabled",
                        self.id
                    ),
                });
            };
            if cursor_secret.len() < 32 {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} SCIM cursor_secret must be at least 32 bytes",
                        self.id
                    ),
                });
            }
            for host in &scim.event_callback_allowed_hosts {
                validate_scim_event_callback_allowed_host(host, &self.id)?;
            }
        }
        Ok(())
    }

    fn validate_pep_registrations(&self) -> QidResult<()> {
        let mut seen_registration_names = std::collections::HashSet::new();
        for registration in &self.pep_registrations.registrations {
            if !seen_registration_names.insert(&registration.name) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} has duplicate PEP registration: {}",
                        self.id, registration.name
                    ),
                });
            }
            if !matches!(registration.decision.fail_policy.as_str(), "deny" | "allow") {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} PEP registration {} decision.fail_policy must be deny or allow",
                        self.id, registration.name
                    ),
                });
            }
            registration
                .assertion
                .validate(&self.id, &registration.name)?;
            registration.auth.validate(&self.id, &registration.name)?;
            if !matches!(registration.auth.active_method, PepAuthMethod::BearerJwt) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} PEP registration {} auth.active_method is not implemented",
                        self.id, registration.name
                    ),
                });
            }
            let mut seen_capabilities = std::collections::HashSet::new();
            for capability in &registration.capabilities {
                if capability.effect.trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} PEP registration {} capability effect must not be empty",
                            self.id, registration.name
                        ),
                    });
                }
                if !seen_capabilities.insert(capability.effect.as_str()) {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {} PEP registration {} has duplicate capability effect {}",
                            self.id, registration.name, capability.effect
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_sessions(&self) -> QidResult<()> {
        self.sessions.browser.validate(&self.id)?;
        self.sessions.refresh_tokens.validate(&self.id)?;
        Ok(())
    }

    fn validate_authentication(&self) -> QidResult<()> {
        self.authentication.password.validate(&self.id)?;
        self.authentication.mfa.totp.validate(&self.id)?;
        self.authentication.mfa.push.validate()?;
        self.authentication.mfa.sms_recovery.validate()?;
        self.authentication.email_magic_link.validate()?;
        self.authentication.email_verification.validate()?;
        self.authentication.password_reset.validate()?;
        if let Some(policy) = &self.authentication.passkeys.attestation {
            policy.validate(self.authentication.passkeys.enabled)?;
        }
        if self.authentication.passkeys.preferred && !self.authentication.passkeys.enabled {
            return Err(QidError::Config {
                message: format!(
                    "realm {} passkeys.preferred requires passkeys to be enabled",
                    self.id
                ),
            });
        }
        if self.authentication.passwordless_only {
            if !self.authentication.passkeys.enabled {
                return Err(QidError::Config {
                    message: format!(
                        "realm {} passwordless_only requires passkeys to be enabled",
                        self.id
                    ),
                });
            }
        } else if !self.authentication.passkeys.enabled && !self.authentication.password.enabled {
            return Err(QidError::Config {
                message: format!(
                    "realm {} must enable at least one authentication method (passkeys or password)",
                    self.id
                ),
            });
        }
        Ok(())
    }

    fn validate_vc(&self) -> QidResult<()> {
        if self.protocols.vc.max_credential_lifetime_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.vc.max_credential_lifetime_seconds must be positive",
                    self.id
                ),
            });
        }
        if self
            .protocols
            .vc
            .nonce_rate_limit_max_attempts
            .is_some_and(|max| max == 0)
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.vc.nonce_rate_limit_max_attempts must be positive",
                    self.id
                ),
            });
        }
        if self
            .protocols
            .vc
            .nonce_rate_limit_window_seconds
            .is_some_and(|window| window == 0)
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {} protocols.vc.nonce_rate_limit_window_seconds must be positive",
                    self.id
                ),
            });
        }
        Ok(())
    }
}

fn is_url_safe_realm_id(realm_id: &str) -> bool {
    realm_id.bytes().all(
        |byte| matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'~' | b'-'),
    ) && !is_dot_segment(realm_id)
}

pub(crate) fn validate_person_server_issuer_uniqueness(config: &QidConfig) -> QidResult<()> {
    use crate::config::protocol::person_server_host_key;
    // The Person Server has a dedicated host: it must never share the main
    // public host, or its discovery paths would be served there too.
    let public_host = url::Url::parse(&config.server.public_base_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase));
    let mut seen: std::collections::HashMap<(String, u16), &str> = std::collections::HashMap::new();
    for realm in &config.realms {
        let Some(issuer) = realm.protocols.aauth.person_server_issuer.as_deref() else {
            continue;
        };
        let Some(key) = person_server_host_key(issuer) else {
            continue;
        };
        if public_host.as_deref() == Some(key.0.as_str()) {
            return Err(QidError::Config {
                message: format!(
                    "protocols.aauth.person_server_issuer in realm {} must use a dedicated host different from server.public_base_url host {}",
                    realm.id, key.0
                ),
            });
        }
        if let Some(first) = seen.get(&key) {
            return Err(QidError::Config {
                message: format!(
                    "duplicate protocols.aauth.person_server_issuer {issuer} in realms {first} and {}",
                    realm.id
                ),
            });
        }
        seen.insert(key, realm.id.as_str());
    }
    Ok(())
}

pub(crate) fn validate_multi_realm_issuer_routes(config: &QidConfig) -> QidResult<()> {
    if config.realms.len() < 2 {
        return Ok(());
    }
    let base = config.server.public_base_url.trim_end_matches('/');
    for realm in &config.realms {
        let expected = format!("{base}/realms/{}", realm.id);
        if realm.issuer.trim_end_matches('/') != expected {
            return Err(QidError::Config {
                message: format!(
                    "multi-realm issuer for realm {} must be {} to match realm-scoped discovery routes",
                    realm.id, expected
                ),
            });
        }
    }
    Ok(())
}
