use super::*;

/// A directory provider must state usable bind credentials.
pub(super) fn validate_directory_providers(config: &QidConfig) -> QidResult<()> {
    for realm in &config.realms {
        for provider in &realm.protocols.directory.providers {
            validate_webhook_provider(provider)?;
            if provider.provider_type == "webhook"
                && (provider.id.trim().is_empty()
                    || realm
                        .protocols
                        .directory
                        .providers
                        .iter()
                        .filter(|p| p.id == provider.id)
                        .count()
                        != 1
                    || (provider.enabled
                        && realm.protocols.directory.enabled
                        && realm
                            .tenant_id
                            .as_deref()
                            .is_none_or(|t| t.trim().is_empty())))
            {
                return Err(QidError::Config { message: "webhook requires a unique nonblank provider ID and an enabled binding requires a realm tenant".into() });
            }
        }
        if !realm.protocols.directory.enabled {
            continue;
        }
        let providers = &realm.protocols.directory.providers;
        for provider in providers.iter().filter(|p| p.enabled) {
            if !DIRECTORY_PROVIDER_TYPES.contains(&provider.provider_type.as_str()) {
                return Err(QidError::Config {
                    message: format!(
                        "provider {} of realm {} has unsupported type '{}'",
                        provider.id, realm.id, provider.provider_type
                    ),
                });
            }
            if provider.provider_type == "webhook" {
                continue;
            }
            if provider.provider_type == "csv" {
                validate_csv_directory_provider(provider, &realm.id)?;
                continue;
            }
            let connection = &provider.connection;
            let url = connection.url.as_str();
            if !url.starts_with("ldaps://") && !url.starts_with("ldap://") {
                return Err(QidError::Config {
                    message: format!(
                        "provider {} of realm {} must use an ldaps:// or ldap:// URL",
                        provider.id, realm.id
                    ),
                });
            }
            if connection
                .page_size
                .is_some_and(|size| size == 0 || size > protocol::MAX_DIRECTORY_PAGE_SIZE)
            {
                return Err(QidError::Config {
                    message: format!(
                        "provider {} of realm {} page_size must be between 1 and {}",
                        provider.id,
                        realm.id,
                        protocol::MAX_DIRECTORY_PAGE_SIZE
                    ),
                });
            }
            if connection.max_entries.is_some_and(|entries| entries == 0) {
                return Err(QidError::Config {
                    message: format!(
                        "provider {} of realm {} max_entries must be positive",
                        provider.id, realm.id
                    ),
                });
            }
            if connection
                .connect_timeout_seconds
                .is_some_and(|seconds| seconds == 0)
            {
                return Err(QidError::Config {
                    message: format!(
                        "provider {} of realm {} connection.connect_timeout_seconds must be positive",
                        provider.id, realm.id
                    ),
                });
            }
            let dn = connection.bind_dn.as_deref();
            let password = connection.bind_password.as_deref();
            bind_credentials(dn, password).map_err(|error| QidError::Config {
                message: format!("provider {} of realm {}: {error}", provider.id, realm.id),
            })?;
        }
    }
    Ok(())
}

pub(super) fn validate_webhook_provider(provider: &DirectoryProviderConfig) -> QidResult<()> {
    let invalid = if provider.provider_type == "webhook" {
        let limits = provider.webhook.clone().unwrap_or_default();
        provider.connection != DirectoryConnectionConfig::default()
            || provider.sync != DirectorySyncConfig::default()
            || provider.attribute_mapping != DirectoryAttributeMapping::default()
            || limits.max_request_bytes == 0
            || limits.max_records == 0
    } else {
        provider.webhook.is_some()
    };
    if invalid {
        return Err(QidError::Config {
            message: format!(
                "provider {}: webhook accepts only positive webhook limits; connection, sync and mapping must remain defaults; webhook settings require type webhook",
                provider.id
            ),
        });
    }
    Ok(())
}

/// Validate a CSV HR directory provider: `connection.url` names the local CSV
/// file, and LDAP-only settings are rejected instead of silently ignored.
/// `max_entries` stays settable as the CSV record ceiling; omitted mapping and
/// sync filter defaults are accepted. CSV batches require `deactivate_missing`
/// to be unset or false because they are events, not directory snapshots.
fn validate_csv_directory_provider(
    provider: &DirectoryProviderConfig,
    realm_id: &str,
) -> QidResult<()> {
    let connection = &provider.connection;
    let path = connection.url.trim();
    if path.is_empty() {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} must name a local CSV file path in connection.url",
                provider.id
            ),
        });
    }
    if path.contains('\0') || path.contains("://") {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.url must be a local CSV file path, not a URL",
                provider.id
            ),
        });
    }
    if connection.bind_dn.is_some() {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.bind_dn is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if connection.bind_password.is_some() {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.bind_password is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if connection.base_dn.is_some() {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.base_dn is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if connection.page_size.is_some() {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.page_size is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if connection
        .connect_timeout_seconds
        .is_some_and(|seconds| seconds != 10)
    {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.connect_timeout_seconds is LDAP-only; CSV accepts only the default (10) or unset",
                provider.id
            ),
        });
    }
    if connection.tls_insecure_skip_verify {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} connection.tls_insecure_skip_verify is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if connection.max_entries.is_some_and(|entries| entries == 0) {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} max_entries must be positive",
                provider.id
            ),
        });
    }
    if connection.max_file_bytes == 0 {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} max_file_bytes must be positive",
                provider.id
            ),
        });
    }
    if provider.sync.deactivate_missing == Some(true) {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} sync.deactivate_missing is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if provider
        .sync
        .user_search_filter
        .as_deref()
        .is_some_and(|filter| filter != "(objectClass=user)")
    {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} sync.user_search_filter is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    if provider.attribute_mapping != DirectoryAttributeMapping::default() {
        return Err(QidError::Config {
            message: format!(
                "provider {} of realm {realm_id} attribute_mapping is LDAP-only and a CSV source would ignore it",
                provider.id
            ),
        });
    }
    Ok(())
}

pub(super) fn validate_oidc_profile(config: &QidConfig) -> QidResult<()> {
    for realm in &config.realms {
        if !realm.protocols.oidc.enabled || !realm.protocols.oidc.authorization_code.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile oidc requires OIDC authorization code for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.protocols.oidc.authorization_code.pkce_required {
            return Err(QidError::Config {
                message: format!("profile oidc requires PKCE for realm {}", realm.id),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_edge_pep_profile(config: &QidConfig) -> QidResult<()> {
    if !config.server.http_message_signatures.enabled {
        return Err(QidError::Config {
            message: "profile edge-pep requires HTTP Message Signatures".to_string(),
        });
    }
    let registration_count = config
        .realms
        .iter()
        .flat_map(|realm| realm.pep_registrations.served())
        .count();
    if registration_count == 0 {
        return Err(QidError::Config {
            message: "profile edge-pep requires at least one PEP registration".to_string(),
        });
    }
    for realm in &config.realms {
        if realm.pep_registrations.enabled {
            if !realm.protocols.oauth.mtls.enabled {
                return Err(QidError::Config {
                    message: format!("profile edge-pep requires mTLS for realm {}", realm.id),
                });
            }
            for registration in realm.pep_registrations.served() {
                for &capability in EDGE_PEP_REQUIRED_CAPABILITY_EFFECTS {
                    if !registration
                        .capabilities
                        .iter()
                        .any(|configured| configured.effect == capability)
                    {
                        return Err(QidError::Config {
                            message: format!(
                                "profile edge-pep requires capability effect {capability} for realm {} PEP registration {}",
                                realm.id, registration.name
                            ),
                        });
                    }
                }
                if registration.decision.fail_policy != "deny" {
                    return Err(QidError::Config {
                        message: format!(
                            "profile edge-pep requires fail_policy=deny for realm {} PEP registration {}",
                            realm.id, registration.name
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

pub(super) fn validate_enterprise_profile(config: &QidConfig) -> QidResult<()> {
    for realm in &config.realms {
        if !realm.authentication.passkeys.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires passkeys for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.protocols.scim.enabled {
            return Err(QidError::Config {
                message: format!("profile enterprise requires SCIM for realm {}", realm.id),
            });
        }
        if realm
            .protocols
            .scim
            .cursor_secret
            .as_deref()
            .is_none_or(|secret| secret.len() < 32)
        {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires a SCIM cursor_secret of at least 32 bytes for realm {}",
                    realm.id
                ),
            });
        }
        if realm.protocols.scim.event_callback_allowed_hosts.is_empty() {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires SCIM EventSubscription callback host allowlist for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.protocols.saml.enabled {
            return Err(QidError::Config {
                message: format!("profile enterprise requires SAML for realm {}", realm.id),
            });
        }
        if !realm.protocols.saml.sign_assertions || !realm.protocols.saml.sign_metadata {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires signed SAML assertions and XMLDSig metadata for realm {}",
                    realm.id
                ),
            });
        }
        if realm.protocols.saml.service_providers.is_empty() {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires at least one configured SAML service provider for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.protocols.directory.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires directory sync for realm {}",
                    realm.id
                ),
            });
        }
        let has_enterprise_directory = realm.protocols.directory.providers.iter().any(|provider| {
            provider.enabled
                && DIRECTORY_PROVIDER_TYPES.contains(&provider.provider_type.as_str())
                && provider.connection.url.starts_with("ldaps://")
                && provider.connection.bind_dn.is_some()
                && provider.connection.bind_password.is_some()
                && provider.connection.base_dn.is_some()
                && !provider.connection.tls_insecure_skip_verify
        });
        if !has_enterprise_directory {
            return Err(QidError::Config {
                message: format!(
                    "profile enterprise requires an enabled LDAPS directory provider with bind credentials and TLS verification for realm {}",
                    realm.id
                ),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_ciam_profile(config: &QidConfig) -> QidResult<()> {
    for realm in &config.realms {
        if !realm.protocols.oidc.enabled
            || !realm.protocols.oidc.discovery
            || !realm.protocols.oidc.userinfo
            || !realm.protocols.oidc.authorization_code.enabled
            || !realm.protocols.oidc.authorization_code.pkce_required
        {
            return Err(QidError::Config {
                message: format!(
                    "profile ciam requires OIDC discovery, userinfo, authorization code, and PKCE for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.authentication.passkeys.enabled {
            return Err(QidError::Config {
                message: format!("profile ciam requires passkeys for realm {}", realm.id),
            });
        }
        if !realm.protocols.fedcm.enabled {
            return Err(QidError::Config {
                message: format!("profile ciam requires FedCM for realm {}", realm.id),
            });
        }
        let ciam = &realm.protocols.ciam;
        for (enabled, feature) in [
            (ciam.consent, "consent"),
            (ciam.progressive_profile, "progressive_profile"),
            (ciam.identity_proofing, "identity_proofing"),
            (ciam.privacy_dashboard, "privacy_dashboard"),
        ] {
            if !enabled {
                return Err(QidError::Config {
                    message: format!("profile ciam requires {feature} for realm {}", realm.id),
                });
            }
        }
        if !realm.protocols.federation.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile ciam requires inbound federation for realm {}",
                    realm.id
                ),
            });
        }
        let has_ciam_provider = realm.has_ciam_compatible_inbound_provider();
        if !has_ciam_provider {
            return Err(QidError::Config {
                message: format!(
                    "profile ciam requires an enabled inbound OIDC or social provider with client credentials, domains, account linking, and JIT provisioning for realm {}",
                    realm.id
                ),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_fapi_profile(config: &QidConfig) -> QidResult<()> {
    if !config.server.http_message_signatures.enabled {
        return Err(QidError::Config {
            message: format!(
                "profile {} requires HTTP Message Signatures",
                config.profile.as_str()
            ),
        });
    }
    for realm in &config.realms {
        let oauth = &realm.protocols.oauth;
        for (enabled, feature) in [
            (oauth.par.enabled, "PAR"),
            (oauth.rar.enabled, "RAR"),
            (oauth.dpop.enabled, "DPoP"),
            (oauth.mtls.enabled, "mTLS"),
            (oauth.private_key_jwt.enabled, "private_key_jwt"),
            (oauth.jarm.enabled, "JARM"),
        ] {
            if !enabled {
                return Err(QidError::Config {
                    message: format!(
                        "profile {} requires {feature} for realm {}",
                        config.profile.as_str(),
                        realm.id
                    ),
                });
            }
        }
        if !oauth.require_pushed_authorization_requests {
            return Err(QidError::Config {
                message: format!(
                    "profile {} requires require_pushed_authorization_requests for realm {}",
                    config.profile.as_str(),
                    realm.id
                ),
            });
        }
        if !realm
            .protocols
            .oidc
            .authorization_code
            .require_signed_request_object
        {
            return Err(QidError::Config {
                message: format!(
                    "profile {} requires signed request objects for realm {}",
                    config.profile.as_str(),
                    realm.id
                ),
            });
        }
        if !oauth.introspection.jwt_response {
            return Err(QidError::Config {
                message: format!(
                    "profile {} requires JWT introspection response for realm {}",
                    config.profile.as_str(),
                    realm.id
                ),
            });
        }
        if oauth.resource_servers.is_empty()
            || oauth
                .resource_servers
                .iter()
                .any(|server| !server.require_sender_constraint && !server.high_risk)
        {
            return Err(QidError::Config {
                message: format!(
                    "profile {} requires sender-constrained OAuth resource servers for realm {}",
                    config.profile.as_str(),
                    realm.id
                ),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_vc_profile(config: &QidConfig) -> QidResult<()> {
    validate_fapi_profile(config)?;
    for realm in &config.realms {
        if realm
            .protocols
            .vc
            .issuer_key_ref
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
        {
            return Err(QidError::Config {
                message: format!("profile vc requires issuer_key_ref for realm {}", realm.id),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_workload_profile(config: &QidConfig) -> QidResult<()> {
    for realm in &config.realms {
        let workload = &realm.protocols.workload;
        for (enabled, feature) in [
            (workload.spiffe_workload_api, "SPIFFE Workload API"),
            (workload.x509_svid, "X.509-SVID"),
            (workload.jwt_svid, "JWT-SVID"),
            (workload.short_lived_credentials, "short-lived credentials"),
            (workload.rats_eat, "RATS/EAT"),
            (workload.token_exchange, "OAuth token exchange"),
        ] {
            if !enabled {
                return Err(QidError::Config {
                    message: format!("profile workload requires {feature} for realm {}", realm.id),
                });
            }
        }
        if !realm.protocols.oauth.mtls.enabled {
            return Err(QidError::Config {
                message: format!("profile workload requires mTLS for realm {}", realm.id),
            });
        }
        if !realm.protocols.oauth.private_key_jwt.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile workload requires private_key_jwt for realm {}",
                    realm.id
                ),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_network_aaa_profile(config: &QidConfig) -> QidResult<()> {
    for realm in &config.realms {
        let network_aaa = &realm.protocols.network_aaa;
        for (enabled, feature) in [
            (
                network_aaa.radius || network_aaa.radius_tls,
                "at least one RADIUS authentication transport (radius or radius_tls)",
            ),
            (network_aaa.eap, "EAP"),
            (network_aaa.eap_tls, "EAP-TLS"),
            (network_aaa.capport, "CAPPORT"),
            (network_aaa.accounting, "RADIUS accounting"),
            (network_aaa.directory_authority, "directory authority"),
        ] {
            if !enabled {
                return Err(QidError::Config {
                    message: format!(
                        "profile network-aaa requires {feature} for realm {}",
                        realm.id
                    ),
                });
            }
        }
        if !realm.protocols.oauth.mtls.enabled {
            return Err(QidError::Config {
                message: format!("profile network-aaa requires mTLS for realm {}", realm.id),
            });
        }
        if network_aaa
            .shared_secret
            .as_deref()
            .is_none_or(|value| value.len() < 16)
        {
            return Err(QidError::Config {
                message: format!(
                    "profile network-aaa requires shared_secret of at least 16 bytes for realm {}",
                    realm.id
                ),
            });
        }
        for (enabled, value, field) in [
            (
                network_aaa.radius,
                network_aaa.radius_authentication_bind.as_deref(),
                "radius_authentication_bind",
            ),
            (
                network_aaa.radius_tls,
                network_aaa.radius_tls_bind.as_deref(),
                "radius_tls_bind",
            ),
            (
                true,
                network_aaa.accounting_bind.as_deref(),
                "accounting_bind",
            ),
            (network_aaa.coa, network_aaa.coa_bind.as_deref(), "coa_bind"),
        ] {
            if enabled && value.is_none_or(|bind| bind.parse::<std::net::SocketAddr>().is_err()) {
                return Err(QidError::Config {
                    message: format!(
                        "profile network-aaa requires valid {field} for realm {}",
                        realm.id
                    ),
                });
            }
        }
        if network_aaa.radius_tls {
            for (value, field) in [
                (
                    network_aaa.radius_tls_certificate_path.as_deref(),
                    "radius_tls_certificate_path",
                ),
                (
                    network_aaa.radius_tls_private_key_path.as_deref(),
                    "radius_tls_private_key_path",
                ),
                (
                    network_aaa.radius_tls_client_ca_path.as_deref(),
                    "radius_tls_client_ca_path",
                ),
            ] {
                if value.is_none_or(|path| path.trim().is_empty()) {
                    return Err(QidError::Config {
                        message: format!(
                            "profile network-aaa requires {field} for realm {}",
                            realm.id
                        ),
                    });
                }
            }
        }
        let has_directory_authority = realm.protocols.directory.enabled
            && realm
                .protocols
                .directory
                .providers
                .iter()
                .any(|provider| provider.enabled);
        if !has_directory_authority {
            return Err(QidError::Config {
                message: format!(
                    "profile network-aaa requires an enabled directory authority for realm {}",
                    realm.id
                ),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_high_assurance_profile(config: &QidConfig) -> QidResult<()> {
    if config.crypto.keyrings.is_empty()
        || !config
            .crypto
            .keyrings
            .iter()
            .all(|keyring| matches!(keyring.signer.r#type.as_str(), "kms" | "hsm" | "pkcs11"))
    {
        return Err(QidError::Config {
            message: "profile high-assurance requires remote KMS/HSM/PKCS#11 keyrings".to_string(),
        });
    }
    if !config.admin.security.require_approval || !config.admin.security.require_step_up {
        return Err(QidError::Config {
            message: "profile high-assurance requires admin approval and step-up".to_string(),
        });
    }
    if !config.ops.backup.enabled {
        return Err(QidError::Config {
            message: "profile high-assurance requires a declared backup target".to_string(),
        });
    }
    for realm in &config.realms {
        if !realm.authentication.passkeys.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile high-assurance requires passkeys for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.protocols.oauth.mtls.enabled {
            return Err(QidError::Config {
                message: format!(
                    "profile high-assurance requires mTLS for realm {}",
                    realm.id
                ),
            });
        }
        if !realm.authentication.passwordless_only {
            return Err(QidError::Config {
                message: format!(
                    "profile high-assurance requires passwordless_only for realm {}",
                    realm.id
                ),
            });
        }
    }
    Ok(())
}
