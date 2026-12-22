use super::super::*;
use super::{RealmConfig, is_url_safe_realm_id};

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

    pub(super) fn validate_network_aaa(&self) -> QidResult<()> {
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

    pub(super) fn validate_realm_identity(&self) -> QidResult<()> {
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

    pub(super) fn validate_directory(&self) -> QidResult<()> {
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

    pub(super) fn validate_scim(&self) -> QidResult<()> {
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
}
