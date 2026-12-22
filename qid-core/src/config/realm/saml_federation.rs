use super::super::*;

impl RealmConfig {
    pub(super) fn validate_saml(&self) -> QidResult<()> {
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

    pub(super) fn validate_federation(&self) -> QidResult<()> {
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
}
