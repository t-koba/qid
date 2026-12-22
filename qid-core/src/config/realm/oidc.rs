use super::super::*;

impl RealmConfig {
    pub(super) fn validate_oidc_logout(&self) -> QidResult<()> {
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

    pub(super) fn validate_pairwise_subjects(&self) -> QidResult<()> {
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

    pub(super) fn validate_oidc_flows(&self) -> QidResult<()> {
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
}
