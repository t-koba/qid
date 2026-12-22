use super::super::*;

impl RealmConfig {
    pub(super) fn validate_policy_bundles(&self) -> QidResult<()> {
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

    pub(super) fn validate_sessions(&self) -> QidResult<()> {
        self.sessions.browser.validate(&self.id)?;
        self.sessions.refresh_tokens.validate(&self.id)?;
        Ok(())
    }

    pub(super) fn validate_authentication(&self) -> QidResult<()> {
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

    pub(super) fn validate_vc(&self) -> QidResult<()> {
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
