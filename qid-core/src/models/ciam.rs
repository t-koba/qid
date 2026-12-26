use serde::{Deserialize, Serialize};

use crate::error::{QidError, QidResult};

use super::validation::require_non_empty;

/// A persisted CIAM consent grant for claim release.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CiamConsentGrant {
    pub id: String,
    pub realm_id: String,
    pub user_id: String,
    pub client_id: String,
    /// Nonempty internal `Client.id`, or explicit null for CIMD document identity.
    #[serde(deserialize_with = "super::oauth::registration_id")]
    pub client_registration_id: Option<String>,
    pub granted_claims: Vec<String>,
    pub terms_version: Option<String>,
    pub granted_at_epoch_seconds: u64,
    pub revoked: bool,
}

impl CiamConsentGrant {
    /// A grant applies only to its original registered client, never a recycled public ID.
    pub fn active_for(
        &self,
        realm: &str,
        user: &str,
        client: &str,
        registration: &str,
        now: u64,
    ) -> bool {
        !self.revoked
            && self.granted_at_epoch_seconds <= now
            && self.realm_id == realm
            && self.user_id == user
            && self.client_id == client
            && !registration.is_empty()
            && self.client_registration_id.as_deref() == Some(registration)
            && self.validate().is_ok()
    }

    pub fn validate(&self) -> QidResult<()> {
        require_non_empty("CIAM consent id", &self.id)?;
        require_non_empty("CIAM consent realm_id", &self.realm_id)?;
        require_non_empty("CIAM consent user_id", &self.user_id)?;
        require_non_empty("CIAM consent client_id", &self.client_id)?;
        if self
            .granted_claims
            .iter()
            .any(|claim| claim.trim().is_empty())
        {
            return Err(QidError::BadRequest {
                message: "CIAM consent granted_claims must not contain empty values".to_string(),
            });
        }
        if self.granted_at_epoch_seconds == 0
            || i64::try_from(self.granted_at_epoch_seconds).is_err()
        {
            return Err(QidError::BadRequest {
                message:
                    "CIAM consent granted_at_epoch_seconds must be a positive signed timestamp"
                        .to_string(),
            });
        }
        Ok(())
    }
}

/// A single-use CIAM verification challenge for email or phone.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CiamVerificationChallengeRecord {
    pub id: String,
    pub realm_id: String,
    pub user_id: String,
    pub channel: String,
    pub address: String,
    pub purpose: String,
    pub code_hash: String,
    #[serde(default)]
    pub attempt_count: u32,
    pub expires_at_epoch_seconds: u64,
    pub consumed_at_epoch_seconds: Option<u64>,
    pub created_at_epoch_seconds: u64,
}

impl CiamVerificationChallengeRecord {
    pub fn validate(&self) -> QidResult<()> {
        require_non_empty("CIAM verification id", &self.id)?;
        require_non_empty("CIAM verification realm_id", &self.realm_id)?;
        require_non_empty("CIAM verification user_id", &self.user_id)?;
        require_non_empty("CIAM verification address", &self.address)?;
        require_non_empty("CIAM verification purpose", &self.purpose)?;
        require_non_empty("CIAM verification code_hash", &self.code_hash)?;
        if !matches!(self.channel.as_str(), "email" | "phone") {
            return Err(QidError::BadRequest {
                message: "CIAM verification channel must be email or phone".to_string(),
            });
        }
        if self.created_at_epoch_seconds == 0
            || self.expires_at_epoch_seconds <= self.created_at_epoch_seconds
        {
            return Err(QidError::BadRequest {
                message: "CIAM verification expiry must be after creation".to_string(),
            });
        }
        if self
            .consumed_at_epoch_seconds
            .is_some_and(|consumed| consumed < self.created_at_epoch_seconds)
        {
            return Err(QidError::BadRequest {
                message: "CIAM verification consumed_at must not be before creation".to_string(),
            });
        }
        Ok(())
    }
}

/// A linked external CIAM identity from a social or inbound identity provider.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CiamIdentityLink {
    pub id: String,
    pub realm_id: String,
    pub user_id: String,
    pub provider: String,
    pub external_subject: String,
    #[serde(default)]
    pub external_email: Option<String>,
    #[serde(default, deserialize_with = "crate::web::deserialize_preserved_value")]
    pub profile_json: serde_json::Value,
    pub linked_at_epoch_seconds: u64,
    pub verified: bool,
}

impl CiamIdentityLink {
    pub fn validate(&self) -> QidResult<()> {
        require_non_empty("CIAM identity link id", &self.id)?;
        require_non_empty("CIAM identity link realm_id", &self.realm_id)?;
        require_non_empty("CIAM identity link user_id", &self.user_id)?;
        require_non_empty("CIAM identity link provider", &self.provider)?;
        require_non_empty(
            "CIAM identity link external_subject",
            &self.external_subject,
        )?;
        if self
            .external_email
            .as_deref()
            .is_some_and(|email| !email.contains('@') || email.trim() != email)
        {
            return Err(QidError::BadRequest {
                message: "CIAM identity link external_email must be a normalized email".to_string(),
            });
        }
        if !self.profile_json.is_object() {
            return Err(QidError::BadRequest {
                message: "CIAM identity link profile_json must be an object".to_string(),
            });
        }
        if self.linked_at_epoch_seconds == 0 {
            return Err(QidError::BadRequest {
                message: "CIAM identity link linked_at_epoch_seconds must be set".to_string(),
            });
        }
        Ok(())
    }
}

/// A persisted CIAM progressive profile with passwordless migration flag.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CiamProgressiveProfile {
    pub id: String,
    pub realm_id: String,
    pub user_id: String,
    pub profile_json: serde_json::Value,
    pub passwordless_migrated_at: Option<u64>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// A single-use password reset token constrained by device and delivery mailbox.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordResetToken {
    pub id: String,
    pub realm_id: String,
    pub user_id: String,
    pub token_hash: String,
    pub device_id: Option<String>,
    /// Digest of the exact delivery address. None means accounting only.
    pub recipient_hash: Option<String>,
    pub expires_at_epoch_seconds: u64,
    pub consumed_at_epoch_seconds: Option<u64>,
    pub created_at_epoch_seconds: u64,
}

impl PasswordResetToken {
    pub fn matches_recipient(&self, user: Option<&super::User>) -> bool {
        let Some(user) = user else { return false };
        self.realm_id == user.realm_id
            && self.user_id == user.id
            && user.email.as_deref().is_some_and(|address| {
                !address.trim().is_empty()
                    && self.recipient_hash.as_deref()
                        == Some(crate::util::sha256_base64url(address).as_str())
            })
    }

    /// Check a presented proof before password screening and again under the
    /// storage lock. Only the latter check authorizes credential replacement.
    pub fn verify_reset(
        &self,
        realm_id: &str,
        user_id: &str,
        token_hash: &str,
        device_id: Option<&str>,
        now: u64,
    ) -> QidResult<()> {
        if self.realm_id != realm_id || self.user_id != user_id {
            return Err(QidError::BadRequest {
                message: "owner_mismatch".into(),
            });
        }
        if self.consumed_at_epoch_seconds.is_some() {
            return Err(QidError::Conflict {
                message: "password reset token already consumed".into(),
            });
        }
        let message = if self.recipient_hash.is_none()
            || now < self.created_at_epoch_seconds
            || now > self.expires_at_epoch_seconds
        {
            Some("expired")
        } else if self.device_id.as_deref() != device_id {
            Some("device_mismatch")
        } else if !crate::util::constant_time_eq(token_hash, &self.token_hash) {
            Some("token_mismatch")
        } else {
            None
        };
        match message {
            Some(message) => Err(QidError::BadRequest {
                message: message.into(),
            }),
            None => Ok(()),
        }
    }

    pub fn validate(&self) -> QidResult<()> {
        if i64::try_from(self.expires_at_epoch_seconds).is_err()
            || self
                .consumed_at_epoch_seconds
                .is_some_and(|time| i64::try_from(time).is_err())
        {
            return Err(QidError::BadRequest {
                message: "password reset timestamp out of range".into(),
            });
        }
        require_non_empty("password reset id", &self.id)?;
        require_non_empty("password reset realm_id", &self.realm_id)?;
        require_non_empty("password reset user_id", &self.user_id)?;
        require_non_empty("password reset token_hash", &self.token_hash)?;
        if self.created_at_epoch_seconds == 0
            || self.expires_at_epoch_seconds <= self.created_at_epoch_seconds
        {
            return Err(QidError::BadRequest {
                message: "password reset expiry must be after creation".to_string(),
            });
        }
        if self
            .consumed_at_epoch_seconds
            .is_some_and(|consumed| consumed < self.created_at_epoch_seconds)
        {
            return Err(QidError::BadRequest {
                message: "password reset consumed_at must not be before creation".to_string(),
            });
        }
        Ok(())
    }
}
