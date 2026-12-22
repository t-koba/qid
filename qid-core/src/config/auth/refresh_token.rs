use super::*;

/// The only refresh-token reuse mode the product implements: presenting a
/// superseded token revokes the whole token family.
pub const REFRESH_REUSE_DETECTION_REVOKE_FAMILY: &str = "revoke_family";

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RefreshTokenConfig {
    #[serde(default = "default_true")]
    pub rotation: bool,
    #[serde(default)]
    pub reuse_detection: Option<String>,
}

impl Default for RefreshTokenConfig {
    fn default() -> Self {
        Self {
            rotation: default_true(),
            reuse_detection: None,
        }
    }
}

impl RefreshTokenConfig {
    /// The refresh path always rotates the token on every use, and a
    /// superseded or concurrently redeemed token always revokes the whole
    /// family. A configured setting may only state that behaviour: rotation
    /// cannot be turned off, and a reuse-detection mode must be the one the
    /// product enforces.
    pub(crate) fn validate(&self, realm_id: &str) -> QidResult<()> {
        if !self.rotation {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} sessions.refresh_tokens.rotation cannot be disabled: \
                     the refresh path always rotates the token on every use"
                ),
            });
        }
        let Some(mode) = self.reuse_detection.as_deref() else {
            return Ok(());
        };
        if mode != REFRESH_REUSE_DETECTION_REVOKE_FAMILY {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} sessions.refresh_tokens.reuse_detection must be \
                     {REFRESH_REUSE_DETECTION_REVOKE_FAMILY} (got {mode})"
                ),
            });
        }
        Ok(())
    }
}
