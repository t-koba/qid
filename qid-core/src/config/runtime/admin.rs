//! Admin configuration.

use super::*;

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    #[serde(default)]
    pub security: AdminSecurityConfig,
    #[serde(default = "default_false")]
    pub audit_fail_closed: bool,
}

impl AdminConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        self.security.validate()
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminSecurityConfig {
    #[serde(default = "default_true")]
    pub require_reason: bool,
    #[serde(default = "default_true")]
    pub require_step_up: bool,
    #[serde(default = "default_admin_required_acr")]
    pub required_acr: String,
    #[serde(default = "default_admin_required_amr")]
    pub required_amr: Vec<String>,
    #[serde(default = "default_admin_max_elevation_seconds")]
    pub max_elevation_seconds: u64,
    #[serde(default = "default_false")]
    pub require_approval: bool,
    #[serde(default = "default_admin_max_approval_age_seconds")]
    pub max_approval_age_seconds: u64,
    #[serde(default = "default_true")]
    pub breakglass_enabled: bool,
}

impl Default for AdminSecurityConfig {
    fn default() -> Self {
        Self {
            require_reason: default_true(),
            require_step_up: default_true(),
            required_acr: default_admin_required_acr(),
            required_amr: default_admin_required_amr(),
            max_elevation_seconds: default_admin_max_elevation_seconds(),
            require_approval: default_false(),
            max_approval_age_seconds: default_admin_max_approval_age_seconds(),
            breakglass_enabled: default_true(),
        }
    }
}

impl AdminSecurityConfig {
    fn validate(&self) -> QidResult<()> {
        if self.require_step_up {
            if self.required_acr.trim().is_empty() {
                return Err(QidError::Config {
                    message:
                        "admin.security.required_acr must not be empty when step-up is required"
                            .to_string(),
                });
            }
            if self.required_amr.is_empty() {
                return Err(QidError::Config {
                    message:
                        "admin.security.required_amr must not be empty when step-up is required"
                            .to_string(),
                });
            }
            for method in &self.required_amr {
                if method.trim().is_empty() {
                    return Err(QidError::Config {
                        message: "admin.security.required_amr must not contain empty values"
                            .to_string(),
                    });
                }
            }
        }
        if self.max_elevation_seconds == 0 {
            return Err(QidError::Config {
                message: "admin.security.max_elevation_seconds must be greater than zero"
                    .to_string(),
            });
        }
        if self.require_approval && self.max_approval_age_seconds == 0 {
            return Err(QidError::Config {
                message: "admin.security.max_approval_age_seconds must be greater than zero when approval is required"
                    .to_string(),
            });
        }
        Ok(())
    }
}

pub fn default_admin_required_acr() -> String {
    "phr".to_string()
}

pub fn default_admin_required_amr() -> Vec<String> {
    vec!["webauthn".to_string()]
}

fn default_admin_max_elevation_seconds() -> u64 {
    900
}

fn default_admin_max_approval_age_seconds() -> u64 {
    3600
}
