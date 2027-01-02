use super::*;

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionConfig {
    #[serde(default)]
    pub browser: BrowserSessionConfig,
    #[serde(default)]
    pub refresh_tokens: RefreshTokenConfig,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BrowserSessionConfig {
    #[serde(default = "default_cookie_name")]
    pub cookie_name: String,
    #[serde(default = "default_same_site")]
    pub same_site: String,
    #[serde(default = "default_idle_timeout_minutes")]
    pub idle_timeout_minutes: u64,
    #[serde(default = "default_absolute_timeout_hours")]
    pub absolute_timeout_hours: u64,
}

impl Default for BrowserSessionConfig {
    fn default() -> Self {
        Self {
            cookie_name: default_cookie_name(),
            same_site: default_same_site(),
            idle_timeout_minutes: default_idle_timeout_minutes(),
            absolute_timeout_hours: default_absolute_timeout_hours(),
        }
    }
}

fn default_cookie_name() -> String {
    "__Host-qid".to_string()
}

fn default_same_site() -> String {
    "Lax".to_string()
}

fn default_idle_timeout_minutes() -> u64 {
    30
}

fn default_absolute_timeout_hours() -> u64 {
    12
}

impl BrowserSessionConfig {
    /// Both values are written into the session cookie's Set-Cookie header, so
    /// each must be one token: an embedded separator could add cookie
    /// attributes the operator never configured.
    pub(crate) fn validate(&self, realm_id: &str) -> QidResult<()> {
        if !self.cookie_name.starts_with("__Host-")
            || !crate::util::is_cookie_name_token(&self.cookie_name)
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} sessions.browser.cookie_name must be an RFC 10025 cookie-name token with the case-sensitive __Host- prefix"
                ),
            });
        }
        if !matches!(self.same_site.as_str(), "Strict" | "Lax" | "None") {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} sessions.browser.same_site must be Strict, Lax or None (got {:?})",
                    self.same_site
                ),
            });
        }
        if self.idle_timeout_minutes == 0 || self.absolute_timeout_hours == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} sessions.browser.idle_timeout_minutes and absolute_timeout_hours must be positive"
                ),
            });
        }
        Ok(())
    }
}
