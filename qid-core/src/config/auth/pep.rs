use super::*;

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PepRegistrationsConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default)]
    pub registrations: Vec<PepRegistrationConfig>,
}

impl PepRegistrationsConfig {
    /// The registrations the realm serves.
    ///
    /// `enabled` is the switch that decides whether the realm serves its PEP
    /// registrations at all: a realm that leaves the switch off serves none of
    /// them, so the decision, assertion and AuthZEN endpoints never
    /// authenticate a PEP of that realm, and the PAR and OAuth mTLS paths
    /// never accept its PEP metadata.
    pub fn served(&self) -> &[PepRegistrationConfig] {
        if self.enabled {
            &self.registrations
        } else {
            &[]
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PepRegistrationConfig {
    pub name: String,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<PepCapabilityConfig>,
    #[serde(default)]
    pub assertion: ProxyAssertionConfig,
    #[serde(default)]
    pub decision: PepDecisionConfig,
    #[serde(default)]
    pub auth: PepRegistrationAuthConfig,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PepCapabilityConfig {
    pub effect: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PepRegistrationAuthConfig {
    #[serde(default)]
    pub active_method: PepAuthMethod,
    #[serde(default = "default_true")]
    pub replay_protection: bool,
    #[serde(default = "default_pep_auth_token_max_age_seconds")]
    pub token_max_age_seconds: u64,
    #[serde(default = "default_pep_auth_clock_skew_seconds")]
    pub clock_skew_seconds: u64,
}

impl Default for PepRegistrationAuthConfig {
    fn default() -> Self {
        Self {
            active_method: PepAuthMethod::default(),
            replay_protection: default_true(),
            token_max_age_seconds: default_pep_auth_token_max_age_seconds(),
            clock_skew_seconds: default_pep_auth_clock_skew_seconds(),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PepAuthMethod {
    #[default]
    BearerJwt,
    Mtls,
    HttpMessageSignatures,
}

fn default_pep_auth_token_max_age_seconds() -> u64 {
    300
}

fn default_pep_auth_clock_skew_seconds() -> u64 {
    30
}

impl PepRegistrationAuthConfig {
    pub(crate) fn validate(&self, realm_id: &str, registration_name: &str) -> QidResult<()> {
        // `clock_skew_seconds` is intentionally unconstrained: zero means
        // strict (no future tolerance) and any value is caller-selected
        // policy; consumers compare with saturating arithmetic.
        if self.token_max_age_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} PEP registration {registration_name} auth.token_max_age_seconds must be positive"
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProxyAssertionConfig {
    #[serde(default = "default_assertion_ttl_seconds")]
    pub ttl_seconds: u64,
}

impl ProxyAssertionConfig {
    pub(crate) fn validate(&self, realm_id: &str, registration_name: &str) -> QidResult<()> {
        if self.ttl_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} PEP registration {registration_name} assertion ttl_seconds must be positive"
                ),
            });
        }
        Ok(())
    }
}

impl Default for ProxyAssertionConfig {
    fn default() -> Self {
        Self {
            ttl_seconds: default_assertion_ttl_seconds(),
        }
    }
}

fn default_assertion_ttl_seconds() -> u64 {
    60
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PepDecisionConfig {
    #[serde(default = "default_pep_decision_fail_policy")]
    pub fail_policy: String,
    #[serde(default)]
    pub cache: PepDecisionCacheConfig,
}

impl Default for PepDecisionConfig {
    fn default() -> Self {
        Self {
            fail_policy: default_pep_decision_fail_policy(),
            cache: PepDecisionCacheConfig::default(),
        }
    }
}

fn default_pep_decision_fail_policy() -> String {
    "deny".to_string()
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PepDecisionCacheConfig {
    #[serde(default = "default_positive_ttl_seconds")]
    pub positive_ttl_seconds: u64,
    #[serde(default = "default_negative_ttl_seconds")]
    pub negative_ttl_seconds: u64,
}

impl Default for PepDecisionCacheConfig {
    fn default() -> Self {
        Self {
            positive_ttl_seconds: default_positive_ttl_seconds(),
            negative_ttl_seconds: default_negative_ttl_seconds(),
        }
    }
}

/// The class of a decision in the decision cache. A positive decision is a
/// stable or held outcome (allow, audit-only, quarantine) and is not
/// necessarily a grant; a negative one is refused or deferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionCacheClass {
    Positive,
    Negative,
}

impl PepDecisionCacheConfig {
    /// The lifetime, in milliseconds, the decision cache keeps a decision of
    /// the given class: a stable or held decision for `positive_ttl_seconds`,
    /// a refused or deferred one for `negative_ttl_seconds`. A lifetime of
    /// zero means the decision is not cached at all.
    pub fn ttl_ms(&self, class: DecisionCacheClass) -> u64 {
        let seconds = match class {
            DecisionCacheClass::Positive => self.positive_ttl_seconds,
            DecisionCacheClass::Negative => self.negative_ttl_seconds,
        };
        seconds.saturating_mul(1000)
    }
}

fn default_positive_ttl_seconds() -> u64 {
    30
}

fn default_negative_ttl_seconds() -> u64 {
    5
}
