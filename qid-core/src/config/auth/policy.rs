use super::*;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(default)]
    pub bundles: Vec<PolicyBundleConfig>,
    #[serde(default = "default_policy_decision")]
    pub default_decision: String,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            bundles: Vec::new(),
            default_decision: default_policy_decision(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundleConfig {
    pub name: String,
    pub source: String,
    #[serde(default = "default_bundle_mode")]
    pub mode: String,
}

fn default_bundle_mode() -> String {
    "enforce".to_string()
}

fn default_policy_decision() -> String {
    "deny".to_string()
}
