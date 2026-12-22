use super::*;

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FedCmProtocolConfig {
    #[serde(default)]
    pub enabled: bool,
}
