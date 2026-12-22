use super::*;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PasskeyConfig {
    /// Absent: none attestation. Present: require operator-trusted packed enrollment.
    #[serde(default)]
    pub attestation: Option<PackedAttestationPolicy>,
    /// Advertise WebAuthn before password in OIDC login choices (advisory only).
    #[serde(default = "default_false")]
    pub preferred: bool,
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default)]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub rp_origin: Option<String>,
    #[serde(default = "default_passkey_rp_name")]
    pub rp_name: String,
    /// Require every passkey ceremony (registration and both assertion
    /// flows) to establish user verification: browsers are asked with
    /// `userVerification: "required"` and the server rejects a ceremony
    /// whose authenticator data lacks the UV flag. Default `false` keeps
    /// the previous `preferred` behavior.
    #[serde(default = "default_false")]
    pub require_user_verification: bool,
}

impl Default for PasskeyConfig {
    fn default() -> Self {
        Self {
            attestation: None,
            enabled: default_false(),
            preferred: default_false(),
            rp_id: None,
            rp_origin: None,
            rp_name: default_passkey_rp_name(),
            require_user_verification: default_false(),
        }
    }
}

fn default_passkey_rp_name() -> String {
    "qid".to_string()
}
