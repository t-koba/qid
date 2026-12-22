use super::*;

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CiamProtocolConfig {
    #[serde(default)]
    pub consent: bool,
    #[serde(default)]
    pub progressive_profile: bool,
    #[serde(default)]
    pub identity_proofing: bool,
    #[serde(default)]
    pub attestation: AttestationPolicy,
    #[serde(default)]
    pub privacy_dashboard: bool,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AttestationPolicy {
    pub trusted_admin_ids: Vec<String>,
    pub release_client_ids: Vec<String>,
    pub allowed_frameworks: Vec<String>,
    pub allowed_claims: Vec<String>,
}

impl AttestationPolicy {
    pub(crate) fn validate(&self, realm: &str) -> QidResult<()> {
        for (field, names) in [
            ("trusted_admin_ids", &self.trusted_admin_ids),
            ("release_client_ids", &self.release_client_ids),
            ("allowed_frameworks", &self.allowed_frameworks),
            ("allowed_claims", &self.allowed_claims),
        ] {
            let mut seen = HashSet::new();
            if names.iter().any(|name| {
                !crate::identity_assurance::valid_name(name)
                    || (field == "allowed_claims" && name == "time")
                    || !seen.insert(name)
            }) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm} protocols.ciam.attestation.{field} contains an invalid, reserved or duplicate name"
                    ),
                });
            }
        }
        Ok(())
    }
}
