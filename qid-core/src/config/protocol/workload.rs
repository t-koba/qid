use super::*;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct WorkloadProtocolConfig {
    /// Opt-in qid workload-JWT EST subset; requires JWT-SVID, X.509-SVID and a CA.
    pub est: bool,
    pub max_csr_bytes: usize,
    pub jwt_svid_default_ttl_seconds: u64,
    pub jwt_svid_min_ttl_seconds: u64,
    pub jwt_svid_max_ttl_seconds: u64,
    pub x509_default_ttl_seconds: u64,
    pub x509_min_ttl_seconds: u64,
    pub x509_max_ttl_seconds: u64,
    pub spiffe_workload_api: bool,
    pub x509_svid: bool,
    pub jwt_svid: bool,
    pub short_lived_credentials: bool,
    pub rats_eat: bool,
    pub token_exchange: bool,
    pub workload_ca_key_ref: Option<String>,
}

impl Default for WorkloadProtocolConfig {
    fn default() -> Self {
        Self {
            est: false,
            max_csr_bytes: 16_384,
            jwt_svid_default_ttl_seconds: 3600,
            jwt_svid_min_ttl_seconds: 0,
            jwt_svid_max_ttl_seconds: 86_400,
            x509_default_ttl_seconds: 3600,
            x509_min_ttl_seconds: 60,
            x509_max_ttl_seconds: 3600,
            spiffe_workload_api: false,
            x509_svid: false,
            jwt_svid: false,
            short_lived_credentials: false,
            rats_eat: false,
            token_exchange: false,
            workload_ca_key_ref: None,
        }
    }
}

impl WorkloadProtocolConfig {
    pub(crate) fn validate(&self, realm: &str) -> QidResult<()> {
        if self.est
            && (!self.jwt_svid
                || !self.x509_svid
                || self
                    .workload_ca_key_ref
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty()))
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm} EST requires jwt_svid, x509_svid and workload_ca_key_ref"
                ),
            });
        }
        for (kind, default, min, max) in [
            (
                "jwt_svid",
                self.jwt_svid_default_ttl_seconds,
                self.jwt_svid_min_ttl_seconds,
                self.jwt_svid_max_ttl_seconds,
            ),
            (
                "x509",
                self.x509_default_ttl_seconds,
                self.x509_min_ttl_seconds,
                self.x509_max_ttl_seconds,
            ),
        ] {
            let x509_min_invalid = kind == "x509" && min == 0;
            if default == 0 || min > default || default > max || x509_min_invalid {
                let x509_bounds = if kind == "x509" {
                    "; X.509 minimum must be positive".to_string()
                } else {
                    String::new()
                };
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm} protocols.workload.{kind} TTL policy requires a positive default and min <= default <= max{x509_bounds}"
                    ),
                });
            }
        }
        Ok(())
    }
}
