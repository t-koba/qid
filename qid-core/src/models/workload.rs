use serde::{Deserialize, Serialize};

use crate::error::{QidError, QidResult};

use super::validation::{require_lower_hex_sha256, require_non_empty};

/// A workload identity (SPIFFE-based).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkloadIdentity {
    pub id: String,
    pub realm_id: String,
    pub spiffe_id: String,
    pub description: Option<String>,
    pub trust_domain: String,
    pub authorities_json: serde_json::Value,
}

/// A short-lived mTLS certificate issued for a workload identity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadCertificate {
    pub id: String,
    pub realm_id: String,
    pub workload_id: String,
    pub spiffe_id: String,
    pub serial_number: String,
    pub x5t_s256: String,
    pub public_key_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csr_sha256: Option<String>,
    pub certificate_pem: String,
    pub issuer_key_ref: String,
    pub issued_at: u64,
    pub not_before: u64,
    pub not_after: u64,
    #[serde(default)]
    pub revoked_at: Option<u64>,
}

impl WorkloadCertificate {
    pub fn validate_workload_identity_binding(
        &self,
        workload: Option<(&str, &str)>,
    ) -> QidResult<()> {
        let Some((realm_id, spiffe_id)) = workload else {
            return Err(QidError::BadRequest {
                message: "workload certificate workload does not exist".into(),
            });
        };
        if self.realm_id != realm_id || self.spiffe_id != spiffe_id {
            return Err(QidError::BadRequest {
                message: "workload certificate identity does not match workload".into(),
            });
        }
        Ok(())
    }

    pub fn is_eligible_for(&self, workload: &WorkloadIdentity, now: u64) -> bool {
        self.realm_id == workload.realm_id
            && self.workload_id == workload.id
            && self.spiffe_id == workload.spiffe_id
            && self.revoked_at.is_none()
            && self.not_before <= now
            && now < self.not_after
    }

    pub fn validate(&self) -> QidResult<()> {
        require_non_empty("workload certificate id", &self.id)?;
        require_non_empty("workload certificate realm_id", &self.realm_id)?;
        require_non_empty("workload certificate workload_id", &self.workload_id)?;
        require_non_empty("workload certificate spiffe_id", &self.spiffe_id)?;
        require_non_empty("workload certificate serial_number", &self.serial_number)?;
        require_non_empty("workload certificate issuer_key_ref", &self.issuer_key_ref)?;
        require_lower_hex_sha256("workload certificate x5t_s256", &self.x5t_s256)?;
        require_lower_hex_sha256(
            "workload certificate public_key_sha256",
            &self.public_key_sha256,
        )?;
        if let Some(digest) = &self.csr_sha256 {
            require_lower_hex_sha256("workload certificate csr_sha256", digest)?;
        }
        if !self.certificate_pem.contains("BEGIN CERTIFICATE")
            || !self.certificate_pem.contains("END CERTIFICATE")
        {
            return Err(QidError::BadRequest {
                message: "workload certificate certificate_pem must contain a certificate"
                    .to_string(),
            });
        }
        if self.issued_at == 0 || self.not_before == 0 || self.not_after <= self.not_before {
            return Err(QidError::BadRequest {
                message: "workload certificate validity window is invalid".to_string(),
            });
        }
        if self
            .revoked_at
            .is_some_and(|revoked_at| revoked_at < self.issued_at)
        {
            return Err(QidError::BadRequest {
                message: "workload certificate revoked_at must not be before issued_at".to_string(),
            });
        }
        Ok(())
    }
}
