//! OAuth 2.0 Grant Management API.

use qid_core::error::{QidError, QidResult};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Grant {
    pub id: String,
    pub client_id: String,
    pub subject: String,
    pub resource: Option<String>,
    pub scopes: Vec<String>,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub revoked: bool,
}

pub fn filter_grants_by_client(grants: &[Grant], client_id: &str) -> Vec<Grant> {
    grants
        .iter()
        .filter(|g| g.client_id == client_id)
        .cloned()
        .collect()
}

pub fn revoke_grant(grants: &mut [Grant], grant_id: &str) -> QidResult<()> {
    let grant = grants
        .iter_mut()
        .find(|g| g.id == grant_id)
        .ok_or_else(|| QidError::NotFound {
            resource: format!("grant {grant_id}"),
        })?;
    grant.revoked = true;
    Ok(())
}

#[cfg(test)]
#[path = "grant_management/tests.rs"]
mod tests;
