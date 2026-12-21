use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Admin {
    pub id: String,
    pub tenant_id: String,
    pub subject: String,
    pub roles: Vec<String>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminElevation {
    pub id: String,
    pub tenant_id: String,
    pub admin_id: String,
    pub source_session_id: Option<String>,
    pub acr: Option<String>,
    pub amr: Vec<String>,
    pub elevation_expires_at: u64,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminApproval {
    pub id: String,
    pub tenant_id: String,
    pub approver_admin_id: String,
    pub target_admin_id: String,
    pub reason: Option<String>,
    pub approved_at: u64,
    pub expires_at: u64,
    pub consumed: bool,
}

impl AdminElevation {
    /// Validate stored provenance; assurance, roles and elevation policy remain
    /// the consumer's responsibility. Never substitute a different live session.
    pub fn source_session_is_valid(
        &self,
        admin: &Admin,
        session: &super::Session,
        user: &super::User,
        realm_tenant: Option<&str>,
        now: u64,
    ) -> bool {
        self.source_session_id
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty() && id == session.id)
            && self.admin_id == admin.id
            && self.tenant_id == admin.tenant_id
            && admin.subject == session.user_id
            && session.user_id == user.id
            && session.realm_id == user.realm_id
            && realm_tenant == Some(admin.tenant_id.as_str())
            && session.is_active(now)
    }
}

#[cfg(test)]
#[path = "admin/tests.rs"]
mod tests;
