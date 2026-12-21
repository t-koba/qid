//! IGA and ReBAC repository traits.

use async_trait::async_trait;
use qid_core::{error::QidResult, models::*};

#[async_trait]
pub trait IgaRepository: Send + Sync + 'static {
    async fn store_iga_entitlement(&self, entitlement: &IgaEntitlementRecord) -> QidResult<()>;
    async fn list_iga_entitlements(&self, tenant_id: &str) -> QidResult<Vec<IgaEntitlementRecord>>;
    async fn delete_iga_entitlement(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    async fn store_iga_access_package(&self, package: &IgaAccessPackageRecord) -> QidResult<()>;
    async fn list_iga_access_packages(
        &self,
        tenant_id: &str,
    ) -> QidResult<Vec<IgaAccessPackageRecord>>;
    async fn delete_iga_access_package(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    /// Store a tenant-owned request with a global ID; duplicate IDs return `Conflict`.
    /// Use the dedicated status and grant methods for later lifecycle changes.
    async fn store_iga_access_request(&self, request: &IgaAccessRequestRecord) -> QidResult<()>;
    async fn get_iga_access_request(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> QidResult<Option<IgaAccessRequestRecord>>;
    async fn update_iga_access_request_status(
        &self,
        tenant_id: &str,
        id: &str,
        status: &str,
    ) -> QidResult<()>;
    async fn list_iga_access_requests(
        &self,
        tenant_id: &str,
    ) -> QidResult<Vec<IgaAccessRequestRecord>>;
    /// Store an immutable tenant-owned approval with a global ID; duplicates return `Conflict`.
    async fn store_iga_approval(&self, approval: &IgaApprovalRecord) -> QidResult<()>;
    async fn list_iga_approvals(
        &self,
        tenant_id: &str,
        request_id: &str,
    ) -> QidResult<Vec<IgaApprovalRecord>>;
    /// Direct record storage; does not enforce request/entitlement uniqueness.
    async fn store_iga_access_grant(&self, grant: &IgaAccessGrantRecord) -> QidResult<()>;
    /// Atomically materialize a nonempty, complete grant set for one existing
    /// tenant/request/subject, matching its singleton entitlement or package
    /// snapshot, and require the request to be approved. Candidates must be
    /// non-revoked. Validate every candidate before effects; reject mixed scopes,
    /// duplicate IDs/entitlements, and malformed or inconsistent incumbents.
    /// Under a repository serialization boundary, insert only missing bindings
    /// (tenant, request, subject, entitlement). Preserve incumbents exactly,
    /// including revoked/expired records, IDs, expiry and approval evidence.
    /// Return only inserted records, in candidate order; complete replay is
    /// empty. Failure leaves no partial set (Immediate file mode also restores
    /// the prior store on persistence failure; Interval mode marks memory dirty).
    /// This guarantee applies to this operation, not concurrent direct stores.
    async fn ensure_iga_access_grants(
        &self,
        candidates: &[IgaAccessGrantRecord],
    ) -> QidResult<Vec<IgaAccessGrantRecord>>;

    async fn list_iga_access_grants(
        &self,
        tenant_id: &str,
        subject: Option<&str>,
    ) -> QidResult<Vec<IgaAccessGrantRecord>>;
    async fn revoke_iga_access_grant(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    async fn store_iga_jit_privilege_grant(
        &self,
        grant: &IgaJitPrivilegeGrantRecord,
    ) -> QidResult<()>;
    async fn list_iga_jit_privilege_grants(
        &self,
        tenant_id: &str,
        subject: Option<&str>,
    ) -> QidResult<Vec<IgaJitPrivilegeGrantRecord>>;
    async fn revoke_iga_jit_privilege_grant(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    async fn store_iga_access_review_campaign(
        &self,
        campaign: &IgaAccessReviewCampaignRecord,
    ) -> QidResult<()>;
    async fn get_iga_access_review_campaign(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> QidResult<Option<IgaAccessReviewCampaignRecord>>;
    async fn list_iga_access_review_campaigns(
        &self,
        tenant_id: &str,
    ) -> QidResult<Vec<IgaAccessReviewCampaignRecord>>;
    /// Close a tenant-scoped access-review campaign.
    /// Returns `true` when a matching campaign existed (now closed, idempotent
    /// for an already-closed campaign) and `false` when no tenant-scoped
    /// campaign exists. Absent and other-tenant IDs are indistinguishable.
    async fn close_iga_access_review_campaign(&self, tenant_id: &str, id: &str) -> QidResult<bool>;
    /// Store an immutable IGA access review decision with a global ID.
    /// Reusing an ID returns `Conflict` and leaves the incumbent decision unchanged.
    async fn store_iga_access_review_decision(
        &self,
        decision: &IgaAccessReviewDecisionRecord,
    ) -> QidResult<()>;
    async fn list_iga_access_review_decisions(
        &self,
        tenant_id: &str,
        campaign_id: &str,
    ) -> QidResult<Vec<IgaAccessReviewDecisionRecord>>;
    /// Store an immutable IGA certification with a global ID.
    /// Reusing an ID returns `Conflict` and leaves the incumbent certification unchanged.
    async fn store_iga_certification(
        &self,
        certification: &IgaCertificationRecord,
    ) -> QidResult<()>;
    async fn list_iga_certifications(
        &self,
        tenant_id: &str,
        certification_type: Option<&str>,
    ) -> QidResult<Vec<IgaCertificationRecord>>;
    /// Store an IGA finding with a global ID; duplicate IDs return `Conflict`; `resolve_iga_finding` is the tenant-scoped monotonic resolution transition (unknown/foreign IDs are a safe no-op).
    async fn store_iga_finding(&self, finding: &IgaFindingRecord) -> QidResult<()>;
    async fn list_iga_findings(
        &self,
        tenant_id: &str,
        finding_type: Option<&str>,
    ) -> QidResult<Vec<IgaFindingRecord>>;
    async fn resolve_iga_finding(&self, tenant_id: &str, id: &str) -> QidResult<()>;
}
