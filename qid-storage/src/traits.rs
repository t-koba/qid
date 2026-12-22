//! Domain-specific repository traits.
//!
//! `Repository` is a convenience supertrait that aggregates all domain traits.
//! New storage backends only need to implement the domain traits; `Repository`
//! is derived automatically.

use async_trait::async_trait;
use qid_core::{
    error::{QidError, QidResult},
    models::*,
    tenant::RealmId,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SsfStreamRecord {
    pub realm_id: String,
    pub stream_id: String,
    pub delivery_json: serde_json::Value,
    pub events_requested: Vec<String>,
    pub outbound_transmission: bool,
    pub transmitter_issuer: String,
    pub transmitter_jwks_json: serde_json::Value,
    pub transmitter_alg: String,
    pub audience: String,
    pub status: String,
    pub created_at: u64,
    pub updated_at: u64,
}

fn default_scim_device_active() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScimDeviceRecord {
    pub id: String,
    pub realm_id: String,
    #[serde(default = "default_scim_device_active")]
    pub active: bool,
    #[serde(default)]
    pub external_id: Option<String>,
    pub display_name: Option<String>,
    #[serde(default)]
    pub mud_url: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub os: Option<String>,
    pub os_version: Option<String>,
    pub last_seen: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScimEventSubscriptionRecord {
    pub id: String,
    pub realm_id: String,
    pub callback_url: String,
    pub event_types: Vec<String>,
    pub enabled: bool,
    pub created_at: u64,
}

/// One realm-scoped OIDC back-channel logout notification awaiting delivery.
/// The signed JWT is deliberately not stored; the dispatcher signs these fixed
/// claims on each attempt and never extends the original expiration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcLogoutDeliveryRecord {
    pub id: String,
    pub realm_id: String,
    pub session_id: String,
    pub client_registration_id: String,
    pub client_id: String,
    pub callback_uri: String,
    pub issuer: String,
    pub jti: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Next retry time, or the lease expiry while claimed.
    pub available_at: u64,
    pub attempts: u32,
    pub lease_until: Option<u64>,
    pub lease_token: Option<String>,
}

/// Outcome of atomically admitting an OIDC logout for a browser session.
#[derive(Debug, Clone)]
pub enum OidcLogoutRevocationResult {
    /// The live session was revoked and its callback intents were committed.
    Revoked(Box<Session>),
    /// The live session was revoked, but the back-channel callback batch was
    /// not admitted because it would exceed the realm queue limit. None of the
    /// batch was queued and the existing queue is unchanged.
    RevokedDeliveriesNotAdmitted(Box<Session>),
    /// The session was missing, foreign, or already revoked.
    SessionUnavailable,
    /// Token-family membership changed since the caller built the recipients.
    ParticipantsChanged,
}

impl OidcLogoutRevocationResult {
    pub fn is_revoked(&self) -> bool {
        matches!(
            self,
            Self::Revoked(_) | Self::RevokedDeliveriesNotAdmitted(_)
        )
    }

    pub fn is_session_unavailable(&self) -> bool {
        matches!(self, Self::SessionUnavailable)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SiemDeliveryStatus {
    Pending,
    Delivered,
    Dead,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SiemDeliveryRecord {
    pub id: String,
    pub realm_id: Option<String>,
    pub endpoint_url: String,
    pub payload_json: serde_json::Value,
    pub attempts: u32,
    pub next_retry_at: Option<u64>,
    pub status: SiemDeliveryStatus,
    pub last_error: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

mod identity;
pub use identity::*;

/// Metering data from a validated DCR initial access token, never the token itself.
///
/// The fingerprint is a domain-separated SHA-256 over the realm, the verified
/// issuer, and the exact verified `jti`; it alone is the quota key, independent
/// of `exp`. Neither bearer bytes nor the raw `jti` are persisted. `expires_at`
/// (the token `exp`) is separate mutable retention metadata extended to the max
/// observed valid `exp` for the fingerprint, while the registration
/// count is shared across all `exp` variants. Fresh grants need a unique `jti`,
/// while equivalent valid JWT header/signature encodings of the same
/// claims/`jti` share one quota entry. When the per-realm cap is absent there is
/// no metering and no `jti` is required.
mod oauth;
pub use oauth::*;

#[async_trait]
pub trait VcRepository: Send + Sync + 'static {
    /// Persist a credential status, assigning its per-issuer status list index.
    ///
    /// When `status.status_list_index` is `None`, the backend assigns the next
    /// index for `status.issuer` (0 for a new issuer, otherwise one past the
    /// highest index that issuer holds) atomically with the insert, and that
    /// assigned value is what gets persisted; callers read it back via `get`.
    /// An explicit index is stored as given. Records are insert-only: storing
    /// an existing `credential_id` fails without allocating an index.
    async fn store_vc_credential_status(&self, status: &VcCredentialStatusRecord) -> QidResult<()>;
    async fn get_vc_credential_status(
        &self,
        credential_id: &str,
    ) -> QidResult<Option<VcCredentialStatusRecord>>;
    async fn revoke_vc_credential(
        &self,
        credential_id: &str,
        reason: &str,
        revoked_at: u64,
    ) -> QidResult<()>;
    /// All status records for one issuer, ordered by `status_list_index`
    /// ascending. Records without an index sort last, ordered by `issued_at`
    /// then `credential_id` for determinism.
    async fn list_vc_credential_statuses_by_issuer(
        &self,
        issuer: &str,
    ) -> QidResult<Vec<VcCredentialStatusRecord>>;
}

#[async_trait]
pub trait ServiceAccountRepository: Send + Sync + 'static {
    async fn create_service_account(&self, sa: &ServiceAccount) -> QidResult<()>;
    async fn get_service_account_by_client_id(
        &self,
        realm_id: &str,
        client_id: &str,
    ) -> QidResult<Option<ServiceAccount>>;
    async fn list_service_accounts(&self, realm_id: &str) -> QidResult<Vec<ServiceAccount>> {
        self.list_service_accounts_page(realm_id, 0, usize::MAX)
            .await
    }
    /// Up to `limit` canonical realm IDs in byte order, strictly after `after_id`.
    async fn list_service_account_ids_after(
        &self,
        realm_id: &str,
        after_id: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>>;
    /// Distinct nonblank aliases in byte order, strictly after `after_id`, up to `limit`.
    async fn list_service_account_client_ids_after(
        &self,
        realm_id: &str,
        after_id: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<String>>;
    async fn list_service_accounts_page(
        &self,
        realm_id: &str,
        offset: usize,
        limit: usize,
    ) -> QidResult<Vec<ServiceAccount>>;
    async fn delete_service_account(&self, realm: Option<&str>, id: &str) -> QidResult<()>;
}

#[async_trait]
pub trait PolicyRepository: Send + Sync + 'static {
    /// Create a policy bundle.
    ///
    /// A bundle ID names one bundle globally and a name names one bundle in
    /// a realm; either taken key is `Conflict` and the incumbent is unchanged.
    async fn create_policy_bundle(&self, bundle: &PolicyBundle) -> QidResult<()>;
    /// Return the sole active bundle, `None` if absent, or `Conflict` if ambiguous; never mutate.
    async fn get_active_policy_bundle(&self, realm_id: &RealmId)
    -> QidResult<Option<PolicyBundle>>;
    async fn list_policy_bundles(&self, realm_id: &RealmId) -> QidResult<Vec<PolicyBundle>>;
    async fn delete_policy_bundle(&self, id: &str) -> QidResult<()>;
}

#[async_trait]
pub trait AuditRepository: Send + Sync + 'static {
    async fn append_audit_event(&self, event: &AuditEvent) -> QidResult<()>;
    async fn list_audit_events(
        &self,
        realm_id: Option<&RealmId>,
        limit: usize,
    ) -> QidResult<Vec<AuditEvent>>;
    /// Return all events in the realm (or all realms for `None`), oldest first.
    /// This uncapped snapshot is for retention archiving, not recent-event exports.
    async fn audit_retention_snapshot(
        &self,
        realm_id: Option<&RealmId>,
    ) -> QidResult<Vec<AuditEvent>>;
    async fn verify_audit_chain(
        &self,
        realm_id: Option<&RealmId>,
    ) -> QidResult<AuditChainVerification>;
    async fn set_audit_retention_config(&self, config: &AuditRetentionConfig) -> QidResult<()>;
    async fn get_audit_retention_config(
        &self,
        realm_id: Option<&RealmId>,
    ) -> QidResult<Option<AuditRetentionConfig>>;
    async fn plan_audit_retention(
        &self,
        realm_id: Option<&RealmId>,
        now_epoch: u64,
    ) -> QidResult<Option<AuditRetentionEnforcementPlan>>;
}

#[async_trait]
pub trait DeviceRepository: Send + Sync + 'static {
    async fn register_device(&self, device: &Device) -> QidResult<()>;
    async fn get_device(&self, device_id: &str) -> QidResult<Option<Device>>;
    async fn get_user_devices(&self, user_id: &str) -> QidResult<Vec<Device>>;
    /// Set only a newer `last_seen_at` when ID, realm and user match atomically.
    /// Missing IDs and foreign owners are silent no-ops.
    async fn update_device_last_seen(&self, device: &Device) -> QidResult<()>;
}

mod scim;

pub use scim::*;
pub(crate) use scim::{AuxScimRow, scim_type_windows};

#[async_trait]
pub trait FedCmRepository: Send + Sync + 'static {
    async fn store_fedcm_identity(&self, identity: &FedCmIdentity) -> QidResult<()>;
    async fn get_fedcm_identities(
        &self,
        realm_id: &RealmId,
        account_id: &str,
    ) -> QidResult<Vec<FedCmIdentity>>;
    async fn delete_fedcm_identity(&self, id: &str) -> QidResult<()>;
}

mod ciam;
pub use ciam::*;

#[async_trait]
pub trait WorkloadRepository: Send + Sync + 'static {
    /// Create or update a workload identity for its realm and SPIFFE ID.
    /// A global ID collision with another identity returns `Conflict`; a SPIFFE ID
    /// already registered in the realm is refused. Neither changes the incumbent.
    async fn create_workload_identity(&self, wi: &WorkloadIdentity) -> QidResult<()>;
    async fn get_workload_identity_by_spiffe(
        &self,
        realm_id: &RealmId,
        spiffe_id: &str,
    ) -> QidResult<Option<WorkloadIdentity>>;
    async fn list_workload_identities(
        &self,
        realm_id: &RealmId,
    ) -> QidResult<Vec<WorkloadIdentity>>;
    /// Delete the workload identity of one realm.
    /// An identity that belongs to another realm, or an unknown ID, is `NotFound`.
    async fn delete_workload_identity(&self, realm_id: &RealmId, id: &str) -> QidResult<()>;
    /// Create or update a certificate only for its incumbent realm/workload/SPIFFE binding;
    /// a global ID collision with another identity returns `Conflict` without changing it.
    async fn store_workload_certificate(&self, certificate: &WorkloadCertificate) -> QidResult<()>;
    async fn list_workload_certificates(
        &self,
        realm_id: &RealmId,
        workload_id: Option<&str>,
    ) -> QidResult<Vec<WorkloadCertificate>>;
    async fn has_eligible_cert(&self, workload: &WorkloadIdentity, now: u64) -> QidResult<bool>;
    /// Set or replace `revoked_at` only when it is not earlier than `issued_at`.
    /// Invalid timestamps do not mutate the record; unknown or foreign-realm IDs are `NotFound`.
    async fn revoke_workload_certificate(
        &self,
        realm_id: &RealmId,
        id: &str,
        revoked_at: u64,
    ) -> QidResult<()>;
}

#[async_trait]
pub trait SaasRepository: Send + Sync + 'static {
    async fn list_saas_tenant_ids(&self) -> QidResult<Vec<String>>;
    /// Create or update a domain only under its incumbent tenant owner; a global ID
    /// collision with another tenant returns Conflict without modifying the domain.
    async fn store_custom_domain(&self, domain: &CustomDomain) -> QidResult<()>;
    async fn list_custom_domains(&self, tenant_id: &str) -> QidResult<Vec<CustomDomain>>;
    async fn delete_custom_domain(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    /// Create or update a brand only under its incumbent tenant owner; a global ID
    /// collision with another tenant returns Conflict without modifying the brand.
    async fn store_ciam_brand(&self, brand: &CiamBrand) -> QidResult<()>;
    async fn list_ciam_brands(&self, tenant_id: &str) -> QidResult<Vec<CiamBrand>>;
    async fn delete_ciam_brand(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    /// Create an entry with a globally unique ID; duplicate IDs return Conflict
    /// without changing the existing entry.
    async fn store_app_catalog_entry(&self, entry: &AppCatalogEntry) -> QidResult<()>;
    async fn list_app_catalog_entries(&self, tenant_id: &str) -> QidResult<Vec<AppCatalogEntry>>;
    async fn delete_app_catalog_entry(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    /// Create a connector with a globally unique ID; duplicate IDs return `Conflict`
    /// without changing the incumbent connector or its app-catalog references.
    async fn store_marketplace_connector(&self, connector: &MarketplaceConnector) -> QidResult<()>;
    async fn list_marketplace_connectors(
        &self,
        tenant_id: &str,
    ) -> QidResult<Vec<MarketplaceConnector>>;
    async fn delete_marketplace_connector(&self, tenant_id: &str, id: &str) -> QidResult<()>;
    /// Create an event with a globally unique ID; duplicate IDs return `Conflict`
    /// without changing recorded usage. Idempotency keys remain unique per tenant.
    async fn store_usage_billing_event(&self, event: &UsageBillingEvent) -> QidResult<()>;
    async fn list_usage_billing_events(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> QidResult<Vec<UsageBillingEvent>>;
    /// Create a pack with a globally unique ID; duplicate IDs return `Conflict`
    /// without changing the incumbent pack or its listing.
    async fn store_compliance_evidence_pack(&self, pack: &ComplianceEvidencePack) -> QidResult<()>;
    async fn list_compliance_evidence_packs(
        &self,
        tenant_id: &str,
    ) -> QidResult<Vec<ComplianceEvidencePack>>;
    /// Create or update a delegated admin only under its incumbent tenant owner; a
    /// global ID collision with another tenant returns Conflict without modifying
    /// the grant.
    async fn store_delegated_tenant_admin(&self, admin: &DelegatedTenantAdmin) -> QidResult<()>;
    async fn list_delegated_tenant_admins(
        &self,
        tenant_id: &str,
    ) -> QidResult<Vec<DelegatedTenantAdmin>>;
    async fn revoke_delegated_tenant_admin(&self, tenant_id: &str, id: &str) -> QidResult<()>;
}

mod iga;
pub use iga::*;

#[async_trait]
pub trait RebacRepository: Send + Sync + 'static {
    /// Create a unique six-field tuple; duplicates return `Conflict` and leave
    /// the incumbent, including its creation timestamp, unchanged.
    async fn create_relationship_tuple(&self, tuple: &RelationshipTuple) -> QidResult<()>;
    async fn delete_relationship_tuple(&self, tuple: &RelationshipTuple) -> QidResult<()>;
    async fn list_relationship_tuples(
        &self,
        namespace: &str,
        object_id: &str,
        relation: Option<&str>,
    ) -> QidResult<Vec<RelationshipTuple>> {
        self.list_relationship_tuples_bounded(namespace, object_id, relation, usize::MAX)
            .await
    }
    /// Clone/fetch at most `limit` matching tuples, ordered by creation time.
    /// A bounded subset need not be the earliest tuples; use only if it fits.
    async fn list_relationship_tuples_bounded(
        &self,
        namespace: &str,
        object_id: &str,
        relation: Option<&str>,
        limit: usize,
    ) -> QidResult<Vec<RelationshipTuple>>;
    async fn list_relationship_tuples_by_subject(
        &self,
        namespace: &str,
        object_id: &str,
        relation: &str,
        subject_namespace: &str,
        subject_id: &str,
        subject_relation: Option<&str>,
    ) -> QidResult<Vec<RelationshipTuple>>;
}

#[async_trait]
pub trait AdminRepository: Send + Sync + 'static {
    async fn get_admin(&self, tenant_id: &str, subject: &str) -> QidResult<Option<Admin>>;
    async fn get_admin_by_id(&self, id: &str) -> QidResult<Option<Admin>>;
    async fn upsert_admin(&self, admin: &Admin) -> QidResult<()>;
    async fn get_admin_elevation(&self, id: &str) -> QidResult<Option<AdminElevation>>;
    /// Create-only insert; expiry reclamation is a separate bounded operation.
    async fn store_admin_elevation(&self, elevation: &AdminElevation) -> QidResult<()>;
    /// Delete at most `limit` elevations expiring at or before `now` (inclusive).
    async fn cleanup_expired_admin_elevations(&self, now: u64, limit: u32) -> QidResult<u64>;
    async fn get_admin_approval(&self, id: &str) -> QidResult<Option<AdminApproval>>;
    async fn store_admin_approval(&self, approval: &AdminApproval) -> QidResult<()>;
    async fn consume_admin_approval_if_unconsumed(&self, id: &str) -> QidResult<bool>;
}

mod delivery;
pub use delivery::*;

/// Aggregate trait implemented automatically by any type that implements all
/// domain-specific repository traits.
pub trait Repository:
    RealmRepository
    + UserRepository
    + ClientRepository
    + SessionRepository
    + TokenRepository
    + CredentialRepository
    + VcRepository
    + ServiceAccountRepository
    + PolicyRepository
    + AuditRepository
    + DeviceRepository
    + ScimRepository
    + FedCmRepository
    + CiamRepository
    + PushRepository
    + OidcContinuationRepository
    + SamlRepository
    + WorkloadRepository
    + SaasRepository
    + IgaRepository
    + RebacRepository
    + AdminRepository
    + SsfRepository
    + SiemDeliveryRepository
    + OidcLogoutDeliveryRepository
    + Send
    + Sync
    + 'static
{
}

impl<T> Repository for T where
    T: RealmRepository
        + UserRepository
        + ClientRepository
        + SessionRepository
        + TokenRepository
        + CredentialRepository
        + VcRepository
        + ServiceAccountRepository
        + PolicyRepository
        + AuditRepository
        + DeviceRepository
        + ScimRepository
        + FedCmRepository
        + CiamRepository
        + PushRepository
        + OidcContinuationRepository
        + SamlRepository
        + WorkloadRepository
        + SaasRepository
        + IgaRepository
        + RebacRepository
        + AdminRepository
        + SsfRepository
        + SiemDeliveryRepository
        + OidcLogoutDeliveryRepository
        + Send
        + Sync
        + 'static
{
}

/// What a client id names among the realms a deployment serves.
#[derive(Debug)]
pub enum ClientLookup {
    /// Exactly one client carries the id.
    Found(Box<Client>),
    /// No client carries the id.
    Unknown,
    /// More than one client carries the id, so the id names no single
    /// client and no request can be served for it.
    Ambiguous,
}

/// Look a client id up among the realms a deployment serves.
///
/// One read answers the client id in every named realm, and no other realm
/// is read. The id names one client, no client, or more than one; each
/// path words its own refusal of the last two.
pub async fn lookup_client_across_realms<R: ClientRepository + ?Sized>(
    repo: &R,
    realm_ids: &[RealmId],
    client_id: &str,
) -> QidResult<ClientLookup> {
    let clients = repo.find_clients_by_client_id(realm_ids, client_id).await?;
    Ok(match clients.as_slice() {
        [client] => ClientLookup::Found(Box::new(client.clone())),
        [] => ClientLookup::Unknown,
        _ => ClientLookup::Ambiguous,
    })
}

/// Refuse a client id another served realm already holds.
///
/// The request paths resolve the client of a request across the realms the
/// deployment serves and serve no request that names a client id two of
/// them hold, so a creation path asks this before it writes. The refusal
/// names the realm that holds the id. A realm the deployment does not
/// serve holds no client of a request, so an id it carries is no
/// ambiguity.
pub async fn ensure_client_id_unambiguous<R: ClientRepository + ?Sized>(
    repo: &R,
    served_realm_ids: &[RealmId],
    client_id: &str,
    target_realm: &RealmId,
) -> QidResult<()> {
    if !served_realm_ids.iter().any(|realm| realm == target_realm) {
        return Ok(());
    }
    let holders = repo
        .find_clients_by_client_id(served_realm_ids, client_id)
        .await?;
    if let Some(holder) = holders
        .iter()
        .find(|client| client.realm_id != target_realm.as_str())
    {
        return Err(QidError::Conflict {
            message: format!(
                "client id {client_id} already exists in realm {}",
                holder.realm_id
            ),
        });
    }
    Ok(())
}

/// Durable push-MFA state, not a signature verifier or delivery adapter.
///
/// IDs are globally unique within each record kind, immutable and never upserted.
/// A registration ID is also its eventual authenticator ID; revocation retains a
/// tombstone and cannot be undone. Only proof completion enrolls an authenticator.
/// One lifecycle row replaces pending state on enrollment, discarding proof verifiers.
///
/// Before creating a registration the service must authorize recent account-bound
/// reauthentication (including required step-up), validate the candidate public key,
/// then persist pending state and deliver a fresh nonce to its destination.
/// Before passing `verified = true`
/// or `Some(decision)`, it MUST verify the signature with the bound key and exact
/// realm, user, purpose, challenge/transaction ID, nonce, authenticator/destination
/// binding and (for login) decision claims. Check the nonce against the stored
/// SHA-256 verifier. Registration and login signatures must be domain-separated.
/// Provider acceptance is not proof. Store only nonce/browser SHA-256 verifiers.
///
/// Pass the immutable record read for that verification as `expected`; storage
/// checks every immutable field against the current row. Mutable state in that
/// snapshot is ignored, so parallel bad signatures still count independently.
/// All times are trusted server epoch seconds, never device/client timestamps.
/// Expiry is exclusive. Attempt caps are fixed when creating the challenge.
///
/// Attempt methods return true when an attempt was recorded, INCLUDING an invalid
/// signature; this is not an authentication result. `None` records a bad login
/// signature, never a decision. Only a successful redemption authorizes completion
/// of the already password-verified, exact browser-bound login transaction. A login
/// row ID is its transaction ID; create only one row per password login, selecting
/// one enrolled authenticator before issuance rather than creating parallel rows.
mod push;
pub use push::*;

mod protocols;
pub use protocols::*;
