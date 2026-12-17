use qid_core::{
    error::{QidError, QidResult},
    models::*,
    tenant::{RealmId, TenantId},
};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::ErrorKind;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::{
    AdminRepository, AuditRepository, CiamRepository, ClientRepository, CredentialRepository,
    DeviceRepository, FedCmRepository, IgaRepository, OidcLogoutDeliveryRecord,
    OidcLogoutDeliveryRepository, PolicyRepository, RealmRepository, RebacRepository,
    SaasRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimRepository,
    ServiceAccountRepository, SessionRepository, SiemDeliveryRecord, SiemDeliveryRepository,
    SiemDeliveryStatus, SsfRepository, SsfStreamRecord, TokenRepository, UserRepository,
    VcRepository, WorkloadRepository,
};

mod aauth;
#[cfg(test)]
mod aauth_consent_tests;
#[cfg(test)]
mod aauth_enrollment_tests;
mod admin;
#[cfg(test)]
mod attestation_tests;
mod audit;
mod ciam;
mod client;
mod credential;
mod device;
mod fedcm;
mod hr;
mod identity;
mod iga;
#[cfg(test)]
mod iga_tests;
mod insert;
mod oidc_continuation;
mod oidc_logout_delivery;
#[cfg(test)]
mod persistence_tests;
mod policy;
mod push;
mod realm;
#[cfg(test)]
mod realm_tests;
mod rebac;
mod saas;
mod saml;
mod scim;
mod service_account;
mod session;
mod siem;
mod ssf;
mod staging;
use staging::{recover_owned_stage, validate_store_path_not_in_stage_namespace};
mod token;
mod user;
use identity::IdentityIndex;
mod vc;
mod workload;

// Length-prefix the scope so delimiter-bearing components cannot alias.
fn scoped_record_key(scope: &str, id: &str) -> String {
    format!("{}:{scope}{id}", scope.len())
}

/// File quota row keyed by fingerprint; expiry is mutable retention metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct DcrIatUseEntry {
    expires_at: u64,
    registrations: u32,
}

#[derive(Debug, Clone, Default)]
struct DcrIatUses {
    entries: HashMap<String, DcrIatUseEntry>,
    migrated: bool,
}

impl DcrIatUses {
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Deref for DcrIatUses {
    type Target = HashMap<String, DcrIatUseEntry>;

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl DerefMut for DcrIatUses {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.entries
    }
}

impl Serialize for DcrIatUses {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.entries.serialize(serializer)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DcrIatUseData {
    Current(HashMap<String, DcrIatUseEntry>),
    Legacy(BTreeMap<String, HashMap<String, u64>>),
}

impl<'de> Deserialize<'de> for DcrIatUses {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match DcrIatUseData::deserialize(deserializer)? {
            DcrIatUseData::Current(entries) => Ok(Self {
                entries,
                migrated: false,
            }),
            DcrIatUseData::Legacy(buckets) => {
                // Older files bucketed counts under expiry. Merge any repeated
                // fingerprint to its max expiry and summed successful registrations.
                let mut entries: HashMap<String, DcrIatUseEntry> = HashMap::new();
                for (expiry_str, bucket) in buckets {
                    let expiry = expiry_str.parse::<u64>().map_err(D::Error::custom)?;
                    for (fingerprint, count) in bucket {
                        let count = count.min(u32::MAX as u64) as u32;
                        let entry = entries.entry(fingerprint).or_insert(DcrIatUseEntry {
                            expires_at: expiry,
                            registrations: 0,
                        });
                        entry.expires_at = entry.expires_at.max(expiry);
                        entry.registrations = entry.registrations.saturating_add(count);
                        if entry.registrations == 0 {
                            entry.registrations = 1;
                        }
                    }
                }
                Ok(Self {
                    entries,
                    migrated: true,
                })
            }
        }
    }
}

impl Store {
    fn dcr_rebuild_index(&mut self) {
        self.dcr_iat_expiries.clear();
        for (fingerprint, entry) in self.dcr_iat_uses.iter() {
            self.dcr_iat_expiries
                .insert((entry.expires_at, fingerprint.clone()));
        }
    }

    fn dcr_put(&mut self, fingerprint: String, entry: DcrIatUseEntry) {
        let expiry = entry.expires_at;
        if let Some(previous) = self.dcr_iat_uses.insert(fingerprint.clone(), entry) {
            if previous.expires_at == expiry {
                return;
            }
            self.dcr_iat_expiries
                .remove(&(previous.expires_at, fingerprint.clone()));
        }
        self.dcr_iat_expiries.insert((expiry, fingerprint));
    }

    fn dcr_remove(&mut self, fingerprint: &str) {
        if let Some(entry) = self.dcr_iat_uses.remove(fingerprint) {
            self.dcr_iat_expiries
                .remove(&(entry.expires_at, fingerprint.to_string()));
        }
    }

    fn dcr_expired_batch(&self, now: u64, limit: usize) -> Vec<(String, DcrIatUseEntry)> {
        let mut expired = Vec::new();
        for (expiry, fingerprint) in self.dcr_iat_expiries.iter() {
            if *expiry > now || expired.len() >= limit {
                break;
            }
            if let Some(entry) = self.dcr_iat_uses.get(fingerprint)
                && entry.expires_at == *expiry
            {
                expired.push((fingerprint.clone(), entry.clone()));
            }
        }
        expired
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Store {
    #[serde(skip)]
    selectors: token::SelectorExpiry,
    #[serde(default)]
    saml_persistent_name_ids: HashMap<String, SamlPersistentNameIdBinding>,
    #[serde(default)]
    oidc_continuations: HashMap<String, oidc_continuation::StoredContinuation>,
    #[serde(default)]
    push: push::PushStore,
    realm_issuers: HashMap<String, String>,
    #[serde(default)]
    realm_tenants: HashMap<String, String>,
    #[serde(skip)]
    user_index: IdentityIndex,
    users: BTreeMap<String, User>,
    credentials_password: HashMap<String, PasswordCredential>,
    clients: HashMap<String, Client>,
    // Fingerprint alone is the quota key; expiry is mutable retention metadata
    // holding the max observed valid exp. The map is the primary identity
    // lookup (O(1)); the set is the expiry index for bounded cleanup (O(log n)).
    #[serde(default, skip_serializing_if = "DcrIatUses::is_empty")]
    dcr_iat_uses: DcrIatUses,
    // Derived on load and maintained with the rows under the store lock.
    #[serde(skip)]
    dcr_iat_expiries: BTreeSet<(u64, String)>,
    sessions: HashMap<String, Session>,
    authorization_codes: HashMap<String, AuthorizationCode>,
    token_families: HashMap<String, TokenFamily>,
    access_tokens: HashMap<String, AccessToken>,
    webauthn_credentials: HashMap<String, Vec<WebAuthnCredential>>,
    #[serde(skip)]
    service_account_index: IdentityIndex,
    service_accounts: BTreeMap<String, ServiceAccount>,
    policy_bundles: HashMap<String, PolicyBundle>,
    totp_credentials: HashMap<String, TotpCredential>,
    #[serde(default)]
    vc_credential_statuses: HashMap<String, VcCredentialStatusRecord>,
    devices: HashMap<String, Device>,
    par_requests: HashMap<String, ParRequest>,
    device_authorization_grants: HashMap<String, DeviceAuthorizationGrant>,
    backchannel_authentication_grants: HashMap<String, BackchannelAuthenticationGrant>,
    // Keep ID order plus a derived per-realm username-order index for paging.
    scim_users: scim::ScimRows<ScimUser>,
    #[serde(default)]
    hr_receipts: HashMap<String, HashMap<String, crate::HrReceipt>>,
    scim_groups: scim::ScimRows<ScimGroup>,
    #[serde(default)]
    scim_devices: scim::AuxScimRows<ScimDeviceRecord>,
    #[serde(default)]
    scim_event_subscriptions: scim::AuxScimRows<ScimEventSubscriptionRecord>,
    fedcm_identities: HashMap<String, FedCmIdentity>,
    #[serde(default)]
    ciam_consent_grants: HashMap<String, CiamConsentGrant>,
    #[serde(default)]
    ciam_verification_challenges: HashMap<String, CiamVerificationChallengeRecord>,
    #[serde(default)]
    ciam_identity_links: HashMap<String, CiamIdentityLink>,
    #[serde(default)]
    password_reset_tokens: HashMap<String, PasswordResetToken>,
    #[serde(default)]
    ciam_attestations: HashMap<String, qid_core::identity_assurance::Attestation>,
    #[serde(skip)]
    attestation_expiries: BTreeSet<(u64, String)>,
    // Single persisted map for agent enrollments, including legacy rows
    // that fail current `AgentEnrollment::validate()`. Legacy rows are
    // preserved across saves and stay listable/revocable, but derived
    // auth state (thumbprint index) and auth-facing reads only admit rows
    // passing current validation; new writes stay strict via `put`.
    #[serde(default)]
    aauth_agent_enrollments: HashMap<String, qid_core::aauth::AgentEnrollment>,
    // Derived on load and maintained with the rows under the store lock.
    #[serde(skip)]
    aauth_enrollment_expiries: BTreeSet<(u64, String)>,
    /// Derived on load and maintained with the rows under the store lock:
    /// thumbprint binding key -> enrollment key, smallest `agent_id` wins
    /// when agents share key material.
    #[serde(skip)]
    aauth_enrollment_thumbprints: HashMap<String, String>,
    #[serde(default)]
    aauth_person_token_interactions: HashMap<String, qid_core::aauth::PersonTokenInteraction>,
    #[serde(default)]
    aauth_person_token_grants: HashMap<String, qid_core::aauth::PersonTokenConsentGrant>,
    /// Observed agent signatures for replay protection: length-prefixed
    /// (realm, issuer, key thumbprint, signature-digest hex) key to
    /// `created + freshness window`. `serde(default)` keeps old files
    /// loadable; entries prune opportunistically on each record.
    #[serde(default)]
    aauth_replay_signatures: HashMap<String, u64>,
    /// Derived on load and maintained with the rows under the store lock:
    /// code binding key -> interaction key.
    #[serde(skip)]
    aauth_person_token_code_index: HashMap<String, String>,
    #[serde(default)]
    ciam_profiles: HashMap<String, CiamProgressiveProfile>,
    workload_identities: HashMap<String, WorkloadIdentity>,
    #[serde(default)]
    workload_certificates: HashMap<String, WorkloadCertificate>,
    custom_domains: HashMap<String, CustomDomain>,
    #[serde(default)]
    ciam_brands: HashMap<String, CiamBrand>,
    app_catalog_entries: HashMap<String, AppCatalogEntry>,
    marketplace_connectors: HashMap<String, MarketplaceConnector>,
    usage_billing_events: HashMap<String, UsageBillingEvent>,
    compliance_evidence_packs: HashMap<String, ComplianceEvidencePack>,
    #[serde(default)]
    delegated_tenant_admins: HashMap<String, DelegatedTenantAdmin>,
    #[serde(default)]
    iga_entitlements: HashMap<String, IgaEntitlementRecord>,
    #[serde(default)]
    iga_access_packages: HashMap<String, IgaAccessPackageRecord>,
    iga_access_requests: HashMap<String, IgaAccessRequestRecord>,
    iga_approvals: HashMap<String, IgaApprovalRecord>,
    iga_access_grants: HashMap<String, IgaAccessGrantRecord>,
    #[serde(default)]
    iga_jit_privilege_grants: HashMap<String, IgaJitPrivilegeGrantRecord>,
    #[serde(default)]
    iga_access_review_campaigns: HashMap<String, IgaAccessReviewCampaignRecord>,
    #[serde(default)]
    iga_access_review_decisions: HashMap<String, IgaAccessReviewDecisionRecord>,
    #[serde(default)]
    iga_certifications: HashMap<String, IgaCertificationRecord>,
    #[serde(default)]
    iga_findings: HashMap<String, IgaFindingRecord>,
    #[serde(default)]
    admins: HashMap<String, Admin>,
    #[serde(default)]
    admin_elevations: HashMap<String, AdminElevation>,
    // Derived on load and maintained with the rows under the store lock.
    #[serde(skip)]
    admin_elevation_expiries: BTreeSet<(u64, String)>,
    #[serde(default)]
    admin_approvals: HashMap<String, AdminApproval>,
    #[serde(default)]
    ssf_streams: HashMap<String, SsfStreamRecord>,
    #[serde(default)]
    ssf_set_replay: HashMap<String, u64>,
    #[serde(default)]
    siem_deliveries: HashMap<String, SiemDeliveryRecord>,
    #[serde(default)]
    oidc_logout_deliveries: HashMap<String, OidcLogoutDeliveryRecord>,
    #[serde(skip)]
    oidc_logout_delivery_due: BTreeSet<(u64, String)>,
    #[serde(skip)]
    oidc_logout_delivery_expiries: BTreeSet<(u64, String)>,
    #[serde(default)]
    relationship_tuples: Vec<RelationshipTuple>,
    audit_events: Vec<AuditEvent>,
    audit_retention_configs: HashMap<String, AuditRetentionConfig>,
}

// Rebuild from record bindings, not legacy keys; reject ambiguous owners before saving.
fn rekey_records<T: Clone>(
    records: &mut HashMap<String, T>,
    key: impl Fn(&T) -> String,
    bindings: &str,
) -> QidResult<bool> {
    let mut rekeyed = HashMap::with_capacity(records.len());
    let mut changed = false;
    for (old_key, record) in records.iter() {
        let new_key = key(record);
        changed |= *old_key != new_key;
        if rekeyed.insert(new_key, record.clone()).is_some() {
            return Err(QidError::Internal {
                message: format!("file store contains duplicate {bindings}"),
            });
        }
    }
    *records = rekeyed;
    Ok(changed)
}

const STORE_FORMAT_VERSION: u32 = 1;

fn parse_store_json(content: &str) -> QidResult<serde_json::Value> {
    qid_core::web::parse_strict_json_value(content.as_bytes()).map_err(|e| {
        let detail = e.to_string();
        let detail = if detail.starts_with("duplicate JSON member name") {
            "duplicate object key".to_owned()
        } else {
            detail
        };
        QidError::Internal {
            message: format!("failed to parse store file: {detail}"),
        }
    })
}

fn encode_store_document(store: &Store) -> QidResult<String> {
    #[derive(Serialize)]
    struct StoreDocument<'a> {
        format_version: u32,
        store: &'a Store,
    }
    serde_json::to_string(&StoreDocument {
        format_version: STORE_FORMAT_VERSION,
        store,
    })
    .map_err(|e| QidError::Internal {
        message: format!("failed to serialize store: {e}"),
    })
}

#[cfg(test)]
fn current_store_document(store: &Store) -> serde_json::Value {
    serde_json::json!({
        "format_version": STORE_FORMAT_VERSION,
        "store": serde_json::to_value(store).unwrap(),
    })
}

#[cfg(test)]
fn decode_current_store_bytes(bytes: &[u8]) -> Store {
    let document: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(
        document.get("format_version"),
        Some(&serde_json::json!(STORE_FORMAT_VERSION))
    );
    serde_json::from_value(document["store"].clone()).unwrap()
}

fn parse_current_store(content: &str) -> QidResult<Store> {
    let root = parse_store_json(content)?;
    let serde_json::Value::Object(mut fields) = root else {
        return Err(QidError::Internal {
            message: "failed to parse store file: expected a versioned JSON object".into(),
        });
    };
    let Some(version_value) = fields.remove("format_version") else {
        return Err(QidError::Config {
            message: "file store is unversioned; convert it offline with qid-file-store-migrate before opening".into(),
        });
    };
    let version = version_value.as_u64().ok_or_else(|| QidError::Config {
        message: "file store has an invalid format_version".into(),
    })?;
    if version != STORE_FORMAT_VERSION as u64 {
        return Err(QidError::Config {
            message: format!(
                "unsupported file store format_version {version}; expected {STORE_FORMAT_VERSION}"
            ),
        });
    }
    let Some(store_value) = fields.remove("store") else {
        return Err(QidError::Internal {
            message: "failed to parse store file: missing store document".into(),
        });
    };
    if !fields.is_empty() {
        return Err(QidError::Internal {
            message: "failed to parse store file: unknown top-level field".into(),
        });
    }
    let mut store: Store =
        serde_json::from_value(store_value.clone()).map_err(|e| QidError::Internal {
            message: format!("failed to parse store file: {e}"),
        })?;
    if index_loaded_store(&mut store)? {
        return Err(QidError::Config {
            message: "file store requires key normalization or legacy DCR migration; convert it offline with qid-file-store-migrate before opening".into(),
        });
    }
    let canonical = serde_json::to_value(&store).map_err(|e| QidError::Internal {
        message: format!("failed to serialize store: {e}"),
    })?;
    if canonical != store_value {
        return Err(QidError::Internal {
            message: "store file contains unknown fields or is not in canonical current format"
                .into(),
        });
    }
    Ok(store)
}

fn deserialize_legacy_store(raw: serde_json::Value) -> QidResult<Store> {
    let mut ignored = false;
    let store: Store =
        serde_ignored::deserialize(raw, |_| ignored = true).map_err(|e| QidError::Internal {
            message: format!("failed to parse legacy store: {e}"),
        })?;
    if ignored {
        return Err(QidError::Internal {
            message: "legacy store contains unknown fields".into(),
        });
    }
    Ok(store)
}

fn write_new_store_file(path: &Path, bytes: &[u8]) -> QidResult<()> {
    use std::io::Write;

    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(|e| QidError::Internal {
            message: format!("failed to create output directory: {e}"),
        })?;
    }
    let write_result = {
        let mut file =
            staging::create_private_store_file(path).map_err(|e| QidError::Internal {
                message: format!("failed to create output store file: {e}"),
            })?;
        file.write_all(bytes).and_then(|()| file.sync_all())
    };
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(path);
        return Err(QidError::Internal {
            message: format!("failed to write output store file: {error}"),
        });
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Convert an unversioned legacy file store into the current versioned format.
///
/// Reads `input` without modifying it and creates `output`, which must not
/// already exist. The converted document is validated and normalized with the
/// same structural rules used when opening a current store.
pub fn migrate_legacy_file_store(input: &Path, output: &Path) -> QidResult<()> {
    validate_store_path_not_in_stage_namespace(input)?;
    validate_store_path_not_in_stage_namespace(output)?;
    if input == output {
        return Err(QidError::Config {
            message: "input and output paths must be distinct".into(),
        });
    }
    match std::fs::symlink_metadata(output) {
        Ok(_) => {
            return Err(QidError::Config {
                message: "output store path already exists".into(),
            });
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(QidError::Internal {
                message: format!("failed to inspect output store path: {e}"),
            });
        }
    }
    if let Some(parent) = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        match std::fs::metadata(parent) {
            Ok(metadata) if !metadata.is_dir() => {
                return Err(QidError::Config {
                    message: "output store path parent is not a directory".into(),
                });
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(QidError::Internal {
                    message: format!("failed to inspect output store path: {e}"),
                });
            }
        }
    }
    let input_metadata = std::fs::metadata(input).map_err(|e| QidError::Internal {
        message: format!("failed to inspect input store path: {e}"),
    })?;
    if !input_metadata.is_file() {
        return Err(QidError::Config {
            message: "input store path must be a regular file".into(),
        });
    }
    // Prevent a concurrent qidd writer from changing the source during
    // conversion; the CLI is an offline operation, not a live-store rewrite.
    let _source_lock = acquire_process_lock(input)?;
    let content = std::fs::read_to_string(input).map_err(|e| QidError::Internal {
        message: format!("failed to read legacy store file: {e}"),
    })?;
    let raw = parse_store_json(&content)?;
    let serde_json::Value::Object(raw_fields) = raw else {
        return Err(QidError::Config {
            message: "legacy store must be a JSON object".into(),
        });
    };
    if raw_fields.contains_key("format_version") || raw_fields.contains_key("store") {
        return Err(QidError::Config {
            message: "input must be an unversioned legacy store".into(),
        });
    }
    let raw_store = serde_json::Value::Object(raw_fields);
    let mut store = deserialize_legacy_store(raw_store)?;
    index_loaded_store(&mut store)?;
    let output_content = encode_store_document(&store)?;
    write_new_store_file(output, output_content.as_bytes())
}

/// File-backed repository implementation.
///
/// Persists all data as a single JSON file. Suitable for development
/// and small-scale deployments where SQL is not desired.
#[derive(Debug, Clone)]
pub struct FileRepository {
    store: Arc<tokio::sync::RwLock<Store>>,
    path: PathBuf,
    // Acquire save_lock before store; writers release store before calling save().
    save_lock: Arc<tokio::sync::Mutex<()>>,
    #[cfg(test)]
    flush_hook: Arc<std::sync::Mutex<Option<persistence_tests::FlushHook>>>,
    #[cfg(test)]
    rotation_hook: Arc<std::sync::Mutex<Option<persistence_tests::RotationHook>>>,
    #[cfg(test)]
    write_hook: Arc<std::sync::Mutex<Option<persistence_tests::FlushHook>>>,
    #[cfg(test)]
    admin_elevation_cleanup_visits: Arc<std::sync::atomic::AtomicUsize>,
    _process_lock: Option<Arc<ProcessLock>>,
    dirty: Arc<AtomicBool>,
    flush_mode: FileFlushMode,
    // The worker's repository clone is created before this is set, avoiding
    // a reference cycle while retaining a join handle for explicit close.
    interval_flush_task: Option<Arc<tokio::sync::Mutex<Option<IntervalFlushTask>>>>,
    read_only: bool,
}

#[derive(Debug)]
struct IntervalFlushTask {
    shutdown: tokio::sync::oneshot::Sender<()>,
    join: tokio::task::JoinHandle<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileFlushMode {
    Immediate,
    Interval(Duration),
}

/// Validate loaded records and rebuild derived indexes without persisting.
///
/// Runtime opens reject stores that require key or DCR normalization; the
/// offline converter uses the same checks and persists those known migrations.
fn index_loaded_store(store: &mut Store) -> QidResult<bool> {
    store.dcr_rebuild_index();
    store.index_selectors()?;
    store.oidc_logout_delivery_due.clear();
    store.oidc_logout_delivery_expiries.clear();
    for (id, delivery) in &store.oidc_logout_deliveries {
        if id != &delivery.id
            || delivery.realm_id.is_empty()
            || delivery.session_id.is_empty()
            || delivery.client_registration_id.is_empty()
            || delivery.client_id.is_empty()
            || delivery.callback_uri.is_empty()
            || delivery.issuer.is_empty()
            || delivery.jti.is_empty()
            || delivery.issued_at >= delivery.expires_at
            || delivery.available_at > i64::MAX as u64
            || delivery.expires_at > i64::MAX as u64
            || delivery
                .lease_until
                .is_some_and(|until| until > i64::MAX as u64)
            || delivery.lease_until.is_some() != delivery.lease_token.is_some()
            || delivery
                .lease_until
                .is_some_and(|until| delivery.available_at != until)
        {
            return Err(QidError::Internal {
                message: "invalid stored OIDC logout delivery".into(),
            });
        }
        store
            .oidc_logout_delivery_due
            .insert((delivery.available_at, id.clone()));
        store
            .oidc_logout_delivery_expiries
            .insert((delivery.expires_at, id.clone()));
    }
    // A missing realm remains inaccessible until create_realm purges its
    // orphaned users. Missing users, in contrast, could allow ID reuse.
    for (user, a) in &store.ciam_attestations {
        if user != &a.user_id
            || !store.attestation_user_matches(a)
            || a.validate_current(a.verified_at_epoch_seconds).is_err()
        {
            return Err(QidError::Internal {
                message: "invalid stored attestation or owner".into(),
            });
        }
        store
            .attestation_expiries
            .insert((a.expires_at_epoch_seconds, user.clone()));
    }
    // Owner/key mismatches are structural corruption and fail closed.
    // Rows failing current `validate()` are legacy enrollments written
    // under older rules: they stay in `aauth_agent_enrollments` so a
    // later flush preserves them, keep their expiry for cleanup, but
    // are excluded from the auth-facing thumbprint index and reads
    // (they remain listable/revocable via the admin paths).
    for (key, enrollment) in &store.aauth_agent_enrollments {
        if key
            != &aauth::enrollment_key(
                &enrollment.realm_id,
                &enrollment.person_server_issuer,
                &enrollment.agent_id,
            )
            || !store.aauth_enrollment_user_matches(enrollment)
        {
            return Err(QidError::Internal {
                message: "invalid stored aauth enrollment or owner".into(),
            });
        }
        store
            .aauth_enrollment_expiries
            .insert((enrollment.expires_at_epoch_seconds, key.clone()));
    }
    store.rebuild_identity_indexes();
    store.rebuild_aauth_thumbprint_index();
    for (key, interaction) in &store.aauth_person_token_interactions {
        if key
            != &aauth::person_token_interaction_key(
                &interaction.realm_id,
                &interaction.person_server_issuer,
                &interaction.id,
            )
            || !store.aauth_person_token_interaction_matches(interaction)
            || interaction.validate().is_err()
        {
            return Err(QidError::Internal {
                message: "invalid stored aauth person token interaction or owner".into(),
            });
        }
    }
    for (key, grant) in &store.aauth_person_token_grants {
        if key
            != &aauth::person_token_grant_key(
                &grant.realm_id,
                &grant.person_server_issuer,
                &grant.agent_id,
                &grant.agent_key_thumbprint,
                &grant.user_id,
                &grant.resource,
            )
            || !store
                .users
                .get(&grant.user_id)
                .is_some_and(|user| user.id == grant.user_id && user.realm_id == grant.realm_id)
            || grant.validate().is_err()
        {
            return Err(QidError::Internal {
                message: "invalid stored aauth person token grant or owner".into(),
            });
        }
    }
    store.rebuild_aauth_person_token_code_index();
    let migrated_dcr = store.dcr_iat_uses.migrated;
    for (id, row) in &store.admin_elevations {
        if row.id != *id {
            return Err(QidError::Internal {
                message: "admin elevation index is inconsistent".into(),
            });
        }
        store
            .admin_elevation_expiries
            .insert((row.elevation_expires_at, id.clone()));
    }
    let mut rekeyed = rekey_records(
        &mut store.ciam_profiles,
        |p| scoped_record_key(&p.realm_id, &p.user_id),
        "CIAM progressive profile owners",
    )?;
    rekeyed |= rekey_records(
        &mut store.audit_retention_configs,
        |c| crate::domain::audit_retention_stream_id(c.realm_id.as_deref()),
        "audit retention streams",
    )?;
    rekeyed |= rekey_records(
        &mut store.iga_entitlements,
        |e| scoped_record_key(&e.tenant_id, &e.id),
        "IGA entitlement owners",
    )?;
    rekeyed |= rekey_records(
        &mut store.iga_access_packages,
        |p| scoped_record_key(&p.tenant_id, &p.id),
        "IGA access package owners",
    )?;
    Ok(rekeyed || migrated_dcr)
}

impl FileRepository {
    /// The record a store map holds under an id, read under the shared lock.
    async fn map_get<T, F>(&self, select: F) -> Option<T>
    where
        T: Clone,
        F: Fn(&Store) -> Option<&T>,
    {
        let store = self.store.read().await;
        select(&store).cloned()
    }

    /// Create-only ID insert under the exclusive lock, then persist the store.
    async fn insert_id_if_absent<T>(
        &self,
        select: fn(&mut Store) -> &mut HashMap<String, T>,
        id: String,
        record: T,
        conflict: impl FnOnce() -> String,
    ) -> QidResult<()> {
        let mut store = self.store.write().await;
        let map = select(&mut store);
        reject_duplicate_id(map.contains_key(&id), conflict)?;
        map.insert(id, record);
        drop(store);
        self.save().await
    }

    /// Refuse creation against a client registration that is gone. Callers
    /// hold the store write lock, so the check and the insert share the same
    /// critical section as `delete_client`'s sweep: a registration deleted in
    /// between cannot admit a new grant.
    pub(super) fn client_registration_live(
        clients: &HashMap<String, Client>,
        registration_id: Option<&str>,
        realm_id: &str,
        client_id: &str,
    ) -> QidResult<()> {
        let Some(id) = registration_id else {
            return Ok(());
        };
        let live = !id.is_empty()
            && clients
                .get(id)
                .is_some_and(|client| client.realm_id == realm_id && client.client_id == client_id);
        if live {
            Ok(())
        } else {
            Err(crate::ownership::client_registration_conflict(
                registration_id,
                client_id,
                realm_id,
            ))
        }
    }

    /// Change one of the store's maps under the shared write lock, then
    /// persist the store.
    async fn map_write<F>(&self, write: F) -> QidResult<()>
    where
        F: FnOnce(&mut Store),
    {
        let mut store = self.store.write().await;
        write(&mut store);
        drop(store);
        self.save().await
    }

    pub async fn new(path: &str) -> QidResult<Self> {
        Self::new_with_flush_mode(path, FileFlushMode::Immediate).await
    }

    pub async fn new_with_flush_mode(path: &str, flush_mode: FileFlushMode) -> QidResult<Self> {
        let p = PathBuf::from(path);
        validate_store_path_not_in_stage_namespace(&p)?;
        if let Some(parent) = p.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| QidError::Internal {
                    message: format!("failed to create store directory: {e}"),
                })?;
        }
        let process_lock = acquire_process_lock(&p)?;
        // Under the process lock, discard only a regular current.tmp with
        // the exact versioned root owner marker. Never adopt older stages.
        let stage_dir = p.with_added_extension("stage");
        recover_owned_stage(&stage_dir, p.file_name())?;
        let store: Store = match tokio::fs::read_to_string(&p).await {
            Ok(content) => parse_current_store(&content)?,
            Err(e) if e.kind() == ErrorKind::NotFound => Store::default(),
            Err(e) => {
                return Err(QidError::Internal {
                    message: format!("failed to read store file: {e}"),
                });
            }
        };
        let mut repo = Self {
            store: Arc::new(tokio::sync::RwLock::new(store)),
            path: p,
            save_lock: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            flush_hook: Arc::default(),
            #[cfg(test)]
            rotation_hook: Arc::default(),
            #[cfg(test)]
            write_hook: Arc::default(),
            #[cfg(test)]
            admin_elevation_cleanup_visits: Arc::default(),
            _process_lock: Some(Arc::new(process_lock)),
            dirty: Arc::new(AtomicBool::new(false)),
            flush_mode,
            interval_flush_task: None,
            read_only: false,
        };
        if let FileFlushMode::Interval(interval) = flush_mode {
            let task_repo = repo.clone();
            let (shutdown, mut receiver) = tokio::sync::oneshot::channel();
            let join = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut receiver => break,
                        _ = tokio::time::sleep(interval) => {
                            if let Err(error) = task_repo.flush().await {
                                tracing::warn!(error = %error, "file repository background flush failed");
                            }
                        }
                    }
                }
            });
            repo.interval_flush_task =
                Some(Arc::new(tokio::sync::Mutex::new(Some(IntervalFlushTask {
                    shutdown,
                    join,
                }))));
        }
        Ok(repo)
    }

    /// Open without acquiring the process lock, without stage recovery and
    /// without writing to storage. Current-format validation and derived-index
    /// rebuilding are identical to `new`; inputs requiring legacy normalization
    /// are rejected by both opens.
    ///
    /// The stage directory
    /// is never inspected or reclaimed, no directories or lock files are
    /// created, and a missing store file reads as an empty store without
    /// creating anything on disk. Never spawns the interval flush task.
    pub async fn open_read_only(path: &str) -> QidResult<Self> {
        let p = PathBuf::from(path);
        validate_store_path_not_in_stage_namespace(&p)?;
        let store: Store = match tokio::fs::read_to_string(&p).await {
            Ok(content) => parse_current_store(&content)?,
            Err(e) if e.kind() == ErrorKind::NotFound => Store::default(),
            Err(e) => {
                return Err(QidError::Internal {
                    message: format!("failed to read store file: {e}"),
                });
            }
        };
        Ok(Self {
            store: Arc::new(tokio::sync::RwLock::new(store)),
            path: p,
            save_lock: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            flush_hook: Arc::default(),
            #[cfg(test)]
            rotation_hook: Arc::default(),
            #[cfg(test)]
            write_hook: Arc::default(),
            #[cfg(test)]
            admin_elevation_cleanup_visits: Arc::default(),
            _process_lock: None,
            dirty: Arc::new(AtomicBool::new(false)),
            flush_mode: FileFlushMode::Immediate,
            interval_flush_task: None,
            read_only: true,
        })
    }

    async fn save(&self) -> QidResult<()> {
        if self.read_only {
            return Err(QidError::Internal {
                message: "read-only file repository cannot persist".into(),
            });
        }
        match self.flush_mode {
            FileFlushMode::Immediate => self.flush_store().await,
            FileFlushMode::Interval(_) => {
                self.dirty.store(true, Ordering::Release);
                Ok(())
            }
        }
    }

    pub async fn flush(&self) -> QidResult<()> {
        if self.read_only {
            return Err(QidError::Internal {
                message: "read-only file repository cannot persist".into(),
            });
        }
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        let result = self.flush_store().await;
        if result.is_err() {
            // Restore dirty without clearing concurrent mutations so a
            // transient failure retries instead of silently dropping writes.
            self.dirty.fetch_or(true, Ordering::AcqRel);
        }
        result
    }

    /// Stop and join the interval flusher before the final persistence pass.
    pub async fn close(self) -> QidResult<()> {
        let task = if let Some(worker) = &self.interval_flush_task {
            worker.lock().await.take()
        } else {
            None
        };
        let worker_failed = if let Some(task) = task {
            let _ = task.shutdown.send(());
            task.join.await.is_err()
        } else {
            false
        };
        let flush_result = self.flush().await;
        if worker_failed {
            flush_result?;
            Err(QidError::Internal {
                message: "file repository background flush task failed".into(),
            })
        } else {
            flush_result
        }
    }

    async fn flush_store(&self) -> QidResult<()> {
        let save_guard = self.save_lock.lock().await;
        self.flush_store_locked(&save_guard).await
    }

    // The caller must hold this repository's save_lock through persistence and
    // any rollback. Never call the locking wrapper while holding that lock.
    async fn flush_store_locked(
        &self,
        _save_guard: &tokio::sync::MutexGuard<'_, ()>,
    ) -> QidResult<()> {
        #[cfg(test)]
        self.before_flush().await?;
        let content = {
            let store = self.store.read().await;
            encode_store_document(&store)?
        };
        self.write_store_content_locked(_save_guard, &content).await
    }

    #[cfg(test)]
    async fn before_flush(&self) -> QidResult<()> {
        let hook = self.flush_hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook.run().await?;
        }
        Ok(())
    }

    pub async fn migrate(&self) -> QidResult<()> {
        if self.read_only {
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| QidError::Internal {
                    message: format!("failed to create store directory: {e}"),
                })?;
        }
        if !self.path.exists() {
            self.flush_store().await?;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct ProcessLock {
    _file: File,
    lock_path: PathBuf,
}

impl Drop for ProcessLock {
    fn drop(&mut self) {
        if let Ok(mut held) = process_lock_registry().lock() {
            held.remove(&self.lock_path);
        }
    }
}

fn process_lock_registry() -> &'static std::sync::Mutex<HashSet<PathBuf>> {
    static REGISTRY: std::sync::OnceLock<std::sync::Mutex<HashSet<PathBuf>>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| std::sync::Mutex::new(HashSet::new()))
}

fn normalized_lock_path(path: &std::path::Path) -> PathBuf {
    let lock_path = path.with_extension("lock");
    std::path::absolute(&lock_path).unwrap_or(lock_path)
}

fn claim_in_process_lock(lock_path: &PathBuf) -> QidResult<bool> {
    process_lock_registry()
        .lock()
        .map(|mut held| {
            if held.contains(lock_path) {
                false
            } else {
                held.insert(lock_path.clone());
                true
            }
        })
        .map_err(|_| QidError::Internal {
            message: "file storage lock registry poisoned".into(),
        })
}

fn release_in_process_lock(lock_path: &PathBuf) {
    if let Ok(mut held) = process_lock_registry().lock() {
        held.remove(lock_path);
    }
}

fn already_locked_message(error: impl std::fmt::Display) -> QidError {
    QidError::Internal {
        message: format!(
            "file storage is already locked by another process; use SQL storage for multi-process deployments: {error}"
        ),
    }
}

fn acquire_process_lock(path: &std::path::Path) -> QidResult<ProcessLock> {
    let lock_path = normalized_lock_path(path);
    // `flock` does not exclude holders in the same process, so track live
    // repositories here too before touching the OS lock.
    if !claim_in_process_lock(&lock_path)? {
        return Err(already_locked_message("held by this process"));
    }
    let file = acquire_process_lock_file(&lock_path);
    match file {
        Ok(file) => Ok(ProcessLock {
            _file: file,
            lock_path,
        }),
        Err(error) => {
            release_in_process_lock(&lock_path);
            Err(error)
        }
    }
}

#[cfg(windows)]
fn acquire_process_lock_file(lock_path: &std::path::Path) -> QidResult<File> {
    use std::os::windows::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .share_mode(0)
        .open(lock_path)
        .map_err(already_locked_message)
}

#[cfg(not(windows))]
fn acquire_process_lock_file(lock_path: &std::path::Path) -> QidResult<File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|e| QidError::Internal {
            message: format!("failed to open store lock file: {e}"),
        })?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(already_locked_message)?;
    Ok(file)
}

fn reject_duplicate_id(exists: bool, message: impl FnOnce() -> String) -> QidResult<()> {
    if exists {
        return Err(QidError::Conflict { message: message() });
    }
    Ok(())
}

fn unique_match<T>(mut matches: impl Iterator<Item = T>, message: &str) -> QidResult<Option<T>> {
    let first = matches.next();
    reject_duplicate_id(matches.next().is_some(), || message.into())?;
    Ok(first)
}

fn ssf_stream_key(realm_id: &str, stream_id: &str) -> String {
    format!("{realm_id}\u{1f}{stream_id}")
}

fn ssf_set_replay_key(realm_id: &str, issuer: &str, stream_id: &str, jti: &str) -> String {
    format!("{realm_id}\u{1f}{issuer}\u{1f}{stream_id}\u{1f}{jti}")
}
