use qid_core::{
    error::{QidError, QidResult},
    models::*,
    tenant::{RealmId, TenantId},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::{
    AdminRepository, AuditRepository, CiamRepository, ClientRepository, CredentialRepository,
    DeviceRepository, FedCmRepository, IgaRepository, PolicyRepository, RealmRepository,
    RebacRepository, SaasRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimRepository,
    ServiceAccountRepository, SessionRepository, SiemDeliveryRecord, SiemDeliveryRepository,
    SiemDeliveryStatus, SsfRepository, SsfStreamRecord, TokenRepository, UserRepository,
    VcRepository, WorkloadRepository,
};

mod admin;
mod audit;
mod ciam;
mod client;
mod credential;
mod device;
mod fedcm;
mod hr;
mod iga;
#[cfg(test)]
mod iga_tests;
mod insert;
mod oidc_continuation;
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
mod token;
mod user;
mod vc;
mod workload;

// Length-prefix the scope so delimiter-bearing components cannot alias.
fn scoped_record_key(scope: &str, id: &str) -> String {
    format!("{}:{scope}{id}", scope.len())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Store {
    #[serde(default)]
    saml_persistent_name_ids: HashMap<String, SamlPersistentNameIdBinding>,
    #[serde(default)]
    oidc_continuations: HashMap<String, oidc_continuation::StoredContinuation>,
    #[serde(default)]
    push: push::PushStore,
    realm_issuers: HashMap<String, String>,
    #[serde(default)]
    realm_tenants: HashMap<String, String>,
    users: HashMap<String, User>,
    credentials_password: HashMap<String, PasswordCredential>,
    clients: HashMap<String, Client>,
    // Expiration is part of the immutable token; bucket by expiry for bounded cleanup.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    dcr_iat_uses: BTreeMap<u64, BTreeMap<String, u32>>,
    sessions: HashMap<String, Session>,
    authorization_codes: HashMap<String, AuthorizationCode>,
    token_families: HashMap<String, TokenFamily>,
    access_tokens: HashMap<String, AccessToken>,
    webauthn_credentials: HashMap<String, Vec<WebAuthnCredential>>,
    service_accounts: HashMap<String, ServiceAccount>,
    policy_bundles: HashMap<String, PolicyBundle>,
    totp_credentials: HashMap<String, TotpCredential>,
    #[serde(default)]
    vc_credential_statuses: HashMap<String, VcCredentialStatusRecord>,
    devices: HashMap<String, Device>,
    par_requests: HashMap<String, ParRequest>,
    device_authorization_grants: HashMap<String, DeviceAuthorizationGrant>,
    backchannel_authentication_grants: HashMap<String, BackchannelAuthenticationGrant>,
    // Keep SCIM resources in ID order so paging needs no intermediate sort.
    scim_users: BTreeMap<String, ScimUser>,
    #[serde(default)]
    hr_receipts: HashMap<String, HashMap<String, crate::HrReceipt>>,
    scim_groups: BTreeMap<String, ScimGroup>,
    #[serde(default)]
    scim_devices: HashMap<String, ScimDeviceRecord>,
    #[serde(default)]
    scim_event_subscriptions: HashMap<String, ScimEventSubscriptionRecord>,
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
    _process_lock: Arc<ProcessLock>,
    dirty: Arc<AtomicBool>,
    flush_mode: FileFlushMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileFlushMode {
    Immediate,
    Interval(Duration),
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
        if let Some(parent) = p.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| QidError::Internal {
                    message: format!("failed to create store directory: {e}"),
                })?;
        }
        let process_lock = acquire_process_lock(&p)?;
        let mut store = match tokio::fs::read_to_string(&p).await {
            Ok(content) => serde_json::from_str(&content).map_err(|e| QidError::Internal {
                message: format!("failed to parse store file: {e}"),
            })?,
            Err(e) if e.kind() == ErrorKind::NotFound => Store::default(),
            Err(e) => {
                return Err(QidError::Internal {
                    message: format!("failed to read store file: {e}"),
                });
            }
        };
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
        let repo = Self {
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
            _process_lock: Arc::new(process_lock),
            dirty: Arc::new(AtomicBool::new(false)),
            flush_mode,
        };
        if rekeyed {
            repo.save().await?;
        }
        if let FileFlushMode::Interval(interval) = flush_mode {
            let repo = repo.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    if let Err(error) = repo.flush().await {
                        tracing::warn!(error = %error, "file repository background flush failed");
                    }
                }
            });
        }
        Ok(repo)
    }

    async fn save(&self) -> QidResult<()> {
        match self.flush_mode {
            FileFlushMode::Immediate => self.flush_store().await,
            FileFlushMode::Interval(_) => {
                self.dirty.store(true, Ordering::Release);
                Ok(())
            }
        }
    }

    pub async fn flush(&self) -> QidResult<()> {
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
            serde_json::to_string(&*store).map_err(|e| QidError::Internal {
                message: format!("failed to serialize store: {e}"),
            })?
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

    async fn write_store_content_locked<G: Sync>(
        &self,
        _save_guard: &G,
        content: &str,
    ) -> QidResult<()> {
        // Fsync the temporary store before atomic replacement; sync its parent below.
        let tmp_path = self.path.with_extension("tmp");
        tokio::fs::write(&tmp_path, content)
            .await
            .map_err(|e| QidError::Internal {
                message: format!("failed to write temp store file: {e}"),
            })?;
        #[cfg(test)]
        self.run_write_hook(false).await?;
        // fsync the file and the directory for durability
        let file = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&tmp_path)
            .await
            .map_err(|e| QidError::Internal {
                message: format!("failed to open temp file for fsync: {e}"),
            })?;
        file.sync_all().await.map_err(|e| QidError::Internal {
            message: format!("failed to fsync temp store file: {e}"),
        })?;
        std::mem::drop(file);
        tokio::fs::rename(&tmp_path, &self.path)
            .await
            .map_err(|e| QidError::Internal {
                message: format!("failed to rename store file: {e}"),
            })?;
        #[cfg(test)]
        self.run_write_hook(true).await?;
        // Best-effort parent fsync: some platforms forbid it, so only file data and
        // rename are guaranteed, not power-loss durability of the directory entry.
        if let Some(parent) = self.path.parent()
            && let Ok(dir) = tokio::fs::File::open(parent).await
        {
            let _ = dir.sync_all().await;
        }
        Ok(())
    }

    pub async fn migrate(&self) -> QidResult<()> {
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
}

fn acquire_process_lock(path: &std::path::Path) -> QidResult<ProcessLock> {
    let lock_path = path.with_extension("lock");
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&lock_path)
            .map_err(|e| QidError::Internal {
                message: format!(
                    "file storage is already locked by another process; use SQL storage for multi-process deployments: {e}"
                ),
            })?;
        return Ok(ProcessLock { _file: file });
    }

    #[cfg(not(windows))]
    {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| QidError::Internal {
                message: format!("failed to open store lock file: {e}"),
            })?;
        rustix::fs::flock(
            &file,
            rustix::fs::FlockOperation::NonBlockingLockExclusive,
        )
        .map_err(|e| QidError::Internal {
            message: format!(
                "file storage is already locked by another process; use SQL storage for multi-process deployments: {e}"
            ),
        })?;
        Ok(ProcessLock { _file: file })
    }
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
