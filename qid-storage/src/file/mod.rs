use qid_core::{
    error::{QidError, QidResult},
    models::*,
    tenant::{RealmId, TenantId},
};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::ErrorKind;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::{
    AdminRepository, AuditRepository, AuthorizationCodeClaimResult, CiamRepository,
    ClientRepository, CredentialRepository, DeviceRepository, FedCmRepository, IgaRepository,
    OidcLogoutDeliveryRecord, OidcLogoutDeliveryRepository, PolicyRepository, RealmRepository,
    RebacRepository, SaasRepository, ScimDeviceRecord, ScimEventSubscriptionRecord, ScimRepository,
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

type DcrIatUses = HashMap<String, DcrIatUseEntry>;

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
    saml_persistent_name_ids: HashMap<String, SamlPersistentNameIdBinding>,
    oidc_continuations: HashMap<String, oidc_continuation::StoredContinuation>,
    push: push::PushStore,
    realm_issuers: HashMap<String, String>,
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
    vc_credential_statuses: HashMap<String, VcCredentialStatusRecord>,
    devices: HashMap<String, Device>,
    par_requests: HashMap<String, ParRequest>,
    device_authorization_grants: HashMap<String, DeviceAuthorizationGrant>,
    backchannel_authentication_grants: HashMap<String, BackchannelAuthenticationGrant>,
    // Keep ID order plus a derived per-realm username-order index for paging.
    scim_users: scim::ScimRows<ScimUser>,
    hr_receipts: HashMap<String, HashMap<String, crate::HrReceipt>>,
    scim_groups: scim::ScimRows<ScimGroup>,
    scim_devices: scim::AuxScimRows<ScimDeviceRecord>,
    scim_event_subscriptions: scim::AuxScimRows<ScimEventSubscriptionRecord>,
    fedcm_identities: HashMap<String, FedCmIdentity>,
    ciam_consent_grants: HashMap<String, CiamConsentGrant>,
    ciam_verification_challenges: HashMap<String, CiamVerificationChallengeRecord>,
    ciam_identity_links: HashMap<String, CiamIdentityLink>,
    password_reset_tokens: HashMap<String, PasswordResetToken>,
    ciam_attestations: HashMap<String, qid_core::identity_assurance::Attestation>,
    #[serde(skip)]
    attestation_expiries: BTreeSet<(u64, String)>,
    // Single persisted map for agent enrollments, keyed by
    // `aauth::enrollment_key`. Every stored row passes current
    // `AgentEnrollment::validate()` (enforced on put and on load).
    aauth_agent_enrollments: HashMap<String, qid_core::aauth::AgentEnrollment>,
    // Derived on load and maintained with the rows under the store lock.
    #[serde(skip)]
    aauth_enrollment_expiries: BTreeSet<(u64, String)>,
    /// Derived on load and maintained with the rows under the store lock:
    /// thumbprint binding key -> enrollment key, smallest `agent_id` wins
    /// when agents share key material.
    #[serde(skip)]
    aauth_enrollment_thumbprints: HashMap<String, String>,
    aauth_person_token_interactions: HashMap<String, qid_core::aauth::PersonTokenInteraction>,
    aauth_person_token_grants: HashMap<String, qid_core::aauth::PersonTokenConsentGrant>,
    /// Observed agent signatures for replay protection: length-prefixed
    /// (realm, issuer, key thumbprint, signature-digest hex) key to
    /// `created + freshness window`. Entries prune opportunistically on
    /// each record.
    aauth_replay_signatures: HashMap<String, u64>,
    /// Derived on load and maintained with the rows under the store lock:
    /// code binding key -> interaction key.
    #[serde(skip)]
    aauth_person_token_code_index: HashMap<String, String>,
    ciam_profiles: HashMap<String, CiamProgressiveProfile>,
    workload_identities: HashMap<String, WorkloadIdentity>,
    workload_certificates: HashMap<String, WorkloadCertificate>,
    custom_domains: HashMap<String, CustomDomain>,
    ciam_brands: HashMap<String, CiamBrand>,
    app_catalog_entries: HashMap<String, AppCatalogEntry>,
    marketplace_connectors: HashMap<String, MarketplaceConnector>,
    usage_billing_events: HashMap<String, UsageBillingEvent>,
    compliance_evidence_packs: HashMap<String, ComplianceEvidencePack>,
    delegated_tenant_admins: HashMap<String, DelegatedTenantAdmin>,
    iga_entitlements: HashMap<String, IgaEntitlementRecord>,
    iga_access_packages: HashMap<String, IgaAccessPackageRecord>,
    iga_access_requests: HashMap<String, IgaAccessRequestRecord>,
    iga_approvals: HashMap<String, IgaApprovalRecord>,
    iga_access_grants: HashMap<String, IgaAccessGrantRecord>,
    iga_jit_privilege_grants: HashMap<String, IgaJitPrivilegeGrantRecord>,
    iga_access_review_campaigns: HashMap<String, IgaAccessReviewCampaignRecord>,
    iga_access_review_decisions: HashMap<String, IgaAccessReviewDecisionRecord>,
    iga_certifications: HashMap<String, IgaCertificationRecord>,
    iga_findings: HashMap<String, IgaFindingRecord>,
    admins: HashMap<String, Admin>,
    admin_elevations: HashMap<String, AdminElevation>,
    // Derived on load and maintained with the rows under the store lock.
    #[serde(skip)]
    admin_elevation_expiries: BTreeSet<(u64, String)>,
    admin_approvals: HashMap<String, AdminApproval>,
    ssf_streams: HashMap<String, SsfStreamRecord>,
    ssf_set_replay: HashMap<String, u64>,
    siem_deliveries: HashMap<String, SiemDeliveryRecord>,
    oidc_logout_deliveries: HashMap<String, OidcLogoutDeliveryRecord>,
    #[serde(skip)]
    oidc_logout_delivery_due: BTreeSet<(u64, String)>,
    #[serde(skip)]
    oidc_logout_delivery_expiries: BTreeSet<(u64, String)>,
    relationship_tuples: Vec<RelationshipTuple>,
    audit_events: Vec<AuditEvent>,
    audit_retention_configs: HashMap<String, AuditRetentionConfig>,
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

    /// Create-only ID insert persisted in one spawned critical section, so a
    /// failed write rolls the record back instead of publishing it.
    async fn insert_id_if_absent<T>(
        &self,
        select: fn(&mut Store) -> &mut HashMap<String, T>,
        id: String,
        record: T,
        conflict: impl FnOnce() -> String,
    ) -> QidResult<()>
    where
        T: Send + 'static,
    {
        // The conflict text is pure formatting; computing it here lets the
        // spawned task own a plain String instead of a borrowed closure.
        let conflict = conflict();
        self.commit_change(move |store| {
            let map = select(store);
            reject_duplicate_id(map.contains_key(&id), || conflict)?;
            map.insert(id.clone(), record);
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    select(store).remove(&id);
                }),
            ))
        })
        .await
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

    // Keep tentative changes private until persistence or rollback, even if
    // the request is cancelled. A read-only outcome has no undo operation.
    // Lock order is save_lock -> store. The change closure is synchronous and
    // must not block, wait, or call back into storage. The spawned persistence
    // task holds the guards and awaits only encode plus
    // write_store_content_locked (blocking-pool fs write / tokio rename),
    // never reacquiring store or save locks, so holders progress independently
    // of lock waiters.
    async fn commit_change<T, U>(
        &self,
        change: impl FnOnce(&mut Store) -> QidResult<(T, Option<U>)> + Send,
    ) -> QidResult<T>
    where
        T: Send + 'static,
        U: FnOnce(&mut Store, T) + Send + 'static,
    {
        let guard = match self.flush_mode {
            FileFlushMode::Immediate => Some(self.save_lock.clone().lock_owned().await),
            FileFlushMode::Interval(_) => None,
        };
        let mut store = self.store.clone().write_owned().await;
        // The decision may borrow request data. Hand off owned locks and undo
        // without a cancellation point between the mutation and the spawn.
        let (result, undo) = change(&mut store)?;
        let Some(undo) = undo else { return Ok(result) };
        let repo = self.clone();
        tokio::spawn(async move {
            if let Err(error) = repo.persist_account_store(guard.as_ref(), &store).await {
                undo(&mut store, result);
                if let Some(save_guard) = guard.as_ref()
                    && !repo.read_only
                {
                    let restore = async {
                        let content = encode_store_document(&store)?;
                        repo.write_store_content_locked(save_guard, &content).await
                    }
                    .await;
                    if let Err(restore_error) = restore {
                        repo.dirty.store(true, Ordering::Release);
                        return Err(QidError::Internal {
                            message: format!(
                                    "record persistence failed ({error}); restoring prior store failed ({restore_error})"
                                ),
                            });
                    }
                }
                return Err(error);
            }
            Ok(result)
        })
        .await
        .map_err(|error| QidError::Internal {
            message: format!("store persistence failed: {error}"),
        })?
    }

    /// Decide against the locked snapshot, retaining only the replaced row for undo.
    async fn put_record<T: Send + 'static>(
        &self,
        select: fn(&mut Store) -> &mut HashMap<String, T>,
        prepare: impl FnOnce(&Store) -> QidResult<Option<(String, T)>> + Send,
    ) -> QidResult<()> {
        self.commit_change(move |store| {
            let Some((key, row)) = prepare(store)? else {
                return Ok(((), None));
            };
            let previous = select(store).insert(key.clone(), row);
            Ok((
                (),
                Some(move |store: &mut Store, ()| {
                    let rows = select(store);
                    if let Some(old) = previous {
                        rows.insert(key, old);
                    } else {
                        rows.remove(&key);
                    }
                }),
            ))
        })
        .await
    }

    // Only the changed field needs to survive until the commit completes.
    async fn set_tenant_field<R: 'static, V: Send + 'static>(
        &self,
        tenant: &str,
        id: &str,
        rows: fn(&mut Store) -> &mut HashMap<String, R>,
        field: fn(&mut R) -> (&str, &mut V),
        value: V,
    ) -> QidResult<bool> {
        self.commit_change(|store| {
            let Some((owner, slot)) = rows(store).get_mut(id).map(field) else {
                return Ok((false, None));
            };
            if owner != tenant {
                return Ok((false, None));
            }
            let id = id.to_owned();
            let old = std::mem::replace(slot, value);
            Ok((
                true,
                Some(move |store: &mut Store, _| {
                    if let Some(row) = rows(store).get_mut(&id) {
                        *field(row).1 = old;
                    }
                }),
            ))
        })
        .await
    }
    async fn remove_where<T: Send + 'static>(
        &self,
        id: &str,
        select: fn(&mut Store) -> &mut HashMap<String, T>,
        matches: impl FnOnce(&T) -> bool + Send,
    ) -> QidResult<()> {
        let id = id.to_owned();
        self.commit_change(move |store| {
            let rows = select(store);
            if !rows.get(&id).is_some_and(matches) {
                return Ok(((), None));
            }
            let removed = rows.remove_entry(&id);
            Ok((
                (),
                Some(move |store: &mut Store, ()| select(store).extend(removed)),
            ))
        })
        .await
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
        let (store, migrated): (Store, bool) = match tokio::fs::read_to_string(&p).await {
            Ok(content) => parse_store_for_writable_open(&content)?,
            Err(e) if e.kind() == ErrorKind::NotFound => (Store::default(), false),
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
            write_hook: Arc::default(),
            #[cfg(test)]
            admin_elevation_cleanup_visits: Arc::default(),
            _process_lock: Some(Arc::new(process_lock)),
            dirty: Arc::new(AtomicBool::new(migrated)),
            flush_mode,
            interval_flush_task: None,
            read_only: false,
        };
        if migrated {
            repo.flush().await?;
        }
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

fn write_new_store_file(path: &std::path::Path, bytes: &[u8]) -> QidResult<()> {
    use std::io::Write;

    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(|e| QidError::Internal {
            message: format!("failed to create output directory: {e}"),
        })?;
    }
    let mut file = staging::create_private_store_file(path).map_err(|e| {
        if e.kind() == ErrorKind::AlreadyExists {
            QidError::Config {
                message: "output store path already exists".into(),
            }
        } else {
            QidError::Internal {
                message: format!("failed to create output store file: {e}"),
            }
        }
    })?;
    let write_result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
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

/// Retire only AAuth agent enrollments failing current validation from a
/// current-version file store, writing the validated result to a new path.
///
/// The input is read without modification. Output must not already exist.
/// Other records must already be canonical current data; no other legacy
/// normalization is performed. Returns the number of retired enrollments.
pub fn retire_invalid_aauth_enrollments(
    input: &std::path::Path,
    output: &std::path::Path,
) -> QidResult<u64> {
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
    let input_metadata = std::fs::metadata(input).map_err(|e| QidError::Internal {
        message: format!("failed to inspect input store path: {e}"),
    })?;
    if !input_metadata.is_file() {
        return Err(QidError::Config {
            message: "input store path must be a regular file".into(),
        });
    }
    // Prevent a concurrent writer from changing the source during recovery.
    let _source_lock = acquire_process_lock(input)?;
    let content = std::fs::read_to_string(input).map_err(|e| QidError::Internal {
        message: format!("failed to read input store file: {e}"),
    })?;
    let (output_content, retired) = store_format::retire_invalid_aauth_enrollments(&content)?;
    write_new_store_file(output, output_content.as_bytes())?;
    Ok(retired)
}

mod index;
mod process_lock;
mod store_format;
use index::index_loaded_store;
use process_lock::{ProcessLock, acquire_process_lock};
use store_format::encode_store_document;
#[cfg(test)]
use store_format::{current_store_document, decode_current_store_bytes};
use store_format::{parse_current_store, parse_store_for_writable_open};
