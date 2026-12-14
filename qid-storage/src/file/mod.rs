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

/// Refuse store paths inside the reserved staging namespace.
///
/// Every file store owns the sibling `<store>.stage/` directory and its
/// fixed writer artifact `<store>.stage/current.tmp`. A second repository
/// whose main file is exactly that artifact (or anywhere under a `*.stage`
/// directory) would lose committed data when the owning store recovers its
/// stage on open. The namespace is therefore reserved: no store may open
/// with a main file inside it. Only `Normal` parent components ending in
/// `.stage` are refused, so a file literally named `x.stage` in a normal
/// directory stays allowed.
fn validate_store_path_not_in_stage_namespace(path: &std::path::Path) -> QidResult<()> {
    let refused = || QidError::Config {
        message: format!(
            "store path {path:?} is inside a reserved staging namespace (*.stage); <store>.stage/current.tmp is owned by the file store's writer"
        ),
    };
    let parent_contains_stage = |parent: &std::path::Path| -> bool {
        parent.components().any(|component| {
            matches!(
                component,
                std::path::Component::Normal(part) if part.to_string_lossy().ends_with(".stage")
            )
        })
    };
    if let Some(parent) = path.parent() {
        if parent_contains_stage(parent) {
            return Err(refused());
        }
        // Lexical components alone miss `alias/current.tmp` where `alias`
        // is a symlink to `a.json.stage`. Resolve symlinks for the existing
        // portion of the parent path: climb to the longest existing
        // ancestor, canonicalize it, re-append the remaining lexical tail,
        // and re-check the resolved parent. Missing ancestors contribute
        // only lexical components, already checked above.
        let mut ancestor = parent.to_path_buf();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        loop {
            if ancestor.exists() {
                break;
            }
            match (
                ancestor.file_name().map(|name| name.to_os_string()),
                ancestor.parent(),
            ) {
                (Some(name), Some(next)) => {
                    tail.push(name);
                    ancestor = next.to_path_buf();
                }
                _ => break,
            }
        }
        if ancestor.exists()
            && let Ok(canonical) = std::fs::canonicalize(&ancestor)
        {
            let mut resolved = canonical;
            for part in tail.iter().rev() {
                resolved.push(part);
            }
            if parent_contains_stage(&resolved) {
                return Err(refused());
            }
        }
    }
    Ok(())
}

/// Versioned ownership marker content for `<store>.stage/owner`.
///
/// The magic prefix distinguishes markers written by this protocol from any
/// predecessor data. The writer and recovery attribution share this helper
/// so they cannot drift.
fn stage_owner_marker_content(expected_owner: &std::ffi::OsStr) -> String {
    format!(
        "qid-file-store-stage-owner:v1\n{}\n",
        expected_owner.to_string_lossy()
    )
}

/// Content written by the previous protocol: the bare store main-file
/// basename with no magic prefix.
///
/// Before the stage-namespace reservation neither the stage directory name
/// nor a bare-basename `owner` file was reserved, so a pre-existing regular
/// `owner` whose content happens to equal the basename may be user data, not
/// proof this writer staged `current.tmp`. An exact legacy `owner` alone
/// therefore never attributes `current.tmp` at recovery (see
/// `recover_owned_stage` / `stage_tmp_is_attributable`); only the writer
/// migrates it to the versioned sidecar authorization, and only before
/// staging its own `current.tmp`. Exact-byte equality remains the rule for
/// recognizing legacy bytes when the sidecar is present. No trim, lossy
/// decode or normalization; padded or lookalike bytes never match.
fn stage_owner_marker_legacy_content(expected_owner: &std::ffi::OsStr) -> String {
    expected_owner.to_string_lossy().into_owned()
}

/// Exact-byte marker equality shared by recovery attribution and the save
/// gate. No lossy UTF-8 decode, no trim, no normalization; padded,
/// lookalike or non-UTF8 bytes never match.
fn owner_marker_bytes_match(actual: &[u8], expected: &[u8]) -> bool {
    actual == expected
}

/// Store-specific reserved sidecar directory name inside each per-store stage dir.
///
/// The entry `<store>.stage/<digest name>` identifies this protocol via its
/// name, which encodes `sha256_hex` of the versioned marker content for this
/// store (`stage_owner_marker_content` for the opening store basename). The
/// digest name alone is only a container and is NOT provenance (seq941
/// exact-name collision: a peer/user can pre-create the exact-name directory,
/// empty or as a peer repository root, with foreign data at `current.tmp`).
/// A predecessor ordinary directory at the old fixed name `qid-stage-owner-v1`
/// (or at another store's digest name) never authorizes, and neither does a
/// directory at this store's own digest name by itself. Predecessor code
/// never computed this digest, so it cannot have published the name, but
/// name computation is not restricted, so evidence is the inner marker file
/// bytes a writer run created (same standard as the versioned `owner`
/// marker), not the directory name or type. The sidecar is persistent
/// authorization metadata referenced by recovery while the stage dir exists:
/// it is not a temporary file, has no per-save scan, and is never rewritten,
/// deleted or enumerated (except for the single inner marker file created
/// once inside it).
fn stage_owner_sidecar_name(expected_owner: &std::ffi::OsStr) -> String {
    format!(
        "qid-stage-owner-v1-{}",
        qid_core::util::sha256_hex(stage_owner_marker_content(expected_owner).as_bytes())
    )
}

/// Reserved sidecar directory path for a stage dir and its expected owner.
fn stage_owner_sidecar_path(
    stage_dir: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
) -> std::path::PathBuf {
    stage_dir.join(stage_owner_sidecar_name(expected_owner))
}

/// Reserved inner marker file name inside the sidecar directory.
///
/// The digest directory is only a container; authorization comes from this
/// inner regular file whose bytes are exactly `stage_owner_marker_content`
/// for the opening store. A pre-created digest directory without this file
/// (empty or holding predecessor/peer data) never authorizes.
fn stage_owner_sidecar_inner_name() -> &'static str {
    "owner"
}

/// Reserved inner marker path inside the sidecar directory.
///
/// Used on the save gate and non-unix recovery paths. Unix recovery pins the
/// sidecar dirfd and addresses `"owner"` relative to it instead of building
/// a `"<digest>/owner"` path string, so an intermediate symlink is never
/// followed.
fn stage_owner_sidecar_inner_path(sidecar_path: &std::path::Path) -> std::path::PathBuf {
    sidecar_path.join(stage_owner_sidecar_inner_name())
}

/// Ambiguous-owner refusal context shared by the save gate and recovery:
/// names the exact stage artifact and tells the operator to move it aside.
fn ambiguous_stage_owner_message(stage_dir: &std::path::Path) -> String {
    format!(
        "ambiguous store stage file '{}': ownership cannot be proven (missing or mismatched stage owner marker); move it aside (or remove it after confirming it is not a needed store) and retry",
        stage_dir.join("current.tmp").display()
    )
}

/// Establish owner authorization for this write before `current.tmp` is
/// staged. The caller holds the store save lock with the stage directory
/// already verified to be a real directory.
///
/// - Marker absent: create it with the versioned content (`create_new` /
///   write / sync; remove the new file if the write fails).
/// - Marker present as a regular file whose bytes are exactly the versioned
///   content: leave untouched and permit the save.
/// - Marker present as a regular file whose bytes are exactly the legacy
///   bare basename: migrate once by publishing the store-specific reserved
///   sidecar container (see `stage_owner_sidecar_name`) with `create_dir`
///   plus the inner marker file (see `stage_owner_sidecar_inner_name`) with
///   exactly the versioned content. `owner` itself is left untouched (never
///   rewritten). Success proceeds only when the inner marker is present as a
///   regular file with exact versioned bytes; any other inner state fails
///   closed before staging, touching nothing, without staging `current.tmp`.
///   An exact versioned `owner` independently authorizes recovery and is not
///   blocked by an unrelated sidecar-path collision (that early return is
///   kept).
/// - Directory name/type is NOT provenance (seq941 exact-name collision: a
///   peer/user can pre-create the exact-name digest directory, empty or as a
///   peer repository root). Evidence is the inner marker file bytes a writer
///   run created, same standard as the versioned `owner` marker. A
///   pre-created digest directory without a valid inner marker never
///   authorizes, even when `owner` is exactly legacy or missing.
/// - Sidecar state is determined with `symlink_metadata` (never followed):
///   absent / real directory / non-directory occupant. A non-directory
///   occupant at the digest path fails closed (except the exact-versioned
///   `owner` case, which already returned earlier).
/// - If absent: `create_dir` (atomic) publishes the container, then the
///   inner marker is published below via the atomic temp+rename protocol. A
///   freshly created container is empty by construction, so no enumeration
///   is needed on this path.
/// - If a real directory: the inner marker is checked first. If it exists,
///   it must be a regular file (`symlink_metadata`, never followed) with
///   exact versioned bytes (bounded read like the `owner` check) to proceed;
///   any other inner state (non-regular, foreign/padded/wrong bytes for this
///   or another store, unreadable, or a partial/empty inner file) fails
///   closed BEFORE staging, touching nothing. A partial inner marker is
///   foreign by construction: the inner `owner` is only ever published by an
///   atomic rename, so a crash can never leave a partial inner behind.
/// - If a real directory and the inner marker is absent: the inner marker is
///   published ONLY after reading the `attempts` journal and one bounded
///   enumeration of the sidecar container on this legacy-migration path only
///   (not steady state). The journal is the ownership record (see
///   `stage_sidecar_journal_suffixes`): absent means no owned temps, and a
///   malformed journal fails closed before anything is touched or created.
///   The enumeration then streams `read_dir` with a hard cap of 4096 entries
///   (seq946: more than 4096 entries fails closed untouched). Each entry is
///   classified by name: `owner` and `attempts` are structural and skipped;
///   an `owner.tmp-<64 hex>` pattern entry whose suffix is journaled, and
///   whose entry is a regular single-link file, is own residue collected for
///   removal; every other pattern entry (suffix not journaled, non-regular,
///   hard-linked, or unreadable, of any content including empty, garbage or
///   full marker bytes) is foreign-preserved and ignored (seq948: pattern
///   alone is not provenance; seq953: content proves nothing). Only after the
///   enumeration passes fully are the collected own temps removed. Any
///   non-pattern entry (a fixed `owner.tmp` file of any content (seq945:
///   indistinguishable from a peer directory's file), predecessor/peer data,
///   subdirs, symlinks), more than 65 foreign pattern entries (seq946 bound
///   for foreign clutter; journaled retirees do not count, seq953), a
///   `read_dir`/iterator error, or a temp-removal failure fails closed with
///   the directory and its non-own contents untouched (nothing is removed on
///   failure paths), without staging `current.tmp`.
/// - Inner publication is always journal-then-temp atomic rename with
///   unpredictable attempt names: the fresh 64-hex suffix is appended to the
///   `attempts` journal in one write and synced (ownership is established
///   BEFORE the temp exists; a journal failure fails closed without creating
///   the temp), then `File::create_new` an `owner.tmp-<fresh 64-hex>` temp
///   (fresh `sha256_hex` entropy per attempt, up to 4 tries on
///   `AlreadyExists`), write the exact versioned marker bytes, `sync_all`,
///   then `rename` temp to inner `owner`. On write/sync failure the
///   just-created temp is removed and the original error is returned. After
///   4 collisions the save fails closed ambiguous. A rename failure returns
///   the error with the temp left as journaled residue for the next publish.
///   The inner `owner` itself is never `create_new`-written directly.
/// - Any unreadable/missing-underfoot legacy marker, or any foreign/padded
///   owner bytes (even when a valid inner marker exists, so conflicting
///   owner data is never ignored) fails closed with an `InvalidData`
///   ambiguous-owner error without overwriting anything and without staging
///   `current.tmp`.
/// - A present non-regular/unreadable `owner` fails closed even with a valid
///   inner marker.
/// - A collision at the reserved sidecar path with a non-directory blocks
///   legacy migration, but does not override an exact versioned `owner`.
///
/// Marker-dir publication via `mkdir` is atomic: a crash cannot leave an
/// empty/partial file marker at `owner`, and `create_dir` cannot overwrite a
/// foreign entry. The inner `owner` marker is only ever published by an
/// atomic rename of a fully-written-and-synced temp, so a crash can never
/// leave a partial inner marker: any partial/empty inner file is foreign by
/// construction and fails closed. A crash-interrupted inner publication
/// instead strands only journaled `owner.tmp-<hex>` attempt temps (the
/// journal record is synced before the temp is created, so every temp this
/// writer created has a journal line; a torn journal tail without a newline
/// is dropped because its temp was never created), which the next save on
/// this publish path removes by journal membership (after the bounded
/// enumeration passes fully) and replaces with a fresh publication (seq953:
/// journaled retirees never exhaust the foreign-clutter bound, so repeated
/// crash-interrupted attempts cannot wedge the save); oversized or
/// foreign-container states fail closed byte-identical, leaving residue for
/// the operator, while non-journaled pattern data of any content (empty,
/// garbage, even full marker bytes) is foreign-preserved and left
/// byte-identical alongside the fresh inner. Any
/// `current.tmp` staged by this writer is preceded by a valid inner marker
/// or a versioned `owner`. The sidecar container plus its inner marker file
/// is long-lived authorization metadata for the stage-dir lifecycle, not
/// per-save temporary state.
/// No slot probing, no directory enumeration of the stage dir. Predecessor
/// slot/numbered temps (`owner.upgrade-slot-N.tmp`,
/// `owner.upgrade-<pid>-<attempt>.tmp`), a fixed `owner.tmp` file of any
/// content, and any other foreign files are unowned predecessor/peer data:
/// never deleted, rewritten, enumerated for deletion, or otherwise touched
/// here. The only temps this protocol owns are `<sidecar>/owner.tmp-<64 hex>`
/// pattern entries whose suffix is recorded in the synced `attempts`
/// journal (regular single-link files), and the single bounded `read_dir`
/// enumeration above touches only the sidecar container on
/// the legacy-migration publish path (when the inner marker is absent), never
/// the stage directory.
/// Check the inner marker file inside a sidecar container.
///
/// Returns `Ok(true)` when the inner file exists as a regular file
/// (`symlink_metadata`, never followed) with bytes exactly equal to the
/// versioned marker for `expected_owner` (bounded read, one byte past the
/// marker length). Returns `Ok(false)` when the inner file is absent.
/// Any other state (non-regular, foreign/padded/wrong-store bytes,
/// unreadable, or a re-check mismatch after the read) returns
/// `Err` with the ambiguous-owner context: fail closed before staging,
/// touching nothing.
fn stage_sidecar_inner_is_valid(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<bool> {
    let inner_path = stage_owner_sidecar_inner_path(sidecar_path);
    match std::fs::symlink_metadata(&inner_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                ambiguous_stage_owner_message(stage_dir),
            ));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                ambiguous_stage_owner_message(stage_dir),
            ));
        }
        Ok(_) => {}
    }
    let versioned = stage_owner_marker_content(expected_owner).into_bytes();
    let bound = versioned.len() + 1;
    let bytes = match std::fs::File::open(&inner_path) {
        Ok(mut file) => {
            use std::io::Read as _;
            let mut buf = Vec::with_capacity(bound);
            match std::io::Read::by_ref(&mut file)
                .take(bound as u64)
                .read_to_end(&mut buf)
            {
                Ok(_) => buf,
                Err(_) => {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        ambiguous_stage_owner_message(stage_dir),
                    ));
                }
            }
        }
        Err(_) => {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                ambiguous_stage_owner_message(stage_dir),
            ));
        }
    };
    match std::fs::symlink_metadata(&inner_path) {
        Ok(meta) if meta.file_type().is_file() => {}
        _ => {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                ambiguous_stage_owner_message(stage_dir),
            ));
        }
    }
    if owner_marker_bytes_match(&bytes, &versioned) {
        Ok(true)
    } else {
        Err(std::io::Error::new(
            ErrorKind::InvalidData,
            ambiguous_stage_owner_message(stage_dir),
        ))
    }
}

/// Prefix of this writer's attempt temp names inside the sidecar container.
///
/// Temps take the form `owner.tmp-<64 lowercase hex>` where the suffix is a
/// fresh unpredictable value per publish attempt (see
/// `stage_sidecar_attempt_suffix_hex`). Unpredictability is necessary but not
/// sufficient (seq945, seq948): a deterministic `owner.tmp` name is
/// indistinguishable from a peer directory's sole empty/prefix file, so a
/// fixed name can never be reclaimed or promoted, and even a
/// pattern-matching name alone proves nothing because an innocent
/// predecessor/peer can pre-create a same-pattern file with foreign bytes.
/// Provenance is the synced `attempts` journal record written BEFORE the temp
/// is created (see `stage_sidecar_journal_suffixes` and
/// `journal_stage_sidecar_attempt`); any pattern-named entry whose suffix is
/// not journaled is foreign, preserved byte-identical and ignored, whatever
/// its content (empty, garbage, even full marker bytes).
/// Threat model is innocent predecessor/peer data (seq880 magic-bytes
/// standard), not adversarial local forgers.
fn stage_owner_sidecar_attempt_temp_prefix() -> &'static str {
    "owner.tmp-"
}

/// Whether an entry name matches this writer's attempt-temp pattern:
/// `owner.tmp-` followed by exactly 64 lowercase hex chars.
///
/// Portable on purpose: convert via `to_str` (`None` for non-UTF8 names is
/// not the pattern) and then check prefix, length and charset. Non-UTF8
/// names never match, so they fail closed as peer data instead of being
/// classified. No lossy conversion is used for classification. A name match
/// is only a screen, never provenance: pattern entries are further
/// classified by journal membership (see `stage_sidecar_journal_suffixes`).
fn is_sidecar_attempt_temp_name(name: &std::ffi::OsStr) -> bool {
    let Some(text) = name.to_str() else {
        return false;
    };
    let Some(suffix) = text.strip_prefix(stage_owner_sidecar_attempt_temp_prefix()) else {
        return false;
    };
    is_stage_hex_field(suffix.as_bytes())
}

fn is_stage_hex_field(bytes: &[u8]) -> bool {
    bytes.len() == 64
        && bytes
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Suffix of an attempt-temp entry name, when the name matches this writer's
/// attempt-temp pattern (`owner.tmp-` + 64 lowercase hex). A name match is
/// only a screen, never provenance (see `is_sidecar_attempt_temp_name`):
/// journal membership decides (see `stage_sidecar_journal_suffixes`).
fn stage_sidecar_attempt_suffix(name: &std::ffi::OsStr) -> Option<String> {
    if !is_sidecar_attempt_temp_name(name) {
        return None;
    }
    let text = name.to_str()?;
    text.strip_prefix(stage_owner_sidecar_attempt_temp_prefix())
        .map(str::to_owned)
}

/// Reserved attempt-journal file name inside the sidecar container.
///
/// Ownership of attempt temps is established here, not in their content:
/// before creating each `owner.tmp-<64 hex>` attempt temp, the publisher
/// repairs any torn tail, durably publishes a pending intent inside
/// `attempts-owner` for the repaired prefix plus the fresh suffix, then
/// appends the temp's suffix plus `'\n'` in one write and syncs it (see
/// `journal_stage_sidecar_attempt`). Only pattern entries whose suffix is
/// recorded here are ever removed (see
/// `ensure_sidecar_inner_in_existing_dir`). Store-file recovery does not
/// consult the journal. Lifecycle invariant (seq957): every ensure-dir pass
/// truncates the journal to zero after enumeration+retirement passes and
/// before journaling the new attempt, and appends happen nowhere else, so
/// journal content is always at most one complete record (plus a torn tail
/// under 65 bytes) after any sequence of writer crashes; the pending intent
/// lives inside `attempts-owner`, never as an extra file, and is replaced
/// by the stable marker once the record is durable, so no pending state
/// accumulates. The 128 KiB read cap therefore only ever rejects
/// foreign/oversized journals.
fn stage_owner_sidecar_journal_name() -> &'static str {
    "attempts"
}

/// Independent, store-specific provenance marker for the attempt journal.
/// A journal is not its own ownership proof: syntax can match by accident, so
/// it is only read or changed when this separately published marker exists.
fn stage_owner_sidecar_journal_owner_name() -> &'static str {
    "attempts-owner"
}

/// Legacy (v1) journal-owner marker content: version + basename, no digest.
///
/// Pre-digest markers cannot authenticate any journal bytes. An existing
/// legacy marker beside any journal occupant (even an empty file) is
/// unproven and fails closed without mutation (see
/// `stage_sidecar_journal_owner_marker_state`); only a legacy marker
/// with no journal occupant at all (absent) still authorizes the empty set
/// and is left untouched until a later journal mutation upgrades it. This
/// fail-closed rule prevents silently upgrading (and then truncating) an
/// unproven foreign journal first.
fn stage_owner_sidecar_journal_owner_legacy_content(expected_owner: &std::ffi::OsStr) -> String {
    format!(
        "qid-file-store-stage-journal-owner:v1\n{}\n",
        expected_owner.to_string_lossy()
    )
}

/// Current (v2) journal-owner marker content: version + basename +
/// `sha256_hex` of the exact journal complete-prefix bytes this writer last
/// synced.
///
/// Stable validation hashes complete records, tolerating only a torn hex
/// tail. A previous interrupted publication may also authenticate a strict
/// nonempty record prefix (`StaleInterrupted`). An empty stable digest never
/// authorizes additional complete records. New appends publish a pending
/// intent first, binding even the first record to its exact suffix.
fn stage_owner_sidecar_journal_owner_content(
    expected_owner: &std::ffi::OsStr,
    journal_complete: &[u8],
) -> String {
    format!(
        "qid-file-store-stage-journal-owner:v2\n{}\n{}\n",
        expected_owner.to_string_lossy(),
        qid_core::util::sha256_hex(journal_complete)
    )
}

/// Pending append-intent marker content inside `attempts-owner`.
///
/// Binds the exact pre-append complete-prefix bytes (via `sha256_hex`) plus
/// the exact intended 64-hex suffix for `expected_owner`. Published and
/// synced BEFORE the journal record `<suffix>\n` is appended, then replaced
/// by the stable v2 marker for the full journal bytes after the journal
/// sync (see `journal_stage_sidecar_attempt`). No extra file accumulates:
/// the single `attempts-owner` occupant is either stable v2 or this pending
/// shape. The empty base is only meaningful here: the pending intent itself
/// names the next suffix, so an empty journal beside a pending marker is
/// attributable, while an empty stable marker cannot authorize a complete
/// first record.
fn stage_owner_sidecar_journal_owner_pending_content(
    expected_owner: &std::ffi::OsStr,
    base_complete: &[u8],
    suffix_hex: &str,
) -> String {
    format!(
        "{}\n{}\n{}\n{suffix_hex}\n",
        stage_owner_sidecar_journal_owner_pending_magic(),
        expected_owner.to_string_lossy(),
        qid_core::util::sha256_hex(base_complete)
    )
}

/// Magic first line of the pending intent marker.
fn stage_owner_sidecar_journal_owner_pending_magic() -> &'static str {
    "qid-file-store-stage-journal-owner:pending"
}

/// Parse a well-formed pending intent marker for this owner.
///
/// Returns `Ok(Some((base_digest_hex, suffix_hex)))` only when the bytes are
/// exactly the pending shape for `expected_owner`: magic line, owner line,
/// 64 lowercase hex base digest, 64 lowercase hex suffix, each newline
/// terminated and nothing else. Returns `Ok(None)` when the bytes are not
/// pending-shaped at all (stable/legacy/foreign handled elsewhere).
/// Returns `Err` for any pending-shaped but malformed occupant (wrong
/// owner, bad hex, extra/missing bytes, non-UTF8): fail closed without
/// mutation. Owner matching uses the exact prefix `magic + owner + "\n"`,
/// so basenames containing newlines still validate exactly.
fn parse_stage_sidecar_pending_marker(
    marker_bytes: &[u8],
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<Option<(String, String)>> {
    let magic_nl = format!("{}\n", stage_owner_sidecar_journal_owner_pending_magic());
    if !marker_bytes.starts_with(magic_nl.as_bytes()) {
        return Ok(None);
    }
    let prefix = format!("{magic_nl}{}\n", expected_owner.to_string_lossy());
    let (base_digest, suffix) = marker_bytes
        .strip_prefix(prefix.as_bytes())
        .and_then(|rest| std::str::from_utf8(rest).ok())
        .and_then(|rest| rest.strip_suffix('\n'))
        .and_then(|fields| fields.split_once('\n'))
        .ok_or_else(|| ambiguous_stage_owner_err(stage_dir))?;
    for field in [base_digest, suffix] {
        if !is_stage_hex_field(field.as_bytes()) {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
    }
    Ok(Some((base_digest.to_owned(), suffix.to_owned())))
}

/// Whether an unterminated journal tail could be a genuine torn append.
///
/// Only the bytes this writer can emit mid-append qualify: `1..=64`
/// lowercase hex chars (a strict prefix of one `64`-hex + `'\n'` record,
/// so `< 65` bytes and no `'\n'`). Empty is not torn (it is complete);
/// anything else (non-hex, overlong) is foreign and fails closed, even when
/// the complete prefix digest matches.
fn stage_sidecar_journal_tail_is_genuine_torn(tail: &[u8]) -> bool {
    !tail.is_empty()
        && tail.len() < 65
        && tail
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Ownership state of the attempts-journal sidecar marker relative to
/// the journal beside it.
enum StageSidecarJournalMarker {
    /// Marker authenticates the journal's complete prefix exactly
    /// (including the legacy-marker-with-absent-journal case).
    Valid,
    /// No marker exists.
    Absent,
    /// The marker authenticates a strict nonempty record-boundary prefix of the
    /// journal and every complete line parses as a record: a previous
    /// writer appended complete record(s) and synced them, then crashed
    /// before republishing the marker. This is qid-owned interrupted
    /// publication, adoptable by republishing the marker for the full
    /// current complete prefix (see
    /// `adopt_stale_stage_sidecar_journal_marker`).
    StaleInterrupted,
    /// A well-formed pending append intent for this owner: the marker
    /// binds the exact pre-append complete-prefix digest plus the exact
    /// intended 64-hex suffix. Gated callers recover it via
    /// `recover_pending_stage_sidecar_journal` (restore/finalize/rollback)
    /// instead of treating it as stable. Any malformed pending shape fails
    /// closed without mutation.
    Pending {
        base_digest_hex: String,
        suffix_hex: String,
    },
}

/// Whether `marker` is a stale-but-ours interrupted publication: it
/// exactly equals the expected content for some strict nonempty record-boundary
/// prefix of the complete journal, and the whole complete journal parses
/// as records (so the suffix beyond the authenticated prefix is complete
/// qid-shaped records, never foreign text). Any other mismatch is a
/// foreign occupant and stays refused without mutation.
fn stage_sidecar_journal_marker_is_stale_interrupted(
    marker_bytes: &[u8],
    expected_owner: &std::ffi::OsStr,
    journal_bytes: &[u8],
    complete_len: usize,
    stage_dir: &std::path::Path,
) -> bool {
    let complete = &journal_bytes[..complete_len];
    if parse_stage_sidecar_journal_bytes(complete, stage_dir).is_err() {
        return false;
    }
    // The empty prefix is deliberately not a boundary: its marker
    // authenticates no records (it is the initial state of every fresh
    // sidecar), so additional complete records require a pending
    // intent, not an empty stable marker.
    let mut offset = 0usize;
    for line in complete.split_inclusive(|byte| *byte == b'\n') {
        offset += line.len();
        if offset < complete_len
            && marker_bytes
                == stage_owner_sidecar_journal_owner_content(expected_owner, &complete[..offset])
                    .as_bytes()
        {
            return true;
        }
    }
    false
}

/// Validate the journal's independent owner marker without following links.
///
/// The marker authenticates the exact journal bytes (see
/// `stage_owner_sidecar_journal_owner_content`): a v2 marker must exactly
/// equal the expected content for the journal's complete prefix, otherwise
/// the journal is refused WITHOUT mutation (no truncate, no retirement).
/// One mismatch is recoverable by construction: a marker authenticating a
/// strict nonempty record-boundary prefix while the remaining complete lines parse
/// as records is an interrupted append (`StaleInterrupted`); gated callers
/// adopt it by republishing the marker for the full current prefix
/// (`adopt_stale_stage_sidecar_journal_marker`) instead of refusing the
/// store's own files forever. The journal bytes are never modified by
/// adoption.
/// A complete journal hashes its full bytes; a journal with a genuine torn
/// hex tail (`stage_sidecar_journal_tail_is_genuine_torn`) hashes only its
/// complete-line prefix. Any digest mismatch, any non-hex/overlong tail,
/// any over-cap/symlink/non-regular journal, or any foreign/padded marker
/// fails closed and preserves the journal byte-identical. A legacy v1
/// marker beside any journal occupant fails closed; only legacy with no
/// journal occupant at all still authorizes the empty set (left untouched
/// until a later mutation upgrades it).
#[cfg(unix)]
fn stage_sidecar_journal_owner_marker_state(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<StageSidecarJournalMarker> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;
    let sidecar_fd = rustix::fs::open(
        sidecar_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ambiguous_stage_owner_err(stage_dir))?;
    let name = stage_owner_sidecar_journal_owner_name();
    match rustix::fs::statat(&sidecar_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(error) if error == Errno::NOENT => return Ok(StageSidecarJournalMarker::Absent),
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile => {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        Ok(_) => {}
    }
    let mut file: std::fs::File = rustix::fs::openat(
        &sidecar_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ambiguous_stage_owner_err(stage_dir))?
    .into();
    // Bound covers the longer pending intent (base digest plus suffix);
    // legacy v1 is shorter. Reading one past the bound keeps it exact.
    let v2_len = stage_owner_sidecar_journal_owner_content(expected_owner, b"").len() as u64;
    let pending_len =
        stage_owner_sidecar_journal_owner_pending_content(expected_owner, b"", &"0".repeat(64))
            .len() as u64;
    let bound = v2_len.max(pending_len);
    let mut bytes = Vec::new();
    use std::io::Read as _;
    if std::io::Read::by_ref(&mut file)
        .take(bound + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    if bytes.len() as u64 > bound {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    // Pending intents are detected before stable validation: a well-formed
    // pending marker for this owner recovers via
    // `recover_pending_stage_sidecar_journal`, while any pending-shaped but
    // malformed occupant fails closed without mutation.
    if let Some((base_digest_hex, suffix_hex)) =
        parse_stage_sidecar_pending_marker(&bytes, expected_owner, stage_dir)?
    {
        return Ok(StageSidecarJournalMarker::Pending {
            base_digest_hex,
            suffix_hex,
        });
    }
    let legacy = stage_owner_sidecar_journal_owner_legacy_content(expected_owner);
    if bytes == legacy.as_bytes() {
        // Legacy marker authenticates nothing: any journal occupant beside
        // it is unproven and fails closed without mutation. Only a fully
        // absent journal still authorizes the empty set.
        match rustix::fs::statat(&sidecar_fd, "attempts", AtFlags::SYMLINK_NOFOLLOW) {
            Err(error) if error == Errno::NOENT => return Ok(StageSidecarJournalMarker::Valid),
            _ => return Err(ambiguous_stage_owner_err(stage_dir)),
        }
    }
    // Read the journal occupant for digest verification (absent == empty).
    let journal_bytes: Vec<u8> =
        match rustix::fs::statat(&sidecar_fd, "attempts", AtFlags::SYMLINK_NOFOLLOW) {
            Err(error) if error == Errno::NOENT => Vec::new(),
            Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile => {
                return Err(ambiguous_stage_owner_err(stage_dir));
            }
            Ok(_) => {
                let mut journal: std::fs::File = rustix::fs::openat(
                    &sidecar_fd,
                    "attempts",
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| ambiguous_stage_owner_err(stage_dir))?
                .into();
                let mut buf = Vec::new();
                if std::io::Read::by_ref(&mut journal)
                    .take(STAGE_SIDECAR_JOURNAL_READ_CAP + 1)
                    .read_to_end(&mut buf)
                    .is_err()
                {
                    return Err(ambiguous_stage_owner_err(stage_dir));
                }
                if buf.len() as u64 > STAGE_SIDECAR_JOURNAL_READ_CAP {
                    return Err(ambiguous_stage_owner_err(stage_dir));
                }
                buf
            }
        };
    let complete_len = stage_sidecar_journal_complete_len(&journal_bytes) as usize;
    let tail = &journal_bytes[complete_len..];
    if !tail.is_empty() && !stage_sidecar_journal_tail_is_genuine_torn(tail) {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    let complete = &journal_bytes[..complete_len];
    let expected = stage_owner_sidecar_journal_owner_content(expected_owner, complete);
    if bytes == expected.as_bytes() {
        Ok(StageSidecarJournalMarker::Valid)
    } else if stage_sidecar_journal_marker_is_stale_interrupted(
        &bytes,
        expected_owner,
        &journal_bytes,
        complete_len,
        stage_dir,
    ) {
        Ok(StageSidecarJournalMarker::StaleInterrupted)
    } else {
        Err(ambiguous_stage_owner_err(stage_dir))
    }
}

#[cfg(not(unix))]
fn stage_sidecar_journal_owner_marker_state(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<StageSidecarJournalMarker> {
    let marker_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    match std::fs::symlink_metadata(&marker_path) {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(StageSidecarJournalMarker::Absent);
        }
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        Ok(_) => {}
    }
    let v2_len = stage_owner_sidecar_journal_owner_content(expected_owner, b"").len() as u64;
    let pending_len =
        stage_owner_sidecar_journal_owner_pending_content(expected_owner, b"", &"0".repeat(64))
            .len() as u64;
    let bound = v2_len.max(pending_len);
    let mut file =
        std::fs::File::open(&marker_path).map_err(|_| ambiguous_stage_owner_err(stage_dir))?;
    let mut bytes = Vec::new();
    use std::io::Read as _;
    if std::io::Read::by_ref(&mut file)
        .take(bound + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || !matches!(
            std::fs::symlink_metadata(&marker_path),
            Ok(meta) if meta.file_type().is_file()
        )
    {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    if bytes.len() as u64 > bound {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    if let Some((base_digest_hex, suffix_hex)) =
        parse_stage_sidecar_pending_marker(&bytes, expected_owner, stage_dir)?
    {
        return Ok(StageSidecarJournalMarker::Pending {
            base_digest_hex,
            suffix_hex,
        });
    }
    let legacy = stage_owner_sidecar_journal_owner_legacy_content(expected_owner);
    if bytes == legacy.as_bytes() {
        // Legacy marker authenticates nothing: any journal occupant beside
        // it is unproven and fails closed. Only absent still authorizes.
        let journal_path = sidecar_path.join(stage_owner_sidecar_journal_name());
        match std::fs::symlink_metadata(&journal_path) {
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(StageSidecarJournalMarker::Valid);
            }
            _ => return Err(ambiguous_stage_owner_err(stage_dir)),
        }
    }
    let journal_path = sidecar_path.join(stage_owner_sidecar_journal_name());
    let journal_bytes: Vec<u8> = match std::fs::symlink_metadata(&journal_path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        Ok(_) => match std::fs::File::open(&journal_path) {
            Ok(mut journal) => {
                let mut buf = Vec::new();
                if std::io::Read::by_ref(&mut journal)
                    .take(STAGE_SIDECAR_JOURNAL_READ_CAP + 1)
                    .read_to_end(&mut buf)
                    .is_err()
                {
                    return Err(ambiguous_stage_owner_err(stage_dir));
                }
                if buf.len() as u64 > STAGE_SIDECAR_JOURNAL_READ_CAP {
                    return Err(ambiguous_stage_owner_err(stage_dir));
                }
                buf
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
            Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        },
    };
    let complete_len = stage_sidecar_journal_complete_len(&journal_bytes) as usize;
    let tail = &journal_bytes[complete_len..];
    if !tail.is_empty() && !stage_sidecar_journal_tail_is_genuine_torn(tail) {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    let complete = &journal_bytes[..complete_len];
    let expected = stage_owner_sidecar_journal_owner_content(expected_owner, complete);
    if bytes == expected.as_bytes() {
        Ok(StageSidecarJournalMarker::Valid)
    } else if stage_sidecar_journal_marker_is_stale_interrupted(
        &bytes,
        expected_owner,
        &journal_bytes,
        complete_len,
        stage_dir,
    ) {
        Ok(StageSidecarJournalMarker::StaleInterrupted)
    } else {
        Err(ambiguous_stage_owner_err(stage_dir))
    }
}

/// Establish the journal's independent owner marker before any attempt
/// journal is created or trusted. An existing journal without this marker is
/// foreign and remains untouched. The marker is published by a no-clobber
/// hard link from a synced, unpredictable temporary file, so interruption
/// leaves either no marker or a complete marker.
fn ensure_stage_sidecar_journal_owner_marker(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    match stage_sidecar_journal_owner_marker_state(sidecar_path, expected_owner, stage_dir) {
        Ok(StageSidecarJournalMarker::Valid) => return Ok(()),
        Ok(StageSidecarJournalMarker::StaleInterrupted) => {
            adopt_stale_stage_sidecar_journal_marker(sidecar_path, expected_owner, stage_dir)?;
            return Ok(());
        }
        Ok(StageSidecarJournalMarker::Pending {
            base_digest_hex,
            suffix_hex,
        }) => {
            recover_pending_stage_sidecar_journal(
                sidecar_path,
                expected_owner,
                &base_digest_hex,
                &suffix_hex,
                stage_dir,
            )?;
            return Ok(());
        }
        Err(error) => return Err(error),
        Ok(StageSidecarJournalMarker::Absent) => {}
    }
    let journal_path = sidecar_path.join(stage_owner_sidecar_journal_name());
    match std::fs::symlink_metadata(&journal_path) {
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        _ => return Err(ambiguous_stage_owner_err(stage_dir)),
    }
    use std::io::Write as _;
    let owner_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    // Creation only runs when the journal is absent, so the complete prefix
    // is empty and the digest is `sha256_hex(b"")`.
    let content = stage_owner_sidecar_journal_owner_content(expected_owner, b"");
    for _ in 0..4 {
        let suffix = stage_sidecar_attempt_suffix_hex();
        let temp_path = stage_owner_sidecar_attempt_temp_path(sidecar_path, &suffix);
        let mut file = match File::create_new(&temp_path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        };
        if file
            .write_all(content.as_bytes())
            .and_then(|()| file.sync_all())
            .is_err()
        {
            let _ = std::fs::remove_file(&temp_path);
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        drop(file);
        match std::fs::hard_link(&temp_path, &owner_path) {
            Ok(()) => {
                let _ = std::fs::remove_file(&temp_path);
                sync_sidecar_dir_best_effort(sidecar_path);
                return Ok(());
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let _ = std::fs::remove_file(&temp_path);
                match stage_sidecar_journal_owner_marker_state(
                    sidecar_path,
                    expected_owner,
                    stage_dir,
                )? {
                    StageSidecarJournalMarker::Valid => return Ok(()),
                    StageSidecarJournalMarker::StaleInterrupted => {
                        adopt_stale_stage_sidecar_journal_marker(
                            sidecar_path,
                            expected_owner,
                            stage_dir,
                        )?;
                        return Ok(());
                    }
                    StageSidecarJournalMarker::Pending {
                        base_digest_hex,
                        suffix_hex,
                    } => {
                        recover_pending_stage_sidecar_journal(
                            sidecar_path,
                            expected_owner,
                            &base_digest_hex,
                            &suffix_hex,
                            stage_dir,
                        )?;
                        return Ok(());
                    }
                    StageSidecarJournalMarker::Absent => {}
                }
                return Err(ambiguous_stage_owner_err(stage_dir));
            }
            Err(_) => {
                let _ = std::fs::remove_file(&temp_path);
                return Err(ambiguous_stage_owner_err(stage_dir));
            }
        }
    }
    Err(ambiguous_stage_owner_err(stage_dir))
}

/// Sync a fresh pattern temp, rename it over `attempts-owner`, then sync
/// the directory (best effort off Unix). A stranded temp is not journaled
/// and is treated as foreign.
fn write_stage_sidecar_journal_owner_bytes(
    sidecar_path: &std::path::Path,
    content: &[u8],
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    use std::io::Write as _;
    match std::fs::symlink_metadata(sidecar_path) {
        Ok(meta) if meta.file_type().is_dir() => {}
        _ => return Err(ambiguous_stage_owner_err(stage_dir)),
    }
    let owner_path = sidecar_path.join(stage_owner_sidecar_journal_owner_name());
    for _ in 0..4 {
        let suffix = stage_sidecar_attempt_suffix_hex();
        let temp_path = stage_owner_sidecar_attempt_temp_path(sidecar_path, &suffix);
        let mut file = match File::create_new(&temp_path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        };
        if file
            .write_all(content)
            .and_then(|()| file.sync_all())
            .is_err()
        {
            let _ = std::fs::remove_file(&temp_path);
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        drop(file);
        if std::fs::rename(&temp_path, &owner_path).is_err() {
            let _ = std::fs::remove_file(&temp_path);
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags};
            match rustix::fs::open(
                sidecar_path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => {
                    if rustix::fs::fsync(&fd).is_err() {
                        return Err(ambiguous_stage_owner_err(stage_dir));
                    }
                }
                Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
            }
        }
        #[cfg(not(unix))]
        {
            sync_sidecar_dir_best_effort(sidecar_path);
        }
        return Ok(());
    }
    Err(ambiguous_stage_owner_err(stage_dir))
}

/// Publish the stable marker for the durable complete journal prefix.
fn rewrite_stage_sidecar_journal_owner_marker(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    journal_complete: &[u8],
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    let content = stage_owner_sidecar_journal_owner_content(expected_owner, journal_complete);
    write_stage_sidecar_journal_owner_bytes(sidecar_path, content.as_bytes(), stage_dir)
}

/// Publish a pending append intent before writing the journal record.
///
/// Binds `base_complete` (the exact complete prefix before the append) plus
/// `suffix_hex` for `expected_owner` via
/// `stage_owner_sidecar_journal_owner_pending_content`, durably synced (file
/// `sync_all` plus container dir sync) before the caller appends
/// `<suffix_hex>\n`. The next gated pass recovers it (see
/// `recover_pending_stage_sidecar_journal`): not-started restores the base
/// stable marker, a full record is synced and finalized, a torn strict prefix
/// rolls back. Anything else fails closed without mutation.
fn publish_pending_stage_sidecar_journal_marker(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    base_complete: &[u8],
    suffix_hex: &str,
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    let content = stage_owner_sidecar_journal_owner_pending_content(
        expected_owner,
        base_complete,
        suffix_hex,
    );
    write_stage_sidecar_journal_owner_bytes(sidecar_path, content.as_bytes(), stage_dir)
}

/// Recover only the recorded base, the base plus the intended record, or
/// the base plus a strict prefix of that record. Read, repair and sync the
/// same file before replacing the intent; absence can only match an empty base.
fn recover_pending_stage_sidecar_journal(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    base_digest_hex: &str,
    suffix_hex: &str,
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    use std::io::Read as _;
    let ambiguous = |_| ambiguous_stage_owner_err(stage_dir);
    #[cfg(unix)]
    let (sidecar_fd, mut journal) = {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags};
        let fd = rustix::fs::open(
            sidecar_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| ambiguous_stage_owner_err(stage_dir))?;
        let name = stage_owner_sidecar_journal_name();
        let journal: Option<File> = match rustix::fs::statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => None,
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => Some(
                rustix::fs::openat(
                    &fd,
                    name,
                    OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| ambiguous_stage_owner_err(stage_dir))?
                .into(),
            ),
            _ => return Err(ambiguous_stage_owner_err(stage_dir)),
        };
        (fd, journal)
    };
    #[cfg(not(unix))]
    let mut journal = {
        let path = sidecar_path.join(stage_owner_sidecar_journal_name());
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Ok(meta) if meta.file_type().is_file() => Some(
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .map_err(ambiguous)?,
            ),
            _ => return Err(ambiguous_stage_owner_err(stage_dir)),
        }
    };
    let mut bytes = Vec::new();
    if let Some(file) = journal.as_mut() {
        file.take(STAGE_SIDECAR_JOURNAL_READ_CAP + 1)
            .read_to_end(&mut bytes)
            .map_err(ambiguous)?;
        if bytes.len() as u64 > STAGE_SIDECAR_JOURNAL_READ_CAP {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
    }
    let (complete, tail) = bytes.split_at(stage_sidecar_journal_complete_len(&bytes) as usize);
    parse_stage_sidecar_journal_bytes(complete, stage_dir)?;
    // Only one record can be in flight. The base is either all complete
    // records or (only without a tail) all but the final intended record.
    if qid_core::util::sha256_hex(complete) == base_digest_hex {
        if !suffix_hex.as_bytes().starts_with(tail) {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
    } else {
        let intended = format!("{suffix_hex}\n");
        let base = complete
            .strip_suffix(intended.as_bytes())
            .ok_or_else(|| ambiguous_stage_owner_err(stage_dir))?;
        if !tail.is_empty() || qid_core::util::sha256_hex(base) != base_digest_hex {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
    }
    if let Some(file) = journal {
        if !tail.is_empty() {
            file.set_len(complete.len() as u64).map_err(ambiguous)?;
        }
        // A full record can be visible after a process crash before sync.
        file.sync_all().map_err(ambiguous)?;
        #[cfg(unix)]
        rustix::fs::fsync(&sidecar_fd).map_err(|_| ambiguous_stage_owner_err(stage_dir))?;
        #[cfg(not(unix))]
        sync_sidecar_dir_best_effort(sidecar_path);
    }
    rewrite_stage_sidecar_journal_owner_marker(sidecar_path, expected_owner, complete, stage_dir)
}

/// Bounded read cap for the attempt journal (128 KiB): the journal holds one
/// 65-byte line per publish attempt, so legitimate journals are tiny; the
/// cap bounds the read without collecting an unbounded peer file. Reading
/// `cap + 1` bytes and refusing anything longer keeps the bound exact.
const STAGE_SIDECAR_JOURNAL_READ_CAP: u64 = 128 * 1024;

/// Parse journal bytes into the set of journaled attempt suffixes.
///
/// Every COMPLETE line (terminated by `'\n'`) must be exactly 64 lowercase
/// hex chars; anything else is malformed and the caller fails closed. A
/// final unterminated tail (content not ending in `'\n'`) is a torn append:
/// it is dropped silently because the journal line is written in one write
/// before the temp is created, so a torn tail's temp was never created. An
/// empty file is the empty set.
fn parse_stage_sidecar_journal_bytes(
    bytes: &[u8],
    stage_dir: &std::path::Path,
) -> std::io::Result<HashSet<String>> {
    if bytes.is_empty() {
        return Ok(HashSet::new());
    }
    // `split` on content ending in `'\n'` yields a trailing empty segment,
    // while content without a trailing newline ends with the torn tail.
    // Either way the last segment is not a complete line: drop it, and the
    // rest are the complete lines to validate.
    let mut segments: Vec<&[u8]> = bytes.split(|byte| *byte == b'\n').collect();
    segments.pop();
    let mut suffixes = HashSet::new();
    for line in segments {
        if !is_stage_hex_field(line) {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        match std::str::from_utf8(line) {
            Ok(suffix) => {
                suffixes.insert(suffix.to_owned());
            }
            Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        }
    }
    Ok(suffixes)
}

/// Adopt an interrupted journal publication: republish the owner marker
/// for the journal's current complete prefix. Only called when the
/// marker state is `StaleInterrupted` (the marker authenticates a strict
/// record-boundary prefix and the suffix parses as complete records), so
/// the rewrite binds exactly the bytes the interrupted writer synced.
/// The journal itself is never modified here.
fn adopt_stale_stage_sidecar_journal_marker(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    let journal_path = sidecar_path.join(stage_owner_sidecar_journal_name());
    match std::fs::symlink_metadata(&journal_path) {
        Ok(meta) if meta.file_type().is_file() => {}
        _ => return Err(ambiguous_stage_owner_err(stage_dir)),
    }
    let mut journal =
        std::fs::File::open(&journal_path).map_err(|_| ambiguous_stage_owner_err(stage_dir))?;
    let mut bytes = Vec::new();
    use std::io::Read as _;
    if std::io::Read::by_ref(&mut journal)
        .take(STAGE_SIDECAR_JOURNAL_READ_CAP + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > STAGE_SIDECAR_JOURNAL_READ_CAP
    {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    let complete_len = stage_sidecar_journal_complete_len(&bytes) as usize;
    let tail = &bytes[complete_len..];
    if !tail.is_empty() && !stage_sidecar_journal_tail_is_genuine_torn(tail) {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    rewrite_stage_sidecar_journal_owner_marker(
        sidecar_path,
        expected_owner,
        &bytes[..complete_len],
        stage_dir,
    )
}

/// Length of the complete-line prefix of journal bytes: bytes up to and
/// including the final `'\n'`, or 0 when there is no `'\n'`. Empty or
/// newline-terminated content is already complete, so the result is the full
/// length. Used by the journal append repair (seq955): a crash mid-append
/// leaves an unterminated torn tail whose temp was never created, so the
/// next append first truncates to this length before writing its record.
fn stage_sidecar_journal_complete_len(bytes: &[u8]) -> u64 {
    if bytes.is_empty() || bytes[bytes.len() - 1] == b'\n' {
        return bytes.len() as u64;
    }
    match bytes.iter().rposition(|byte| *byte == b'\n') {
        Some(index) => (index + 1) as u64,
        None => 0,
    }
}

// Test seam: lets ordering/failure tests observe durability barriers
// (retirement dir sync, journal truncate/append, torn-tail repair, and the
// pending-marker-before-append order).
// Exists solely so tests can observe the barriers; it is a no-op in
// non-test builds, and power-loss resurrection itself is not simulated.
// NOTE: state is keyed by sidecar path, not thread-local: the save path runs
// inside `tokio::task::spawn_blocking`, so a thread-local on the test thread
// would be invisible where these hooks fire, and parallel tests share the
// process. Path keys keep every test's log and one-shot failures isolated
// (each test uses a unique temp dir), so no test can record into or consume
// another test's events.
#[cfg(not(test))]
fn stage_sync_test_event(_name: &'static str, _sidecar: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
fn stage_sync_test_event(name: &'static str, sidecar: &std::path::Path) -> std::io::Result<()> {
    let mut state = stage_sync_test_state().lock().unwrap();
    state.events.push((sidecar.to_path_buf(), name));
    if state.fail_next.remove(&(sidecar.to_path_buf(), name)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stage sync test injection",
        ));
    }
    Ok(())
}

#[cfg(test)]
struct StageSyncTestState {
    events: Vec<(std::path::PathBuf, &'static str)>,
    fail_next: HashSet<(std::path::PathBuf, &'static str)>,
}

#[cfg(test)]
fn stage_sync_test_state() -> &'static std::sync::Mutex<StageSyncTestState> {
    static STATE: std::sync::OnceLock<std::sync::Mutex<StageSyncTestState>> =
        std::sync::OnceLock::new();
    STATE.get_or_init(|| {
        std::sync::Mutex::new(StageSyncTestState {
            events: Vec::new(),
            fail_next: HashSet::new(),
        })
    })
}

#[cfg(test)]
fn stage_sync_test_events(sidecar: &std::path::Path) -> Vec<&'static str> {
    stage_sync_test_state()
        .lock()
        .unwrap()
        .events
        .iter()
        .filter(|(path, _)| path.as_path() == sidecar)
        .map(|(_, name)| *name)
        .collect()
}

#[cfg(test)]
fn stage_sync_test_fail_next(sidecar: &std::path::Path, name: &'static str) {
    stage_sync_test_state()
        .lock()
        .unwrap()
        .fail_next
        .insert((sidecar.to_path_buf(), name));
}

#[cfg(test)]
fn stage_sync_test_clear(sidecar: &std::path::Path) {
    let mut state = stage_sync_test_state().lock().unwrap();
    state.events.retain(|(path, _)| path.as_path() != sidecar);
    state
        .fail_next
        .retain(|(path, _)| path.as_path() != sidecar);
}

/// Read the attempt journal into the set of journaled attempt suffixes.
///
/// An absent journal is the empty set (no owned temps). A present journal
/// must be a regular file, never followed; it is read with a bounded read
/// (`STAGE_SIDECAR_JOURNAL_READ_CAP + 1`, longer fails closed) and parsed by
/// `parse_stage_sidecar_journal_bytes`. A symlink or non-regular occupant,
/// an over-cap journal, or a malformed complete line all fail closed with
/// the ambiguous-owner error before anything is removed or created.
///
/// Unix pins the sidecar container (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
/// O_CLOEXEC`, like the unix recovery path) and addresses `"attempts"`
/// relative to the pinned dirfd with `NOFOLLOW`, so a symlink at either
/// level is never followed.
#[cfg(unix)]
fn stage_sidecar_journal_suffixes(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<HashSet<String>> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;
    let sidecar_fd: rustix::fd::OwnedFd = match rustix::fs::open(
        sidecar_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
    };
    match stage_sidecar_journal_owner_marker_state(sidecar_path, expected_owner, stage_dir)? {
        StageSidecarJournalMarker::Absent => {
            match rustix::fs::statat(&sidecar_fd, "attempts", AtFlags::SYMLINK_NOFOLLOW) {
                Err(error) if error == Errno::NOENT => return Ok(HashSet::new()),
                _ => return Err(ambiguous_stage_owner_err(stage_dir)),
            }
        }
        StageSidecarJournalMarker::StaleInterrupted => {
            adopt_stale_stage_sidecar_journal_marker(sidecar_path, expected_owner, stage_dir)?;
        }
        StageSidecarJournalMarker::Pending {
            base_digest_hex,
            suffix_hex,
        } => {
            recover_pending_stage_sidecar_journal(
                sidecar_path,
                expected_owner,
                &base_digest_hex,
                &suffix_hex,
                stage_dir,
            )?;
        }
        StageSidecarJournalMarker::Valid => {}
    }
    match rustix::fs::statat(&sidecar_fd, "attempts", AtFlags::SYMLINK_NOFOLLOW) {
        Err(e) if e == Errno::NOENT => return Ok(HashSet::new()),
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile => {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        Ok(_) => {}
    }
    let mut journal: std::fs::File = match rustix::fs::openat(
        &sidecar_fd,
        "attempts",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd.into(),
        Err(e) if e == Errno::NOENT => return Ok(HashSet::new()),
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
    };
    let bytes = {
        use std::io::Read as _;
        let mut buf = Vec::new();
        if std::io::Read::by_ref(&mut journal)
            .take(STAGE_SIDECAR_JOURNAL_READ_CAP + 1)
            .read_to_end(&mut buf)
            .is_err()
        {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        buf
    };
    if bytes.len() as u64 > STAGE_SIDECAR_JOURNAL_READ_CAP {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    parse_stage_sidecar_journal_bytes(&bytes, stage_dir)
}

/// Read the attempt journal into the set of journaled attempt suffixes.
///
/// An absent journal is the empty set (no owned temps). A present journal
/// must be a regular file, never followed (`symlink_metadata` check before
/// open); it is read with a bounded read
/// (`STAGE_SIDECAR_JOURNAL_READ_CAP + 1`, longer fails closed) and parsed by
/// `parse_stage_sidecar_journal_bytes`. A symlink or non-regular occupant,
/// an over-cap journal, or a malformed complete line all fail closed with
/// the ambiguous-owner error before anything is removed or created.
#[cfg(not(unix))]
fn stage_sidecar_journal_suffixes(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<HashSet<String>> {
    let journal_path = sidecar_path.join(stage_owner_sidecar_journal_name());
    match stage_sidecar_journal_owner_marker_state(sidecar_path, expected_owner, stage_dir)? {
        StageSidecarJournalMarker::Absent => match std::fs::symlink_metadata(&journal_path) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(HashSet::new()),
            _ => return Err(ambiguous_stage_owner_err(stage_dir)),
        },
        StageSidecarJournalMarker::StaleInterrupted => {
            adopt_stale_stage_sidecar_journal_marker(sidecar_path, expected_owner, stage_dir)?;
        }
        StageSidecarJournalMarker::Pending {
            base_digest_hex,
            suffix_hex,
        } => {
            recover_pending_stage_sidecar_journal(
                sidecar_path,
                expected_owner,
                &base_digest_hex,
                &suffix_hex,
                stage_dir,
            )?;
        }
        StageSidecarJournalMarker::Valid => {}
    }
    match std::fs::symlink_metadata(&journal_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(HashSet::new()),
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        Ok(_) => {}
    }
    let bytes = match std::fs::File::open(&journal_path) {
        Ok(mut journal) => {
            use std::io::Read as _;
            let mut buf = Vec::new();
            match std::io::Read::by_ref(&mut journal)
                .take(STAGE_SIDECAR_JOURNAL_READ_CAP + 1)
                .read_to_end(&mut buf)
            {
                Ok(_) => buf,
                Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(HashSet::new()),
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
    };
    if bytes.len() as u64 > STAGE_SIDECAR_JOURNAL_READ_CAP {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    parse_stage_sidecar_journal_bytes(&bytes, stage_dir)
}

/// Append one attempt suffix to the journal, establishing ownership BEFORE
/// the temp is created. The caller must not create the temp when this fails.
///
/// The append first repairs a torn tail (seq955): the existing content is
/// read bounded (`STAGE_SIDECAR_JOURNAL_READ_CAP + 1`, over-cap fails
/// closed as today) and the file is truncated to the end of the last
/// complete line before the new record is written at that offset and synced.
/// A crash mid-append leaves an unterminated tail; concatenating the next
/// record onto it would create a malformed over-long line that wedges the
/// NEXT pass, so the repair must happen before every append. The repaired
/// prefix plus the fresh suffix is then durably published as a pending
/// intent inside `attempts-owner` (file plus dir synced) BEFORE the record
/// write; the suffix plus `'\n'` is written in ONE `write_all`, the file
/// is synced and the container dir is synced, then the pending intent is
/// replaced by the stable v2 marker for the full bytes. A synced journal
/// line means its temp may exist. Any error fails closed with the
/// ambiguous-owner error.
///
/// Unix opens `attempts` with `O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC`
/// relative to the pinned container dirfd (read+write so the current
/// content/length can be repaired, not append-only): an existing symlink
/// journal fails closed (never followed). Other platforms check with
/// `symlink_metadata` that an existing occupant (if any) is a regular file
/// before opening read+write+create (best effort; unix never follows).
#[cfg(unix)]
fn journal_stage_sidecar_attempt(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    suffix_hex: &str,
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    ensure_stage_sidecar_journal_owner_marker(sidecar_path, expected_owner, stage_dir)?;
    use rustix::fs::{Mode, OFlags};
    use std::io::{Read as _, Seek as _, Write as _};
    let sidecar_fd: rustix::fd::OwnedFd = match rustix::fs::open(
        sidecar_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
    };
    let journal_fd: rustix::fd::OwnedFd = match rustix::fs::openat(
        &sidecar_fd,
        "attempts",
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH,
    ) {
        Ok(fd) => fd,
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
    };
    {
        let mut journal: std::fs::File = journal_fd.into();
        let mut bytes = Vec::new();
        if std::io::Read::by_ref(&mut journal)
            .take(STAGE_SIDECAR_JOURNAL_READ_CAP + 1)
            .read_to_end(&mut bytes)
            .is_err()
        {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        if bytes.len() as u64 > STAGE_SIDECAR_JOURNAL_READ_CAP {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        let complete_len = stage_sidecar_journal_complete_len(&bytes);
        // Fail closed WITHOUT mutation on a foreign tail: only a genuine
        // torn hex tail after a digest-matching prefix may be repaired.
        // `ensure` already verified the digest for these bytes (stable under
        // the save lock); re-check the tail shape here before truncating so
        // a foreign non-hex/overlong tail is preserved byte-identical.
        {
            let complete_usize = complete_len as usize;
            let tail = &bytes[complete_usize..];
            if !tail.is_empty() && !stage_sidecar_journal_tail_is_genuine_torn(tail) {
                return Err(ambiguous_stage_owner_err(stage_dir));
            }
        }
        if journal.set_len(complete_len).is_err() {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        if complete_len < bytes.len() as u64 {
            // Torn-tail truncation shortened the file: sync the truncation
            // before writing the new record, so a power-loss-resurrected
            // torn tail cannot overwrite the record region.
            // seq963 seam: fail-closed hook for the torn-tail repair sync
            // lives inside this branch at the sync it guards, so an injected
            // failure short-circuits exactly where a sync_all failure would,
            // before any record write. The ensure-dir pass truncates the
            // journal to zero before this append runs, so a seeded torn tail
            // never reaches this branch through a full save; the branch is
            // reachable via fresh-container retry appends and is exercised
            // directly by helper-level tests. No-op outside test builds.
            // Repair preserves the complete prefix, so its digest is
            // unchanged and needs no marker rewrite.
            if stage_sync_test_event("torn_tail_sync", sidecar_path).is_err() {
                return Err(ambiguous_stage_owner_err(stage_dir));
            }
            if journal.sync_all().is_err() {
                return Err(ambiguous_stage_owner_err(stage_dir));
            }
        }
        // Exact-record intent: durably publish the pending marker for the
        // repaired complete prefix plus this suffix BEFORE the record write,
        // so a crash at any point below is attributable and recoverable.
        // The marker sync (file plus dir) precedes the journal write; the
        // stable marker below follows the journal+dir syncs.
        publish_pending_stage_sidecar_journal_marker(
            sidecar_path,
            expected_owner,
            &bytes[..complete_len as usize],
            suffix_hex,
            stage_dir,
        )?;
        let _ = stage_sync_test_event("pending_marker_sync", sidecar_path);
        if journal
            .seek(std::io::SeekFrom::Start(complete_len))
            .is_err()
        {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        let _ = stage_sync_test_event("journal_append", sidecar_path);
        if journal
            .write_all(format!("{suffix_hex}\n").as_bytes())
            .is_err()
        {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        if journal.sync_all().is_err() {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        // New complete prefix is the repaired prefix plus the fresh record.
        // Compute without re-reading (stable under the save lock).
        let mut new_complete = bytes[..complete_len as usize].to_vec();
        new_complete.extend_from_slice(format!("{suffix_hex}\n").as_bytes());
        drop(journal);
        if rustix::fs::fsync(&sidecar_fd).is_err() {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        // Bind the marker to the exact bytes just synced, before relying.
        rewrite_stage_sidecar_journal_owner_marker(
            sidecar_path,
            expected_owner,
            &new_complete,
            stage_dir,
        )?;
        Ok(())
    }
}

/// Append one attempt suffix to the journal, establishing ownership BEFORE
/// the temp is created. The caller must not create the temp when this fails.
///
/// The append first repairs a torn tail (seq955): the existing content is
/// read bounded (`STAGE_SIDECAR_JOURNAL_READ_CAP + 1`, over-cap fails
/// closed as today) and the file is truncated to the end of the last
/// complete line before the new record is written at that offset and synced.
/// A crash mid-append leaves an unterminated tail; concatenating the next
/// record onto it would create a malformed over-long line that wedges the
/// NEXT pass, so the repair must happen before every append. The repaired
/// prefix plus the fresh suffix is then durably published as a pending
/// intent inside `attempts-owner` BEFORE the record write; the suffix plus
/// `'\n'` is written in ONE `write_all` and the file is synced, so a
/// synced journal line means its temp may exist, then the pending intent is
/// replaced by the stable v2 marker. The container dir sync is
/// best-effort via `sync_sidecar_dir_best_effort` (seq956: Windows cannot
/// open a directory with `File::open(path).sync_all()`). The journal FILE
/// `sync_all` stays mandatory on all platforms. Any other error fails closed
/// with the ambiguous-owner error.
#[cfg(not(unix))]
fn journal_stage_sidecar_attempt(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    suffix_hex: &str,
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    ensure_stage_sidecar_journal_owner_marker(sidecar_path, expected_owner, stage_dir)?;
    use std::io::{Read as _, Seek as _, Write as _};
    let journal_path = sidecar_path.join(stage_owner_sidecar_journal_name());
    match std::fs::symlink_metadata(&journal_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        Ok(_) => {}
    }
    let mut journal = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&journal_path)
    {
        Ok(journal) => journal,
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
    };
    let mut bytes = Vec::new();
    if std::io::Read::by_ref(&mut journal)
        .take(STAGE_SIDECAR_JOURNAL_READ_CAP + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    if bytes.len() as u64 > STAGE_SIDECAR_JOURNAL_READ_CAP {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    let complete_len = stage_sidecar_journal_complete_len(&bytes);
    // Fail closed WITHOUT mutation on a foreign tail: only a genuine torn
    // hex tail after a digest-matching prefix may be repaired.
    {
        let complete_usize = complete_len as usize;
        let tail = &bytes[complete_usize..];
        if !tail.is_empty() && !stage_sidecar_journal_tail_is_genuine_torn(tail) {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
    }
    if journal.set_len(complete_len).is_err() {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    if complete_len < bytes.len() as u64 {
        // Torn-tail truncation shortened the file: sync the truncation
        // before writing the new record, so a power-loss-resurrected torn
        // tail cannot overwrite the record region.
        // seq963 seam (mirrors the unix branch): fail-closed hook for the
        // torn-tail repair sync lives inside this branch at the sync it
        // guards, so an injected failure short-circuits exactly where a
        // sync_all failure would, before any record write. The ensure-dir
        // pass truncates the journal to zero before this append runs, so a
        // seeded torn tail never reaches this branch through a full save;
        // the branch is reachable via fresh-container retry appends and is
        // exercised directly by helper-level tests. No-op outside test
        // builds.
        // Repair preserves the complete prefix, so its digest is unchanged.
        if stage_sync_test_event("torn_tail_sync", sidecar_path).is_err() {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        if journal.sync_all().is_err() {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
    }
    // Exact-record intent: durably publish the pending marker for the
    // repaired complete prefix plus this suffix BEFORE the record write.
    publish_pending_stage_sidecar_journal_marker(
        sidecar_path,
        expected_owner,
        &bytes[..complete_len as usize],
        suffix_hex,
        stage_dir,
    )?;
    let _ = stage_sync_test_event("pending_marker_sync", sidecar_path);
    if journal
        .seek(std::io::SeekFrom::Start(complete_len))
        .is_err()
    {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    let _ = stage_sync_test_event("journal_append", sidecar_path);
    if journal
        .write_all(format!("{suffix_hex}\n").as_bytes())
        .is_err()
    {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    if journal.sync_all().is_err() {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    let mut new_complete = bytes[..complete_len as usize].to_vec();
    new_complete.extend_from_slice(format!("{suffix_hex}\n").as_bytes());
    drop(journal);
    sync_sidecar_dir_best_effort(sidecar_path);
    // Bind the marker to the exact bytes just synced, before relying.
    rewrite_stage_sidecar_journal_owner_marker(
        sidecar_path,
        expected_owner,
        &new_complete,
        stage_dir,
    )?;
    Ok(())
}

/// Truncate the attempt journal to zero after enumeration+retirement passed
/// and before journaling the new attempt (seq957 journal end-of-life).
///
/// Truncation happens only after the bounded enumeration passed fully, the
/// collected own-residue temps were removed, and those removals were made
/// durable by a container-dir sync (seq959 ordering: retirement durable
/// before the records that authorize it are discarded), so no present temp
/// still needs its record: retired temps are gone, and non-retired journaled
/// entries (for example symlink-swapped temps that became
/// foreign-preserved) need no record either. A crash during or after the
/// truncate leaves an empty or pre-truncate journal, both of which parse,
/// and no temp is created until the new record is appended+synced. Every
/// ensure-dir pass therefore truncates before it appends exactly one record,
/// and appends happen nowhere else, so journal content is always at most one
/// complete record (plus a torn tail under 65 bytes) after any sequence of
/// writer crashes; the 128 KiB read cap therefore only ever rejects
/// foreign/oversized journals.
///
/// Unix pins the container dirfd and addresses `attempts` relative to it
/// with `NOFOLLOW`; an absent journal is a vacuous success. The file
/// `sync_all` and the container dir `fsync` are mandatory. The non-unix
/// branch keeps the same `symlink_metadata` regular-file gate, the file
/// `sync_all` stays mandatory, and the container dir sync is best-effort
/// (seq956).
#[cfg(unix)]
fn truncate_stage_sidecar_journal(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    let _ = stage_sync_test_event("journal_truncate", sidecar_path);
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;
    let sidecar_fd: rustix::fd::OwnedFd = match rustix::fs::open(
        sidecar_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
    };
    match rustix::fs::statat(&sidecar_fd, "attempts", AtFlags::SYMLINK_NOFOLLOW) {
        Err(e) if e == Errno::NOENT => return Ok(()),
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile => {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        Ok(_) => {}
    }
    let journal_fd: rustix::fd::OwnedFd = match rustix::fs::openat(
        &sidecar_fd,
        "attempts",
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Err(e) if e == Errno::NOENT => return Ok(()),
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        Ok(fd) => fd,
    };
    {
        let journal: std::fs::File = journal_fd.into();
        if journal.set_len(0).is_err() {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        if journal.sync_all().is_err() {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
    }
    if rustix::fs::fsync(&sidecar_fd).is_err() {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    // Journal is now empty and durable; bind the marker to empty before the
    // fresh append relies on it (seq959 ordering preserved: retirement dir
    // sync already happened above, truncate before append).
    rewrite_stage_sidecar_journal_owner_marker(sidecar_path, expected_owner, b"", stage_dir)?;
    Ok(())
}

/// Truncate the attempt journal to zero after enumeration+retirement passed
/// and before journaling the new attempt (seq957 journal end-of-life).
///
/// See the unix branch for the crash-safety contract (retirements are
/// dir-synced before truncation, seq959). The existing occupant
/// (if any) must be a regular file (`symlink_metadata`, never followed);
/// absent is a vacuous success. The file `sync_all` stays mandatory; the
/// container dir sync is best-effort via `sync_sidecar_dir_best_effort`
/// (seq956: Windows cannot open a directory with
/// `File::open(path).sync_all()`).
#[cfg(not(unix))]
fn truncate_stage_sidecar_journal(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    let _ = stage_sync_test_event("journal_truncate", sidecar_path);
    let journal_path = sidecar_path.join(stage_owner_sidecar_journal_name());
    match std::fs::symlink_metadata(&journal_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        Ok(_) => {}
    }
    let journal = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&journal_path)
    {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        Ok(journal) => journal,
    };
    if journal.set_len(0).is_err() {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    if journal.sync_all().is_err() {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    drop(journal);
    sync_sidecar_dir_best_effort(sidecar_path);
    rewrite_stage_sidecar_journal_owner_marker(sidecar_path, expected_owner, b"", stage_dir)?;
    Ok(())
}

/// Per-attempt temp suffix entropy (seq945).
///
/// 32 fresh bytes from the OS RNG (`rand::rngs::OsRng`, the same source
/// `qid-core` uses for its peppers), hex-encoded to the 64-char suffix. The
/// suffix is unpredictable before the attempt runs, so no pre-existing peer
/// entry can match a future attempt's temp name, and a name collision under
/// fresh entropy only retries with new randomness (bounded tries in the
/// publish loop).
fn stage_sidecar_attempt_suffix_hex() -> String {
    use rand::RngCore as _;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    qid_core::util::hex_encode_lower(&bytes)
}

/// Attempt-temp path for a given suffix inside the sidecar container.
fn stage_owner_sidecar_attempt_temp_path(
    sidecar_path: &std::path::Path,
    suffix_hex: &str,
) -> std::path::PathBuf {
    sidecar_path.join(format!(
        "{}{suffix_hex}",
        stage_owner_sidecar_attempt_temp_prefix()
    ))
}

/// Best-effort directory sync after the inner rename (mirrors the call-site
/// stage-dir sync). Failures are ignored: durability of the rename itself is
/// provided by the temp `sync_all` before the rename.
fn sync_sidecar_dir_best_effort(sidecar_path: &std::path::Path) {
    if let Ok(dir) = File::open(sidecar_path) {
        let _ = dir.sync_all();
    }
}

/// Fail-closed ambiguous-owner error for the save gate.
fn ambiguous_stage_owner_err(stage_dir: &std::path::Path) -> std::io::Error {
    std::io::Error::new(
        ErrorKind::InvalidData,
        ambiguous_stage_owner_message(stage_dir),
    )
}

/// Fresh temp publication: journal the attempt, then `create_new` an
/// `owner.tmp-<fresh hex>` temp, write the exact versioned marker bytes,
/// `sync_all`, then atomically `rename` the temp to the inner `owner`.
///
/// Ownership is established BEFORE the temp exists: each try first appends
/// the fresh suffix to the `attempts` journal in one write and syncs it
/// (see `journal_stage_sidecar_attempt`); a journal failure fails closed
/// without creating the temp. Up to four tries, each with a fresh
/// unpredictable suffix: an `AlreadyExists` collision (a guessed name or
/// residue under the same name, which fresh per-attempt entropy makes
/// infeasible) retries with new entropy instead of failing; a fifth
/// collision fails closed as ambiguous. On write/sync failure the
/// just-created temp (created by this call) is removed and the original
/// error is returned (no retry). A rename failure returns the error with
/// the just-created temp left in place as journaled residue for the next
/// publish. The container dir is synced best-effort after a successful
/// rename.
fn publish_fresh_inner_via_temp(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    use std::io::Write as _;
    let versioned = stage_owner_marker_content(expected_owner);
    let inner_path = stage_owner_sidecar_inner_path(sidecar_path);
    for _ in 0..4 {
        let suffix = stage_sidecar_attempt_suffix_hex();
        // Ownership first: journal (and sync) the attempt before the temp
        // exists. A journal failure fails closed without creating the temp.
        if journal_stage_sidecar_attempt(sidecar_path, expected_owner, &suffix, stage_dir).is_err()
        {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        let temp_path = stage_owner_sidecar_attempt_temp_path(sidecar_path, &suffix);
        let mut marker = match File::create_new(&temp_path) {
            Ok(marker) => marker,
            // Name collision under fresh entropy: retry with a new suffix.
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        };
        let result = marker
            .write_all(versioned.as_bytes())
            .and_then(|()| marker.sync_all());
        if let Err(e) = result {
            let _ = std::fs::remove_file(&temp_path);
            return Err(e);
        }
        std::fs::rename(&temp_path, &inner_path)?;
        sync_sidecar_dir_best_effort(sidecar_path);
        return Ok(());
    }
    Err(ambiguous_stage_owner_err(stage_dir))
}

/// Publish the inner marker file via journal-then-temp atomic rename.
///
/// The inner `owner` is never `create_new`-written directly; it appears
/// only as the target of an atomic rename of a fully-written-and-synced
/// `owner.tmp` temp, so a crash can never leave a partial inner marker
/// behind. Any partial/empty inner file is therefore foreign by
/// construction and fails closed (see `stage_sidecar_inner_is_valid`).
///
/// Flow (only when a valid inner marker is absent, i.e. legacy migration):
/// 1. Ensure the container: absent digest path is published with
///    `create_dir` (empty by construction, so its journal starts absent and
///    its enumeration trivially passes); a present digest path must be a
///    real directory (`symlink_metadata`, never followed) or the save fails
///    closed. A `create_dir` `AlreadyExists` race re-stats: a real directory
///    proceeds down the pre-existing-container path, anything else fails
///    closed.
/// 2. For a pre-existing container, read the `attempts` journal (absent is
///    the empty set; malformed fails closed touching nothing) and enumerate
///    its entries ONCE (this publish path only, never steady state) with a
///    hard cap of 4096 entries (seq946): entries are streamed from
///    `read_dir` without ever collecting them all. Each entry is classified
///    by name: `owner` and `attempts` are structural and skipped; a
///    non-pattern entry (a fixed `owner.tmp` of any content, peer files,
///    subdirs, symlinks) fails closed touching nothing; a pattern entry
///    (`owner.tmp-<64 hex>`) whose suffix is journaled and whose entry is a
///    regular single-link file is own residue collected for removal, while
///    every other pattern entry is foreign-preserved and ignored (seq948:
///    pattern alone is not provenance; seq953: content proves nothing).
///    More than 65 foreign pattern entries fails closed touching nothing
///    (journaled retirees do not count against the bound). A `read_dir`
///    open failure, a `read_dir` iterator error, or more than 4096 entries
///    all fail closed touching nothing.
/// 3. After the enumeration passes fully, remove the collected own-residue
///    temps (`remove_file`; a removal failure fails closed ambiguous),
///    then fresh-publish.
/// 4. Fresh temp publication with a journaled unpredictable attempt name
///    (see `publish_fresh_inner_via_temp`): the suffix is journaled and
///    synced before the temp is created, so both the fresh-container path
///    and the pre-existing-container path share the journaled publish.
///    A freshly created container is empty by construction, so its journal
///    starts absent and step 2 trivially passes there.
///
/// Recovery attribution does NOT change: only the exact inner bytes (or the
/// exact versioned `owner`) authorize; temps never authorize, the journal is
/// never consulted there, and recovery performs no enumeration.
fn publish_stage_sidecar_inner(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    // Keep the validity order: a valid inner marker proceeds, a
    // present-but-invalid (foreign) inner marker fails closed before any
    // enumeration, and only an absent inner marker reaches publication.
    match stage_sidecar_inner_is_valid(sidecar_path, expected_owner, stage_dir) {
        Ok(true) => return Ok(()),
        Err(e) => return Err(e),
        Ok(false) => {}
    }
    // Step 1: ensure the container.
    let created_by_us = match std::fs::symlink_metadata(sidecar_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => match std::fs::create_dir(sidecar_path) {
            Ok(()) => true,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                match std::fs::symlink_metadata(sidecar_path) {
                    Ok(meta) if meta.file_type().is_dir() => false,
                    _ => return Err(ambiguous_stage_owner_err(stage_dir)),
                }
            }
            Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        },
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        Ok(meta) if meta.file_type().is_dir() => false,
        // Non-directory occupant (regular file, symlink, or other) at the
        // digest path blocks legacy migration.
        _ => return Err(ambiguous_stage_owner_err(stage_dir)),
    };
    if created_by_us {
        // Fresh container is empty by construction: publish directly.
        return publish_fresh_inner_via_temp(sidecar_path, expected_owner, stage_dir);
    }
    // Pre-existing container: delegate to the existing-dir orchestration
    // (single enumeration, temp classification, fresh/promote publication).
    ensure_sidecar_inner_in_existing_dir(sidecar_path, expected_owner, stage_dir)
}

/// Ensure a valid inner marker inside an already-existing sidecar directory.
///
/// A valid inner marker proceeds; a present-but-invalid (foreign) inner
/// marker fails closed before any enumeration; an absent inner marker is
/// published via the journaled temp+rename protocol after reading the
/// `attempts` journal and one bounded enumeration of the sidecar container
/// on this legacy-migration path only.
/// The enumeration streams `read_dir` with a hard cap of 4096 entries
/// (seq946); only pattern entries whose suffix is journaled and whose entry
/// is a regular single-link file are ever removed, and only after the
/// enumeration passes fully. Non-journaled pattern data of any content is
/// foreign-preserved and ignored. Any other container state (malformed
/// journal, non-pattern entry, more than 65 foreign pattern entries,
/// oversized container, iterator error, removal failure) fails closed with
/// the directory and its non-own contents untouched (nothing is removed on
/// failure paths).
fn ensure_sidecar_inner_in_existing_dir(
    sidecar_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
    stage_dir: &std::path::Path,
) -> std::io::Result<()> {
    // Keep the validity order: a valid inner marker proceeds, a
    // present-but-invalid (foreign) inner marker fails closed before any
    // enumeration, and only an absent inner marker reaches publication.
    // (The caller just established absence, so `Ok(true)` here only wins a
    // publication race and `Err` only loses one; both are safe.)
    match stage_sidecar_inner_is_valid(sidecar_path, expected_owner, stage_dir) {
        Ok(true) => return Ok(()),
        Err(e) => return Err(e),
        Ok(false) => {}
    }
    // Ownership record first: absent is the empty set, malformed fails
    // closed touching nothing (ambiguous owner, nothing removed/created).
    let journaled = stage_sidecar_journal_suffixes(sidecar_path, expected_owner, stage_dir)?;
    // Bounded enumeration: stream entries, never `collect` them all (seq946
    // unbounded allocation on a peer directory). At most 4096 entries are
    // examined; at most 65 non-journaled (foreign) pattern entries are
    // tolerated (seq946 bound for foreign clutter). Journaled retirees do
    // not count against the bound (seq953). `owner` and `attempts` are
    // structural and skipped. Pattern alone is not provenance (seq948):
    // only journal membership plus a regular single-link file retires.
    const MAX_CONTAINER_ENTRIES: usize = 4096;
    const MAX_FOREIGN_PATTERN_TEMPS: usize = 65;
    let mut own_temps: Vec<std::path::PathBuf> = Vec::new();
    let mut foreign_pattern_temps: usize = 0;
    let mut examined: usize = 0;
    let entries = match std::fs::read_dir(sidecar_path) {
        Ok(entries) => entries,
        // Cannot enumerate reliably: fail closed touching nothing.
        Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            // Iterator-level error: cannot enumerate reliably, fail closed
            // touching nothing (including own residue collected so far).
            Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        };
        examined += 1;
        if examined > MAX_CONTAINER_ENTRIES {
            // More than 4096 entries: oversized container (possibly a peer
            // repository root). Fail closed touching nothing; the iterator
            // is dropped here, so no unbounded allocation happened.
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        let file_name = entry.file_name();
        if file_name.as_os_str() == std::ffi::OsStr::new(stage_owner_sidecar_inner_name())
            || file_name.as_os_str() == std::ffi::OsStr::new(stage_owner_sidecar_journal_name())
            || file_name.as_os_str()
                == std::ffi::OsStr::new(stage_owner_sidecar_journal_owner_name())
        {
            // Structural entries: the inner marker (handled by the validity
            // order above; a raced-in `owner` carries this store's exact
            // versioned bytes when valid) and the journal itself. Never
            // retired, never counted, never fail-closed.
            continue;
        }
        let Some(suffix) = stage_sidecar_attempt_suffix(&file_name) else {
            // Not our pattern: a fixed `owner.tmp` of any content (seq945:
            // indistinguishable from a peer directory's file), peer/user
            // data, a subdir, a symlink. Fail closed touching nothing,
            // including the own residue collected so far.
            return Err(ambiguous_stage_owner_err(stage_dir));
        };
        // Pattern entry: only journal membership retires, never content or
        // the name alone. A journaled suffix must still be a regular
        // single-link file; anything else (suffix not journaled, non-regular,
        // hard-linked, or a per-entry metadata error such as a file that
        // vanished underfoot) is foreign-preserved and ignored: it neither
        // blocks publication (within the bound below) nor is collected for
        // removal.
        if !journaled.contains(suffix.as_str()) {
            foreign_pattern_temps += 1;
            continue;
        }
        let is_retiree = match std::fs::symlink_metadata(entry.path()) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    false
                } else {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt as _;
                        meta.nlink() == 1
                    }
                    #[cfg(not(unix))]
                    {
                        true
                    }
                }
            }
            Err(_) => false,
        };
        if !is_retiree {
            foreign_pattern_temps += 1;
            continue;
        }
        own_temps.push(entry.path());
    }
    // Foreign clutter beyond the bound fails closed touching nothing;
    // journaled retirees never count (seq953: our own crash-after-create
    // empty temps retire instead of wedging the save).
    if foreign_pattern_temps > MAX_FOREIGN_PATTERN_TEMPS {
        return Err(ambiguous_stage_owner_err(stage_dir));
    }
    // Enumeration passed fully, so creating a journal ownership marker has
    // no side effect on a directory already known to contain peer data.
    // Existing journals without this marker were rejected by the reader.
    ensure_stage_sidecar_journal_owner_marker(sidecar_path, expected_owner, stage_dir)?;
    // Enumeration passed fully: every collected temp is journaled own
    // residue. Remove our residue, then publish fresh. A removal failure
    // fails closed ambiguous (temps already removed stay removed: they met
    // the full predicate, and the residue lifecycle ends at the next
    // publish).
    for temp_path in &own_temps {
        let _ = stage_sync_test_event("retire_remove", sidecar_path);
        if std::fs::remove_file(temp_path).is_err() {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
    }
    // Crash-ordering (seq959): retirement must be durable before the journal
    // records that authorize it are discarded. Sync the container directory
    // after all removals succeed and before truncating the journal; placed
    // unconditionally (even when nothing was retired) for simplicity. Unix
    // fsyncs the pinned container dirfd and fails closed before any
    // truncation, leaving the journal intact so a retry pass re-derives
    // ownership; non-unix syncs best-effort (seq956 consistency).
    #[cfg(unix)]
    {
        if stage_sync_test_event("retire_dir_sync", sidecar_path).is_err() {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
        use rustix::fs::{Mode, OFlags};
        let sync_fd = match rustix::fs::open(
            sidecar_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(_) => return Err(ambiguous_stage_owner_err(stage_dir)),
        };
        if rustix::fs::fsync(&sync_fd).is_err() {
            return Err(ambiguous_stage_owner_err(stage_dir));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = stage_sync_test_event("retire_dir_sync", sidecar_path);
        sync_sidecar_dir_best_effort(sidecar_path);
    }
    // Journal end-of-life (seq957): truncate to zero after enumeration,
    // retirement, and the retirement dir-sync above passed, and before
    // journaling the new attempt. Truncation happens only here, so no
    // present temp still needs its record (retired ones are gone and that
    // removal is durable; non-retired journaled entries such as
    // symlink-swapped temps became foreign-preserved, which is safe). A
    // crash during or after truncate leaves an empty or pre-truncate
    // journal, both parseable, and no temp is created until the new record
    // is appended+synced. A truncate failure fails closed without creating
    // a temp.
    truncate_stage_sidecar_journal(sidecar_path, expected_owner, stage_dir)?;
    publish_fresh_inner_via_temp(sidecar_path, expected_owner, stage_dir)
}

fn establish_stage_owner_marker(
    stage_dir: &std::path::Path,
    owner_path: &std::path::Path,
    expected_owner: &std::ffi::OsStr,
) -> std::io::Result<()> {
    use std::io::Write as _;
    let sidecar_path = stage_owner_sidecar_path(stage_dir, expected_owner);
    match File::create_new(owner_path) {
        Ok(mut marker) => {
            let result = marker
                .write_all(stage_owner_marker_content(expected_owner).as_bytes())
                .and_then(|()| marker.sync_all());
            if let Err(e) = result {
                let _ = std::fs::remove_file(owner_path);
                return Err(e);
            }
            return Ok(());
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    match std::fs::symlink_metadata(owner_path) {
        Ok(meta) if meta.file_type().is_file() => {}
        // Symlink, directory, other non-regular entry, or a marker that
        // vanished underfoot: never overwrite; fail closed before staging.
        _ => {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                ambiguous_stage_owner_message(stage_dir),
            ));
        }
    }
    let versioned_bytes = stage_owner_marker_content(expected_owner).into_bytes();
    let legacy_bytes = stage_owner_marker_legacy_content(expected_owner).into_bytes();
    // Bounded read: at most one byte past the longer marker; a longer file
    // matches neither.
    let bound = versioned_bytes.len().max(legacy_bytes.len()) + 1;
    let bytes = match std::fs::File::open(owner_path) {
        Ok(mut file) => {
            use std::io::Read as _;
            let mut buf = Vec::with_capacity(bound);
            match std::io::Read::by_ref(&mut file)
                .take(bound as u64)
                .read_to_end(&mut buf)
            {
                Ok(_) => buf,
                Err(_) => {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        ambiguous_stage_owner_message(stage_dir),
                    ));
                }
            }
        }
        Err(_) => {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                ambiguous_stage_owner_message(stage_dir),
            ));
        }
    };
    // A swapped-in symlink/directory between the first check and the read
    // must not be trusted through the followed open.
    match std::fs::symlink_metadata(owner_path) {
        Ok(meta) if meta.file_type().is_file() => {}
        _ => {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                ambiguous_stage_owner_message(stage_dir),
            ));
        }
    }
    if owner_marker_bytes_match(&bytes, &versioned_bytes) {
        return Ok(());
    }
    if !owner_marker_bytes_match(&bytes, &legacy_bytes) {
        // Foreign, padded, versioned-for-another-store, garbage or
        // unreadable: fail closed even with a valid inner marker,
        // so conflicting owner data is never ignored.
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            ambiguous_stage_owner_message(stage_dir),
        ));
    }
    // Exact legacy bytes: only the versioned inner marker inside the
    // store-specific sidecar container authorizes a save (legacy alone and
    // the digest directory alone never do). The inner `owner` is published
    // only by journal-then-temp atomic rename; a partial inner is foreign by
    // construction, and an interrupted publication strands only journaled
    // attempt temps, which the publish path removes by journal membership
    // after its bounded enumeration passes. Recovery attribution is
    // unchanged: exact inner bytes authorize, temps never do, the journal is
    // never consulted there, and recovery performs no enumeration.
    publish_stage_sidecar_inner(&sidecar_path, expected_owner, stage_dir)
}

/// Reclaim an abandoned `<stage_dir>/current.tmp` left by an interrupted
/// save, without ever following a symlinked stage directory and without
/// deleting predecessor-owned bytes.
///
/// The stage directory is opened once with
/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, which refuses symlinks
/// (`ELOOP`) and non-directories (`ENOTDIR`): both are foreign and skipped
/// silently, as is a missing stage directory (`ENOENT`). The artifact is
/// then inspected (`statat` with `SYMLINK_NOFOLLOW`) relative to the pinned
/// handle, so renaming the stage pathname afterwards cannot redirect
/// recovery at a foreign directory. `unlinkat` never follows a
/// final symlink, so an entry swapped after the `statat` can at most affect
/// a link inside the already-pinned directory, never foreign contents.
/// Only a regular file is considered; anything else is unproven and left
/// alone. A regular `current.tmp` is removed only when it is attributable
/// to the opening store (see `stage_tmp_is_attributable`): either the
/// `owner` marker is a regular file (checked with `SYMLINK_NOFOLLOW`, never
/// followed) whose bytes are exactly the versioned marker for the opening
/// store, or the inner marker file inside the store-specific reserved
/// sidecar container (see `stage_owner_sidecar_name` and
/// `stage_owner_sidecar_inner_name`) is a regular file whose bytes are
/// exactly the versioned marker (pinned through the opened sidecar dirfd,
/// never via a `"<digest>/owner"` path string). Directory name/type is NOT
/// provenance (seq941 exact-name collision): a pre-created digest directory
/// alone never attributes. An exact bare
/// legacy `owner` alone never attributes: before the stage-namespace
/// reservation it was not reserved and may be pre-existing user data. When
/// the inner marker authorizes, the `owner` file (if present) must still
/// be exactly versioned or exactly legacy; a present foreign/padded/
/// non-regular/unreadable `owner` is conflicting data and stays
/// unattributable even with a valid inner marker, while a missing `owner`
/// lets a valid inner marker authorize (supports owner-file removal).
/// Otherwise the
/// bytes are unattributable -- possibly committed at this slot by a
/// predecessor version -- and recovery refuses to open, naming the ambiguous
/// stage file and instructing the operator to move it aside (or remove it
/// after confirming it is not a needed store) and retry. Other errors name
/// the stage path. The sidecar container plus its inner marker file is long-lived
/// authorization metadata for the
/// stage-dir lifecycle, not per-save temporary state.
#[cfg(unix)]
fn recover_owned_stage(
    stage_dir: &std::path::Path,
    expected_owner: Option<&std::ffi::OsStr>,
) -> QidResult<()> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;

    let stage_tmp = stage_dir.join("current.tmp");
    let dirfd = match rustix::fs::open(
        stage_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(dirfd) => dirfd,
        Err(e) if e == Errno::NOENT || e == Errno::LOOP || e == Errno::NOTDIR => {
            return Ok(());
        }
        Err(e) => {
            return Err(QidError::Internal {
                message: format!(
                    "failed to inspect store stage directory '{}': {e}",
                    stage_dir.display()
                ),
            });
        }
    };
    let file_type = match rustix::fs::statat(&dirfd, "current.tmp", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => FileType::from_raw_mode(stat.st_mode),
        Err(e) if e == Errno::NOENT => return Ok(()),
        Err(e) => {
            return Err(QidError::Internal {
                message: format!(
                    "failed to inspect store stage file '{}': {e}",
                    stage_tmp.display()
                ),
            });
        }
    };
    if file_type != FileType::RegularFile {
        // Symlink, directory or other non-regular entry at the exact stage
        // name: unproven, never deleted, never fails open.
        return Ok(());
    }
    if stage_tmp_is_attributable(&dirfd, expected_owner) {
        match rustix::fs::unlinkat(&dirfd, "current.tmp", AtFlags::empty()) {
            Ok(()) => Ok(()),
            Err(e) if e == Errno::NOENT => Ok(()),
            Err(e) => Err(QidError::Internal {
                message: format!(
                    "failed to remove abandoned store stage file '{}': {e}",
                    stage_tmp.display()
                ),
            }),
        }
    } else {
        Err(QidError::Internal {
            message: format!(
                "ambiguous store stage file '{}': ownership cannot be proven (missing or mismatched stage owner marker); move it aside (or remove it after confirming it is not a needed store) and retry",
                stage_tmp.display()
            ),
        })
    }
}

/// Whether `current.tmp` (already known to be a regular file relative to the
/// pinned `dirfd`) is attributable to the opening store.
///
/// Either the `owner` marker is a regular file (never followed) whose bytes
/// are exactly the versioned marker for the opening store (see
/// `stage_owner_marker_content`), or the inner marker file inside the
/// store-specific reserved sidecar container (see
/// `stage_owner_sidecar_name` and `stage_owner_sidecar_inner_name`) is a
/// regular file whose bytes are exactly the versioned marker. Directory
/// name/type is NOT provenance (seq941 exact-name collision): a directory
/// at this store's own digest name alone never attributes, and neither does
/// a directory at the old fixed name `qid-stage-owner-v1` or at another
/// store's digest name. When the inner marker authorizes, a present `owner`
/// must still be exactly versioned or exactly legacy; a present
/// foreign/padded/non-regular/unreadable `owner` stays unattributable so
/// conflicting data is never ignored, while a missing `owner` lets a valid
/// inner marker authorize (supports owner-file removal). Missing,
/// mismatched, non-regular or unreadable markers (without a qualifying
/// inner marker) mean unattributable.
#[cfg(unix)]
fn stage_tmp_is_attributable(
    dirfd: &rustix::fd::OwnedFd,
    expected_owner: Option<&std::ffi::OsStr>,
) -> bool {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};
    use rustix::io::Errno;
    let Some(expected) = expected_owner else {
        return false;
    };
    // Inner-marker evidence without following symlinks. The digest
    // directory is only a container: pin it with `openat`
    // (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`), so a symlink at
    // the digest name fails (`ELOOP`) and a non-directory fails (`ENOTDIR`),
    // then address the inner file relative to the opened sidecar dirfd
    // (never a `"<digest>/owner"` path string with the stage dirfd, so an
    // intermediate symlink is never followed). The inner file must be a
    // regular file (`statat` with `SYMLINK_NOFOLLOW`) whose bytes are exactly
    // the versioned marker. Absent, blocked, wrong bytes, unreadable, a
    // directory at the old fixed name or at another store's digest name, or
    // a pre-created digest directory without a valid inner file all count as
    // "no inner evidence"; the versioned `owner` below still attributes on
    // its own.
    let inner_ok = (|| {
        let sidecar_name = stage_owner_sidecar_name(expected);
        let sidecar_fd: rustix::fd::OwnedFd = match rustix::fs::openat(
            dirfd,
            sidecar_name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(_) => return false,
        };
        let inner_stat = match rustix::fs::statat(&sidecar_fd, "owner", AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(_) => return false,
        };
        if FileType::from_raw_mode(inner_stat.st_mode) != FileType::RegularFile {
            return false;
        }
        let mut inner: std::fs::File = match rustix::fs::openat(
            &sidecar_fd,
            "owner",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd.into(),
            Err(_) => return false,
        };
        let versioned = stage_owner_marker_content(expected).into_bytes();
        let bound = versioned.len() + 1;
        {
            use std::io::Read as _;
            let mut bytes = Vec::with_capacity(bound);
            if inner
                .by_ref()
                .take(bound as u64)
                .read_to_end(&mut bytes)
                .is_err()
            {
                return false;
            }
            owner_marker_bytes_match(&bytes, &versioned)
        }
    })();
    let stat = match rustix::fs::statat(dirfd, "owner", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        // Missing `owner`: a valid inner marker authorizes (supports
        // owner-file removal after migration). Directory type alone is
        // false: only inner bytes count. Any other inspection error is
        // unreadable/conflicting, never ignored even with inner evidence.
        Err(e) if e == Errno::NOENT => return inner_ok,
        Err(_) => return false,
    };
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        // A present non-regular `owner` (symlink/dir/other) is conflicting
        // data: never ignored, even with a valid inner marker.
        return false;
    }
    let mut owned: std::fs::File = match rustix::fs::openat(
        dirfd,
        "owner",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd.into(),
        Err(_) => return false,
    };
    // Bounded read: at most one byte past the longer marker; a longer file
    // matches neither.
    let versioned = stage_owner_marker_content(expected).into_bytes();
    let legacy = stage_owner_marker_legacy_content(expected).into_bytes();
    let bound = versioned.len().max(legacy.len()) + 1;
    {
        use std::io::Read as _;
        let mut bytes = Vec::with_capacity(bound);
        if owned
            .by_ref()
            .take(bound as u64)
            .read_to_end(&mut bytes)
            .is_err()
        {
            return false;
        }
        if owner_marker_bytes_match(&bytes, &versioned) {
            return true;
        }
        if !owner_marker_bytes_match(&bytes, &legacy) {
            // Foreign, padded or garbage: conflicting data, never ignored
            // even with a valid inner marker.
            return false;
        }
        // Exact legacy bytes authorize only together with a valid inner
        // marker; legacy alone (or with only a digest directory) never
        // attributes.
        inner_ok
    }
}

/// Pathname check-then-use fallback where no dirfd-relative API exists (same
/// residual rename-swap race accepted there is documented at the call site).
/// A regular `current.tmp` is removed only when it is attributable to the
/// opening store (see `stage_tmp_is_attributable`): either the `owner`
/// marker is a regular file (lstat-checked, never followed) whose bytes are
/// exactly the versioned marker, or the inner marker file inside the
/// store-specific reserved sidecar container (see
/// `stage_owner_sidecar_name` and `stage_owner_sidecar_inner_name`) is a
/// regular file whose bytes are exactly the versioned marker. Directory
/// name/type alone never attributes. An exact bare legacy `owner` alone
/// never attributes. When the inner marker authorizes, a present `owner`
/// must still be exactly versioned or exactly legacy; otherwise recovery
/// refuses to open, naming the ambiguous stage
/// file and instructing the operator to move it aside (or remove it after
/// confirming it is not a needed store) and retry. Non-regular entries are
/// left alone; other errors name the stage path. The sidecar container plus its
/// inner marker file is long-lived
/// authorization metadata for the stage-dir lifecycle, not per-save
/// temporary state.
#[cfg(not(unix))]
fn recover_owned_stage(
    stage_dir: &std::path::Path,
    expected_owner: Option<&std::ffi::OsStr>,
) -> QidResult<()> {
    // A symlinked stage directory is foreign: following it would let
    // recovery delete a `current.tmp` in someone else's directory. Only
    // a real directory (lstat says dir, not symlink) at the stage path
    // is ours to recover from; anything else is left untouched.
    let owned_stage_dir = match std::fs::symlink_metadata(stage_dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => {
            return Err(QidError::Internal {
                message: format!(
                    "failed to inspect store stage directory '{}': {e}",
                    stage_dir.display()
                ),
            });
        }
        Ok(meta) => meta.file_type().is_dir(),
    };
    if owned_stage_dir {
        let stage_tmp = stage_dir.join("current.tmp");
        match std::fs::symlink_metadata(&stage_tmp) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(QidError::Internal {
                    message: format!(
                        "failed to inspect store stage file '{}': {e}",
                        stage_tmp.display()
                    ),
                });
            }
            Ok(meta) if meta.file_type().is_file() => {
                if stage_tmp_is_attributable(stage_dir, expected_owner) {
                    if let Err(e) = std::fs::remove_file(&stage_tmp)
                        && e.kind() != ErrorKind::NotFound
                    {
                        return Err(QidError::Internal {
                            message: format!(
                                "failed to remove abandoned store stage file '{}': {e}",
                                stage_tmp.display()
                            ),
                        });
                    }
                } else {
                    return Err(QidError::Internal {
                        message: format!(
                            "ambiguous store stage file '{}': ownership cannot be proven (missing or mismatched stage owner marker); move it aside (or remove it after confirming it is not a needed store) and retry",
                            stage_tmp.display()
                        ),
                    });
                }
            }
            Ok(_) => {
                // Symlink, directory or other non-regular entry at the
                // exact stage name: unproven, never deleted, never
                // fails open.
            }
        }
    }
    Ok(())
}

/// Whether `current.tmp` is attributable to the opening store.
///
/// Either the `owner` marker is a regular file (lstat-checked, never
/// followed) whose bytes are exactly the versioned marker (see
/// `stage_owner_marker_content`), or the inner marker file inside the
/// store-specific reserved sidecar container (see
/// `stage_owner_sidecar_name` and `stage_owner_sidecar_inner_name`) is a
/// regular file (lstat-checked, never followed) whose bytes are exactly the
/// versioned marker. Directory name/type is NOT provenance (seq941
/// exact-name collision): a directory at this store's own digest name alone
/// never attributes, and neither does a directory at the old fixed name
/// `qid-stage-owner-v1` or at another store's digest name. When the inner
/// marker authorizes, a present `owner` must still be exactly versioned or
/// exactly legacy; a present foreign/padded/non-regular/unreadable `owner`
/// stays unattributable while a missing `owner` lets a valid inner marker
/// authorize (supports owner-file removal). Missing, mismatched,
/// non-regular or unreadable markers (without a qualifying inner marker)
/// mean unattributable.
#[cfg(not(unix))]
fn stage_tmp_is_attributable(
    stage_dir: &std::path::Path,
    expected_owner: Option<&std::ffi::OsStr>,
) -> bool {
    let Some(expected) = expected_owner else {
        return false;
    };
    // Inner-marker evidence without following symlinks. The digest
    // directory is only a container (`symlink_metadata` never follows, so a
    // symlink to a directory counts as blocked, not as a directory); only
    // the inner regular file with exact versioned bytes counts. Absent,
    // blocked, wrong bytes, unreadable, or a pre-created digest directory
    // without a valid inner file all count as "no inner evidence". A
    // directory at the old fixed name or at another store's digest name never
    // attributes.
    let sidecar_path = stage_owner_sidecar_path(stage_dir, expected);
    let inner_ok = (|| {
        if !matches!(
            std::fs::symlink_metadata(&sidecar_path),
            Ok(meta) if meta.file_type().is_dir()
        ) {
            return false;
        }
        let inner_path = stage_owner_sidecar_inner_path(&sidecar_path);
        if !matches!(
            std::fs::symlink_metadata(&inner_path),
            Ok(meta) if meta.file_type().is_file()
        ) {
            return false;
        }
        let versioned = stage_owner_marker_content(expected).into_bytes();
        let bound = versioned.len() + 1;
        let mut file = match std::fs::File::open(&inner_path) {
            Ok(file) => file,
            Err(_) => return false,
        };
        use std::io::Read as _;
        let mut bytes = Vec::with_capacity(bound);
        match file.by_ref().take(bound as u64).read_to_end(&mut bytes) {
            Ok(_) => owner_marker_bytes_match(&bytes, &versioned),
            Err(_) => false,
        }
    })();
    let owner_path = stage_dir.join("owner");
    let meta = match std::fs::symlink_metadata(&owner_path) {
        Ok(meta) => meta,
        // Missing `owner`: a valid inner marker authorizes (supports
        // owner-file removal). Directory type alone is false. Any other
        // inspection error is unreadable/conflicting, never ignored.
        Err(e) if e.kind() == ErrorKind::NotFound => return inner_ok,
        Err(_) => return false,
    };
    if !meta.file_type().is_file() {
        return false;
    }
    {
        // Bounded read: at most one byte past the longer marker; a longer
        // file matches neither. The followed `open` after an lstat carries
        // the same residual rename-swap race accepted at the call site: a
        // swap to a symlink between the checks could read through to a
        // victim, but attribution still requires exact marker bytes.
        let versioned = stage_owner_marker_content(expected).into_bytes();
        let legacy = stage_owner_marker_legacy_content(expected).into_bytes();
        let bound = versioned.len().max(legacy.len()) + 1;
        let mut file = match std::fs::File::open(&owner_path) {
            Ok(file) => file,
            Err(_) => return false,
        };
        use std::io::Read as _;
        let mut bytes = Vec::with_capacity(bound);
        match file.by_ref().take(bound as u64).read_to_end(&mut bytes) {
            Ok(_) => {
                if owner_marker_bytes_match(&bytes, &versioned) {
                    return true;
                }
                if !owner_marker_bytes_match(&bytes, &legacy) {
                    return false;
                }
                // Exact legacy bytes authorize only together with a valid
                // inner marker; legacy alone (or with only a digest
                // directory) never attributes.
                inner_ok
            }
            Err(_) => false,
        }
    }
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
    read_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileFlushMode {
    Immediate,
    Interval(Duration),
}

/// Interpret already-loaded store bytes in memory without persisting.
///
/// Shared by the maintaining open (which saves when this reports maintenance)
/// and the read-only open (which never saves): validation, derived-index
/// rebuilds and in-memory rekey/DCR-migration interpretation. Returns whether
/// a maintaining open would persist (rekeyed keys or migrated DCR buckets).
fn index_loaded_store(store: &mut Store) -> QidResult<bool> {
    store.dcr_rebuild_index();
    store.index_selectors()?;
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
        // Ownership-backed staging: writers stage at the fixed inner name
        // `<store>.stage/current.tmp` with owner authorization recorded as
        // `<store>.stage/owner` (versioned when created, never overwritten)
        // and/or the inner marker file inside the store-specific reserved
        // sidecar container `<store>.stage/<digest name>/owner` (container
        // published once by `mkdir` plus inner file with exact versioned
        // bytes when migrating an exact legacy bare-basename `owner`; the
        // digest name encodes `sha256_hex` of the versioned marker content
        // for this store, which predecessor code never computed).
        // An exact legacy `owner` alone never attributes, and neither does a
        // digest directory alone (seq941 exact-name collision). The stage
        // directory alone does not prove ownership of arbitrary contents — a
        // peer repository may be configured inside it, and a predecessor
        // version may have committed at the same slot without a marker — so
        // recovery removes the exact writer artifact only when it is a regular
        // file attributed by the versioned `owner` marker or by the valid
        // inner marker for this store (with no conflicting `owner`);
        // otherwise it refuses to open, naming the ambiguous stage file so
        // the operator can move it aside and retry (never a symlink or
        // directory, never recursively, never other entries). On Unix the
        // stage directory is pinned with `O_NOFOLLOW | O_DIRECTORY` and the
        // artifact is removed relative to that handle, so renaming the stage
        // pathname between the check and the recovery cannot redirect
        // recovery at a foreign directory. A symlinked or non-directory stage
        // path (e.g. a peer's main file) is foreign and left completely
        // untouched without failing open.
        // Legacy `<store>.tmp` files are unproven and left untouched (bounded
        // single file; never read or published).
        let stage_dir = p.with_added_extension("stage");
        recover_owned_stage(&stage_dir, p.file_name())?;
        let mut store: Store = match tokio::fs::read_to_string(&p).await {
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
        let needs_save = index_loaded_store(&mut store)?;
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
            _process_lock: Some(Arc::new(process_lock)),
            dirty: Arc::new(AtomicBool::new(false)),
            flush_mode,
            read_only: false,
        };
        if needs_save {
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

    /// Open without acquiring the process lock, without stage recovery and
    /// without persisting rekey/DCR-migration maintenance.
    ///
    /// Bytes are interpreted in memory exactly like the maintaining open
    /// (same validation and derived-index rebuilds), but the stage directory
    /// is never inspected or reclaimed, no directories or lock files are
    /// created, and a missing store file reads as an empty store without
    /// creating anything on disk. Never spawns the interval flush task.
    pub async fn open_read_only(path: &str) -> QidResult<Self> {
        let p = PathBuf::from(path);
        validate_store_path_not_in_stage_namespace(&p)?;
        let mut store: Store = match tokio::fs::read_to_string(&p).await {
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
        // In-memory interpretation only: report maintenance but never save.
        let _ = index_loaded_store(&mut store)?;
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
        self.write_store_unless_cancelled(_save_guard, content, || false)
            .await
    }

    async fn write_store_unless_cancelled<G: Sync>(
        &self,
        _save_guard: &G,
        content: &str,
        cancelled: impl FnOnce() -> bool,
    ) -> QidResult<()> {
        // Only clean up a file we created. Keep ownership with blocking I/O so
        // dropping the future cannot strand a stage or race an in-flight rename.
        struct Stage {
            path: PathBuf,
            renamed: bool,
        }
        impl Drop for Stage {
            fn drop(&mut self) {
                if !self.renamed {
                    let _ = std::fs::remove_file(&self.path);
                }
            }
        }

        let stage_dir = self.path.with_added_extension("stage");
        let stage_path = stage_dir.join("current.tmp");
        let owner_path = stage_dir.join("owner");
        let owner_name = self.path.file_name().map(|name| name.to_owned());
        let stage_dir_for_error = stage_dir.clone();
        let bytes = content.as_bytes().to_owned();
        let mut stage = tokio::task::spawn_blocking(move || {
            use std::io::Write;
            // Create the owned stage directory first. A foreign file blocking
            // it is never removed: the failure below names only the path.
            std::fs::create_dir_all(&stage_dir)?;
            // Guard against a foreign file/symlink at the stage path:
            // `create_dir_all` through a symlink is not ours, so fail closed
            // without touching it. The main lock already serializes writers
            // of this store.
            match std::fs::symlink_metadata(&stage_dir) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => {
                    return Err(std::io::Error::new(
                        ErrorKind::AlreadyExists,
                        "store stage path is blocked",
                    ));
                }
                Err(e) => return Err(e),
            }
            // Owner authorization for this write, established before
            // `current.tmp` is staged (see `establish_stage_owner_marker`):
            // an absent marker is created versioned, an exact versioned
            // marker is left untouched, and an exact legacy marker is
            // migrated once via the store-specific sidecar container plus
            // its inner marker file (see `stage_owner_sidecar_name` and
            // `stage_owner_sidecar_inner_name`; owner left untouched). Any
            // other content (foreign, padded, garbage),
            // non-regular entry, or a blocked legacy migration fails closed
            // here so `current.tmp` is never staged without attributable
            // authorization. Predecessor slot/numbered temps are
            // unowned data and are never touched.
            match owner_name.as_ref() {
                Some(name) => {
                    establish_stage_owner_marker(&stage_dir, &owner_path, name.as_os_str())?;
                }
                None => {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        ambiguous_stage_owner_message(&stage_dir),
                    ));
                }
            }
            // Persist the owner file or sidecar container/inner entry before
            // publishing a stage file. Some platforms forbid opening or
            // syncing directories, so this follows the best-effort directory
            // durability policy used after the final store rename below.
            if let Ok(dir) = File::open(&stage_dir) {
                let _ = dir.sync_all();
            }
            let mut file = File::create_new(&stage_path)?;
            let stage = Stage {
                path: stage_path,
                renamed: false,
            };
            let result = file.write_all(&bytes).and_then(|()| file.sync_all());
            drop(file);
            result.map(|()| stage)
        })
        .await
        .map_err(std::io::Error::other)
        .and_then(|result| result)
        .map_err(|e| QidError::Internal {
            message: format!(
                "failed to stage store file '{}': {e}",
                stage_dir_for_error.display()
            ),
        })?;
        #[cfg(test)]
        self.run_write_hook(false).await?;
        // Once rename starts, the writer must finish even if its caller leaves.
        if cancelled() {
            return Err(QidError::Internal {
                message: "store write cancelled".into(),
            });
        }
        let destination = self.path.clone();
        tokio::task::spawn_blocking(move || {
            std::fs::rename(&stage.path, destination)?;
            stage.renamed = true;
            drop(stage);
            Ok(())
        })
        .await
        .map_err(std::io::Error::other)
        .and_then(|result| result)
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
