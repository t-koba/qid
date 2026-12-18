//! Shared application state for HTTP handlers.

use crate::cache::{DecisionCacheEntry, DpopState, MemoryCache, SessionCache, SharedCache};
use crate::config::{QidConfig, ServerPaths};
use crate::error::{QidError, QidResult};
use crate::plan::RuntimePlan;
use crate::throttle::{AttemptBudget, FailureBudget};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Maximum entries in the in-memory decision cache.
const MAX_DECISION_CACHE_ENTRIES: usize = 100_000;
const DECISION_CACHE_NAMESPACE: &str = "pep:decision";
const SESSION_CACHE_NAMESPACE: &str = "session";
const SESSION_L1_TTL_SECONDS: u64 = 30;

/// Minimum AAuth Person Server subject-secret size, in bytes.
pub const AAUTH_SUBJECT_SECRET_MIN_BYTES: usize = 32;
/// Maximum AAuth Person Server subject-secret size, in bytes.
pub const AAUTH_SUBJECT_SECRET_MAX_BYTES: usize = 4096;

/// Realm credential operations, implemented by the cryptographic service.
/// The returned pair is (valid, rehash required).
#[async_trait::async_trait]
pub trait PasswordCredentials: Send + Sync {
    /// Screen a prospective password, then hash it. Never used for verified rehash.
    async fn prepare(&self, plaintext: &str) -> QidResult<String>;
    fn hash(&self, plaintext: &str) -> QidResult<String>;
    fn verify(
        &self,
        plaintext: &str,
        credential: &crate::models::PasswordCredential,
    ) -> (bool, bool);
}

/// Resolved realm CA. Private material is only retained in zeroizing memory.
pub struct WorkloadCaMaterial {
    pub key_ref: String,
    pub certificate_pem: String,
    pub private_key_pem: zeroize::Zeroizing<String>,
}

/// Shared state passed to axum handlers.
///
/// This type intentionally stays in `qid-core` so that protocol crates
/// (oidc, oauth, PEP adapters) can depend on it without circular dependencies.
pub struct SharedState<Repository> {
    pub config: QidConfig,
    pub password_credentials: BTreeMap<String, Arc<dyn PasswordCredentials>>,
    pub plan: RuntimePlan,
    pub repo: Arc<Repository>,
    pub signer: Arc<dyn crate::jwt::Signer>,
    /// Dedicated VC issuer signers, keyed by configured realm id; never fall back to the primary.
    pub vc_issuer_signers: BTreeMap<String, Arc<dyn crate::jwt::Signer>>,
    /// Dedicated OID4VP verifier signers, keyed by verifier realm id.
    /// Loaded separately from VC issuer signers; issuer behavior is unchanged.
    pub vc_verifier_signers: BTreeMap<String, Arc<dyn crate::jwt::Signer>>,
    pub pep_assertion_signers: BTreeMap<String, Arc<dyn crate::jwt::Signer>>,
    pub dpop_state: DpopState,
    pub assertion_replay_cache: DpopState,
    pub policy_bundle_cache: RwLock<Option<(String, Value)>>,
    pub jwks: Value,
    pub paths: ServerPaths,
    /// In-memory pep_decision decision cache (keyed by cache key digest).
    pub decision_cache: RwLock<HashMap<String, DecisionCacheEntry>>,
    /// In-memory session cache (keyed by session id, value is serialized session JSON).
    pub session_cache: RwLock<SessionCache>,
    /// Shared L2 cache for replay guards and cross-instance coordination.
    pub shared_cache: Arc<dyn SharedCache>,
    /// The budget of failures a key may spend within a window. The
    /// password login paths of this process enforce the realm's budget
    /// of failed password logins here.
    pub failure_budget: Arc<FailureBudget>,
    /// Decryption attempt budgets owned by this state. Keys name configured
    /// realms and key paths; entries disappear with this state, so a new
    /// configuration starts with fresh budgets instead of inheriting counters.
    pub saml_decrypt_budgets: RwLock<HashMap<String, Arc<dyn AttemptBudget>>>,
    /// Nonce Endpoint issuance budgets owned by this state. Keys name
    /// configured realms only, never caller-supplied network identity; entries
    /// disappear with this state, so a new configuration starts with fresh
    /// budgets instead of inheriting counters.
    pub vc_nonce_budgets: RwLock<HashMap<String, Arc<dyn AttemptBudget>>>,
    native_mtls_metadata_key: Vec<u8>,
    /// AAuth Person Server subject secrets, keyed by realm id. Private
    /// material is only retained in zeroizing memory and never exposed via
    /// `Debug` or serialization; use [`SharedState::aauth_subject_secret`].
    aauth_subject_secrets: BTreeMap<String, zeroize::Zeroizing<Vec<u8>>>,
    /// Dedicated workload CAs, keyed by realm; no deployment-wide fallback.
    pub workload_cas: BTreeMap<String, WorkloadCaMaterial>,
    /// Per-pool capacity for process-local notification and callback delivery.
    pub delivery_capacity_per_pool: usize,
    /// Process-local slots for interactive notification delivery.
    pub notification_delivery_slots: Arc<tokio::sync::Semaphore>,
    /// Separate process-local slots for outbound callbacks; saturation cannot
    /// suppress interactive notification delivery.
    pub callback_delivery_slots: Arc<tokio::sync::Semaphore>,
    /// Bounds concurrent outbound HTTP callbacks across callback publishers.
    /// Optional configured notification transport. Absent by default.
    pub notification_transport:
        Option<std::sync::Arc<dyn crate::notification::NotificationTransport>>,
}

/// Trim the in-memory decision cache to `cap` entries. Expired entries
/// are evicted first (they are misses anyway); only if unexpired entries
/// alone exceed the cap are arbitrary excess entries dropped.
fn trim_decision_cache(cache: &mut HashMap<String, DecisionCacheEntry>, cap: usize, now: Instant) {
    if cache.len() <= cap {
        return;
    }
    cache.retain(|_, entry| entry.expires_at > now);
    if cache.len() <= cap {
        return;
    }
    let mut excess = cache.len() - cap;
    cache.retain(|_, _| {
        if excess > 0 {
            excess -= 1;
            false
        } else {
            true
        }
    });
}

impl<Repository> SharedState<Repository> {
    pub fn new(
        config: QidConfig,
        repo: Arc<Repository>,
        signer: Arc<dyn crate::jwt::Signer>,
        jwks: Value,
    ) -> QidResult<Self> {
        Self::new_with_pep_assertion_signers(config, repo, signer, BTreeMap::new(), jwks)
    }

    pub fn new_with_pep_assertion_signers(
        config: QidConfig,
        repo: Arc<Repository>,
        signer: Arc<dyn crate::jwt::Signer>,
        pep_assertion_signers: BTreeMap<String, Arc<dyn crate::jwt::Signer>>,
        jwks: Value,
    ) -> QidResult<Self> {
        config.validate_vc_issuer_keys()?;
        config.validate_vc_verifier_keys()?;
        config.validate_workload_ca_keys()?;
        let plan = RuntimePlan::from_config(&config)?;
        let paths = config.server.paths.clone();
        // `max_concurrent_deliveries` is deployment policy with no ceiling, so
        // clamp it to what the semaphore can represent instead of panicking.
        let delivery_limit = if let Some(notification) = &config.server.notification {
            notification.validate()?;
            notification
                .max_concurrent_deliveries
                .min(tokio::sync::Semaphore::MAX_PERMITS)
        } else {
            16
        };
        let shared_cache: Arc<dyn SharedCache> = Arc::new(MemoryCache::new());
        let mut aauth_subject_secrets: BTreeMap<String, zeroize::Zeroizing<Vec<u8>>> =
            BTreeMap::new();
        for realm in &config.realms {
            if let Some(path) = realm.protocols.aauth.subject_secret_file.as_deref() {
                let secret = load_aauth_subject_secret(path).map_err(|err| match err {
                    QidError::Config { message } => QidError::Config {
                        message: format!("realm {} {message}", realm.id),
                    },
                    other => other,
                })?;
                aauth_subject_secrets.insert(realm.id.clone(), secret);
            }
        }
        Ok(Self {
            password_credentials: BTreeMap::new(),
            config,
            plan,
            repo,
            signer,
            pep_assertion_signers,
            vc_issuer_signers: BTreeMap::new(),
            vc_verifier_signers: BTreeMap::new(),
            dpop_state: DpopState::with_cache(Arc::clone(&shared_cache)),
            assertion_replay_cache: DpopState::assertion_replay(Arc::clone(&shared_cache)),
            policy_bundle_cache: RwLock::new(None),
            decision_cache: RwLock::new(HashMap::new()),
            session_cache: RwLock::new(SessionCache::new(10_000)),
            shared_cache,
            failure_budget: Arc::new(FailureBudget::new()),
            saml_decrypt_budgets: RwLock::new(HashMap::new()),
            vc_nonce_budgets: RwLock::new(HashMap::new()),
            native_mtls_metadata_key: random_pepper(),
            aauth_subject_secrets,
            workload_cas: BTreeMap::new(),
            notification_transport: None,
            delivery_capacity_per_pool: delivery_limit,
            notification_delivery_slots: Arc::new(tokio::sync::Semaphore::new(delivery_limit)),
            callback_delivery_slots: Arc::new(tokio::sync::Semaphore::new(delivery_limit)),
            jwks,
            paths,
        })
    }

    /// Create an in-process authentication proof for TLS peer metadata.
    pub fn native_mtls_metadata_proof(&self, thumbprint: &str) -> String {
        crate::util::hmac_sha256_base64url(
            &self.native_mtls_metadata_key,
            [b"qid-native-mtls-v1\0".as_slice(), thumbprint.as_bytes()].concat(),
        )
    }

    /// Verify that TLS peer metadata was produced by this server process.
    pub fn verify_native_mtls_metadata(&self, thumbprint: &str, proof: &str) -> bool {
        let expected = self.native_mtls_metadata_proof(thumbprint);
        crate::util::constant_time_eq(expected.as_bytes(), proof.as_bytes())
    }

    /// Borrow the loaded AAuth subject secret for a realm, if configured.
    ///
    /// Returns a byte slice without cloning or exposing the zeroizing
    /// buffer through `Debug` or serialization. Absent when the realm did
    /// not configure `protocols.aauth.subject_secret_file`.
    pub fn aauth_subject_secret(&self, realm_id: &str) -> Option<&[u8]> {
        self.aauth_subject_secrets
            .get(realm_id)
            .map(|secret| secret.as_slice())
    }

    pub fn with_workload_ca(
        mut self,
        realm: String,
        key_ref: String,
        certificate_pem: String,
        private_key_pem: String,
    ) -> Self {
        self.workload_cas.insert(
            realm,
            WorkloadCaMaterial {
                key_ref,
                certificate_pem,
                private_key_pem: zeroize::Zeroizing::new(private_key_pem),
            },
        );
        self
    }

    pub fn with_notification_transport(
        mut self,
        transport: std::sync::Arc<dyn crate::notification::NotificationTransport>,
    ) -> Self {
        self.notification_transport = Some(transport);
        self
    }

    pub fn with_shared_cache(mut self, shared_cache: Arc<dyn SharedCache>) -> Self {
        self.dpop_state = DpopState::with_cache(Arc::clone(&shared_cache));
        self.assertion_replay_cache = DpopState::assertion_replay(Arc::clone(&shared_cache));
        self.shared_cache = shared_cache;
        self
    }

    pub fn realm(&self, id: &str) -> Option<&crate::plan::RuntimeRealm> {
        self.plan.realm(id)
    }

    /// Resolve an active runtime realm or return the standard not-found error.
    pub fn require_realm(&self, id: &str) -> QidResult<&crate::plan::RuntimeRealm> {
        self.realm(id).ok_or_else(|| QidError::NotFound {
            resource: format!("realm {id}"),
        })
    }

    pub fn first_realm(&self) -> Option<&crate::plan::RuntimeRealm> {
        self.plan.first_realm()
    }

    pub fn pep_assertion_signer(&self, realm_id: &str) -> Option<&Arc<dyn crate::jwt::Signer>> {
        self.pep_assertion_signers.get(realm_id)
    }

    /// Look up a cached pep_decision decision by cache key digest.
    pub fn decision_cache_get(&self, digest: &str) -> Option<Value> {
        if let Ok(guard) = self.decision_cache.read()
            && let Some(entry) = guard.get(digest)
            && entry.expires_at > Instant::now()
        {
            return Some(entry.response_json.clone());
        }
        let bytes = self
            .shared_cache
            .get(&format!("{DECISION_CACHE_NAMESPACE}:{digest}"))?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Store an pep_decision decision in the cache.
    pub fn decision_cache_put(
        &self,
        digest: String,
        response_json: Value,
        ttl_seconds: u64,
    ) -> QidResult<()> {
        // Compute the local deadline before touching either cache so an
        // unrepresentable TTL fails without mutating shared or L1 state.
        let expires_at = Instant::now()
            .checked_add(Duration::from_secs(ttl_seconds))
            .ok_or_else(|| QidError::Internal {
                message: "decision cache TTL exceeds the monotonic clock range".to_string(),
            })?;
        let bytes = serde_json::to_vec(&response_json).map_err(|err| QidError::Internal {
            message: format!("decision cache response encoding failed: {err}"),
        })?;
        self.shared_cache.set(
            &format!("{DECISION_CACHE_NAMESPACE}:{digest}"),
            bytes,
            ttl_seconds,
        )?;
        if let Ok(mut guard) = self.decision_cache.write() {
            guard.insert(
                digest,
                DecisionCacheEntry {
                    response_json,
                    expires_at,
                },
            );
            trim_decision_cache(&mut guard, MAX_DECISION_CACHE_ENTRIES, Instant::now());
        }
        Ok(())
    }

    /// Look up a cached session by session id.
    pub fn session_cache_get(&self, session_id: &str) -> Option<Vec<u8>> {
        if let Ok(mut guard) = self.session_cache.write()
            && let Some(value) = guard.get(session_id)
        {
            return Some(value);
        }
        self.shared_cache
            .get(&format!("{SESSION_CACHE_NAMESPACE}:{session_id}"))
    }

    /// Store a session in the cache.
    pub fn session_cache_put(
        &self,
        session_id: String,
        value: Vec<u8>,
        ttl_seconds: u64,
    ) -> QidResult<()> {
        self.shared_cache.set(
            &format!("{SESSION_CACHE_NAMESPACE}:{session_id}"),
            value.clone(),
            ttl_seconds,
        )?;
        if let Ok(mut guard) = self.session_cache.write() {
            guard.put(session_id, value, ttl_seconds.min(SESSION_L1_TTL_SECONDS));
        }
        Ok(())
    }

    /// Remove a session from both local and shared caches.
    pub fn session_cache_delete(&self, session_id: &str) {
        self.shared_cache
            .delete(&format!("{SESSION_CACHE_NAMESPACE}:{session_id}"));
        if let Ok(mut guard) = self.session_cache.write() {
            guard.delete(session_id);
        }
    }

    /// Current policy revision (bundle name) from the in-memory cache.
    pub fn policy_revision(&self) -> String {
        self.policy_bundle_cache
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(|(name, _)| name.clone()))
            .unwrap_or_default()
    }
}

/// Load one AAuth Person Server subject secret from a configured file path.
///
/// The path string is deployment configuration, never secret material: it is
/// used verbatim as a filesystem path (relative paths resolve against the
/// process working directory like other file paths, including `..`
/// components and `QID_`-supplied env overrides), without canonicalization
/// and without reading at config validation time. The read is bounded to
/// [`AAUTH_SUBJECT_SECRET_MAX_BYTES`] plus one byte so an oversized file is
/// rejected without loading it fully. Fails closed when the file cannot be
/// read or holds fewer than [`AAUTH_SUBJECT_SECRET_MIN_BYTES`] or more than
/// [`AAUTH_SUBJECT_SECRET_MAX_BYTES`] bytes. Errors name only the config
/// field, never the file contents.
pub fn load_aauth_subject_secret(path: &str) -> QidResult<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).map_err(|_| QidError::Config {
        message: "protocols.aauth.subject_secret_file cannot be read".to_string(),
    })?;
    // Zeroize even partial bytes if an I/O error or a length check fails.
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(AAUTH_SUBJECT_SECRET_MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| QidError::Config {
            message: "protocols.aauth.subject_secret_file cannot be read".to_string(),
        })?;
    if bytes.len() < AAUTH_SUBJECT_SECRET_MIN_BYTES {
        return Err(QidError::Config {
            message: format!(
                "protocols.aauth.subject_secret_file must hold at least {} bytes",
                AAUTH_SUBJECT_SECRET_MIN_BYTES
            ),
        });
    }
    if bytes.len() > AAUTH_SUBJECT_SECRET_MAX_BYTES {
        return Err(QidError::Config {
            message: format!(
                "protocols.aauth.subject_secret_file must hold at most {} bytes",
                AAUTH_SUBJECT_SECRET_MAX_BYTES
            ),
        });
    }
    Ok(bytes)
}

fn random_pepper() -> Vec<u8> {
    use rand::RngCore;

    let mut pepper = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut pepper);
    pepper
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AdminConfig, AuthenticationConfig, CorsConfig, CryptoConfig,
        DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS, DEFAULT_MAX_DCR_REQUEST_BYTES,
        DeploymentProfile, ObservabilityConfig, OpsConfig, PepRegistrationsConfig, PolicyConfig,
        ProtocolConfig, RealmConfig, ServerConfig, ServerPaths, SessionConfig, StorageConfig,
    };
    use crate::jwt::{JwtClaims, Signer, TokenData};

    struct TestSigner;

    impl Signer for TestSigner {
        fn sign(&self, _claims: &JwtClaims) -> anyhow::Result<String> {
            Ok("test-token".to_string())
        }

        fn sign_with_typ(&self, _claims: &JwtClaims, _typ: &str) -> anyhow::Result<String> {
            Ok("test-token".to_string())
        }

        fn decode_signature_only(&self, _token: &str) -> anyhow::Result<TokenData<JwtClaims>> {
            anyhow::bail!("test signer does not decode tokens")
        }

        fn decode_with_aud(
            &self,
            _token: &str,
            _expected_audience: &str,
        ) -> anyhow::Result<TokenData<JwtClaims>> {
            anyhow::bail!("test signer does not decode tokens")
        }

        fn algorithm(&self) -> &'static str {
            "HS256"
        }
    }

    fn config() -> QidConfig {
        QidConfig {
            include: Vec::new(),
            profile: DeploymentProfile::Oidc,
            server: ServerConfig {
                listen: "127.0.0.1:0".to_string(),
                public_base_url: "https://id.example.com".to_string(),
                tls: None,
                http_message_signatures: Default::default(),
                cors: CorsConfig::default(),
                paths: ServerPaths::default(),
                hsts: Default::default(),
                notification: None,
                quic: Default::default(),
                max_dcr_request_bytes: DEFAULT_MAX_DCR_REQUEST_BYTES,
                dcr_registration_access_token_ttl_seconds:
                    DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS,
                trust_chain_max_depth: crate::config::DEFAULT_FEDERATION_TRUST_CHAIN_MAX_DEPTH,
            },
            admin: AdminConfig::default(),
            storage: StorageConfig::default(),
            crypto: CryptoConfig::default(),
            realms: vec![RealmConfig {
                client_callback_destinations: Default::default(),
                pairwise_subject_secret: None,
                pairwise_sector_memberships: Default::default(),

                id: "corp".to_string(),
                issuer: "https://id.example.com/realms/corp".to_string(),
                display_name: None,
                tenant_id: None,
                clients: Vec::new(),
                protocols: ProtocolConfig::default(),
                authentication: AuthenticationConfig::default(),
                sessions: SessionConfig::default(),
                pep_registrations: PepRegistrationsConfig::default(),
                policy: PolicyConfig::default(),
            }],
            observability: ObservabilityConfig::default(),
            iga: Default::default(),
            ops: OpsConfig::default(),
        }
    }

    fn state_with_cache(cache: Arc<dyn SharedCache>) -> SharedState<()> {
        SharedState::new(
            config(),
            Arc::new(()),
            Arc::new(TestSigner),
            serde_json::json!({"keys": []}),
        )
        .expect("test state")
        .with_shared_cache(cache)
    }

    #[test]
    fn require_realm_returns_runtime_realm_or_standard_not_found() {
        let state = state_with_cache(Arc::new(MemoryCache::new()));
        assert_eq!(state.require_realm("corp").unwrap().id, "corp");
        assert!(matches!(
            state.require_realm("missing"),
            Err(QidError::NotFound { resource }) if resource == "realm missing"
        ));
    }

    #[test]
    fn trim_decision_cache_evicts_expired_entries_before_fresh_ones() {
        let now = Instant::now();
        let entry = |expires_at| DecisionCacheEntry {
            response_json: serde_json::json!({}),
            expires_at,
        };
        let mut cache: HashMap<String, DecisionCacheEntry> = HashMap::new();
        cache.insert("expired-1".to_string(), entry(now));
        cache.insert("expired-2".to_string(), entry(now));
        for name in ["fresh-1", "fresh-2", "fresh-3", "fresh-4"] {
            cache.insert(name.to_string(), entry(now + Duration::from_secs(60)));
        }

        trim_decision_cache(&mut cache, 3, now);

        assert_eq!(cache.len(), 3);
        assert!(!cache.contains_key("expired-1"));
        assert!(!cache.contains_key("expired-2"));
        assert!(cache.keys().all(|key| key.starts_with("fresh-")));
    }

    #[test]
    fn decision_cache_is_shared_across_state_instances() {
        let cache: Arc<dyn SharedCache> = Arc::new(MemoryCache::new());
        let first = state_with_cache(Arc::clone(&cache));
        let second = state_with_cache(cache);

        first
            .decision_cache_put(
                "digest-1".to_string(),
                serde_json::json!({"decision": "allow"}),
                60,
            )
            .unwrap();

        assert_eq!(
            second.decision_cache_get("digest-1"),
            Some(serde_json::json!({"decision": "allow"}))
        );
    }

    #[test]
    fn decision_cache_put_rejects_unrepresentable_ttl_without_mutating_caches() {
        let cache: Arc<dyn SharedCache> = Arc::new(MemoryCache::new());
        let state = state_with_cache(Arc::clone(&cache));
        state
            .decision_cache_put(
                "digest-prior".to_string(),
                serde_json::json!({"decision": "allow"}),
                60,
            )
            .unwrap();

        let error = state
            .decision_cache_put(
                "digest-overflow".to_string(),
                serde_json::json!({"decision": "deny"}),
                u64::MAX,
            )
            .expect_err("unrepresentable decision TTL must fail");
        assert!(
            error.message().contains("monotonic"),
            "unexpected overflow error: {}",
            error.message()
        );
        // Neither the shared backend nor the local L1 path changed.
        assert_eq!(cache.get("pep:decision:digest-overflow"), None);
        assert_eq!(state.decision_cache_get("digest-overflow"), None);
        // The prior entry and both cache paths stay usable.
        assert_eq!(
            state.decision_cache_get("digest-prior"),
            Some(serde_json::json!({"decision": "allow"}))
        );
        state
            .decision_cache_put(
                "digest-next".to_string(),
                serde_json::json!({"decision": "allow"}),
                60,
            )
            .expect("decision cache must stay usable after overflow");
        assert_eq!(
            state.decision_cache_get("digest-next"),
            Some(serde_json::json!({"decision": "allow"}))
        );
    }

    #[test]
    fn session_cache_delete_invalidates_shared_cache() {
        let cache: Arc<dyn SharedCache> = Arc::new(MemoryCache::new());
        let first = state_with_cache(Arc::clone(&cache));
        let second = state_with_cache(cache);

        first
            .session_cache_put("sid-1".to_string(), br#"{"id":"sid-1"}"#.to_vec(), 60)
            .unwrap();
        assert_eq!(
            second.session_cache_get("sid-1"),
            Some(br#"{"id":"sid-1"}"#.to_vec())
        );

        first.session_cache_delete("sid-1");

        assert_eq!(second.session_cache_get("sid-1"), None);
    }

    fn write_secret_file(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> String {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).expect("write test secret");
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn aauth_subject_secret_loader_accepts_bounds_and_rejects_bad_sources() {
        let dir = tempfile::tempdir().expect("test tempdir");
        let valid = write_secret_file(&dir, "valid.bin", &[7u8; 32]);
        let secret = super::load_aauth_subject_secret(&valid).expect("valid secret loads");
        assert_eq!(secret.len(), 32);
        assert!(secret.iter().all(|&b| b == 7));

        let maxed = write_secret_file(&dir, "max.bin", &[9u8; 4096]);
        assert_eq!(
            super::load_aauth_subject_secret(&maxed)
                .expect("max secret loads")
                .len(),
            4096
        );

        let short = write_secret_file(&dir, "short.bin", &[1u8; 31]);
        let err = super::load_aauth_subject_secret(&short)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("protocols.aauth.subject_secret_file"),
            "short secret must fail, got: {err}"
        );

        let oversize = write_secret_file(&dir, "big.bin", &[2u8; 4097]);
        let err = super::load_aauth_subject_secret(&oversize)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("protocols.aauth.subject_secret_file"),
            "oversize secret must fail, got: {err}"
        );

        let missing = dir
            .path()
            .join("missing.bin")
            .to_string_lossy()
            .into_owned();
        let err = super::load_aauth_subject_secret(&missing)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("protocols.aauth.subject_secret_file"),
            "unreadable secret must fail, got: {err}"
        );
    }

    #[test]
    fn shared_state_loads_configured_aauth_secret_and_rejects_bad_source() {
        // Absent field means no issuance secret.
        let bare = SharedState::new(
            config(),
            Arc::new(()),
            Arc::new(TestSigner),
            serde_json::json!({"keys": []}),
        )
        .expect("bare state");
        assert!(bare.aauth_subject_secret("corp").is_none());

        let dir = tempfile::tempdir().expect("test tempdir");
        let expected = vec![42u8; 64];
        let path = write_secret_file(&dir, "subject.bin", &expected);
        let mut configured = config();
        configured.realms[0].protocols.aauth.person_server_issuer =
            Some("https://ps.example.com".to_string());
        configured.realms[0].protocols.aauth.subject_secret_file = Some(path);
        let loaded = SharedState::new(
            configured,
            Arc::new(()),
            Arc::new(TestSigner),
            serde_json::json!({"keys": []}),
        )
        .expect("configured state");
        assert_eq!(
            loaded.aauth_subject_secret("corp").unwrap(),
            expected.as_slice()
        );
        assert!(loaded.aauth_subject_secret("other").is_none());

        // A bad configured source fails state construction closed.
        let mut broken = config();
        broken.realms[0].protocols.aauth.person_server_issuer =
            Some("https://ps.example.com".to_string());
        broken.realms[0].protocols.aauth.subject_secret_file =
            Some(dir.path().join("absent.bin").to_string_lossy().into_owned());
        let err = SharedState::new(
            broken,
            Arc::new(()),
            Arc::new(TestSigner),
            serde_json::json!({"keys": []}),
        )
        .err()
        .expect("bad source must fail")
        .to_string();
        assert!(
            err.contains("corp") && err.contains("protocols.aauth.subject_secret_file"),
            "bad source must fail closed, got: {err}"
        );
    }
}
