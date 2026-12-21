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
