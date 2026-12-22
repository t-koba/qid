use super::super::*;

struct CountingCache {
    inner: MemoryCache,
    allocations: AtomicUsize,
}

impl CountingCache {
    fn new() -> Self {
        Self {
            inner: MemoryCache::new(),
            allocations: AtomicUsize::new(0),
        }
    }

    fn allocations(&self) -> usize {
        self.allocations.load(Ordering::SeqCst)
    }
}

impl SharedCache for CountingCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.get(key)
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()> {
        self.inner.set(key, value, ttl_seconds)
    }

    fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool> {
        self.allocations.fetch_add(1, Ordering::SeqCst);
        self.inner.set_if_absent(key, value, ttl_seconds)
    }

    fn delete(&self, key: &str) {
        self.inner.delete(key);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.take(key)
    }
}

#[tokio::test]
async fn oid4vci_nonce_budget_denial_precedes_cache_allocation() {
    let (app, state, _user, db) = setup_es256_issuer_app().await;
    drop(app);
    let mut state = Arc::try_unwrap(state).ok().expect("exclusive test state");
    state.config.realms[0]
        .protocols
        .vc
        .nonce_rate_limit_max_attempts = Some(1);
    state.config.realms[0]
        .protocols
        .vc
        .nonce_rate_limit_window_seconds = Some(300);
    let cache = Arc::new(CountingCache::new());
    state = state.with_shared_cache(cache.clone());
    let state = Arc::new(state);
    let app = Router::new()
        .route(&state.paths.jwks, get(test_jwks))
        .merge(qid_vc::vc_routes::<SqlRepository>())
        .with_state(state.clone());

    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    assert_eq!(cache.allocations(), 1);
    assert!(
        state
            .shared_cache
            .get(&qid_vc::oid4vci_nonce_key("test", &nonce))
            .is_some()
    );

    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/nonce")
        .body(Body::empty())
        .unwrap();
    let denied = app.clone().oneshot(request).await.unwrap();
    assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
    let bytes = denied.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "too_many_requests");
    let description = body["error_description"].as_str().unwrap();
    assert!(description.contains("temporarily unavailable"));
    for internal in ["5000", "300", "budget", "RateLimiter", "realm"] {
        assert!(!description.contains(internal));
    }
    assert!(body.get("c_nonce").is_none());
    assert_eq!(cache.allocations(), 1);

    db.close().await;
}
