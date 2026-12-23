//! Request TTL expiry under a virtual cache clock: pending records expire at the
//! configured boundary and completion keeps the original request deadline.

use super::*;

/// Test-only [`SharedCache`] wrapper with a deterministic virtual TTL clock.
///
/// `MemoryCache` uses `Instant`, while the result endpoint also validates its
/// wall-clock `exp`; a virtual cache clock exercises the configured TTL
/// boundary without sleeps or short request lifetimes.
struct ExpiringCache {
    inner: MemoryCache,
    now: AtomicU64,
    expires_at: Mutex<HashMap<String, u64>>,
    oid4vp_ttl_writes: Mutex<Vec<(String, u64)>>,
}

impl ExpiringCache {
    fn new() -> Self {
        Self {
            inner: MemoryCache::new(),
            now: AtomicU64::new(0),
            expires_at: Mutex::new(HashMap::new()),
            oid4vp_ttl_writes: Mutex::new(Vec::new()),
        }
    }

    fn advance(&self, seconds: u64) {
        self.now.fetch_add(seconds, Ordering::SeqCst);
    }

    /// Simulate elapsed request time without sleeping. The handler reads its
    /// wall-clock deadline from the serialized session/result, so shift those
    /// timestamps by the same amount that the virtual cache clock advances;
    /// their absolute deadline in virtual time remains unchanged.
    fn simulate_elapsed_request_time(
        &self,
        session_key: &str,
        result_key: &str,
        elapsed_seconds: u64,
        backing_ttl_seconds: u64,
    ) {
        for key in [session_key, result_key] {
            let bytes = self.inner.get(key).expect("stored OID4VP record");
            let mut record: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let exp = record["exp"].as_u64().expect("record expiry");
            record["exp"] = serde_json::json!(exp.saturating_sub(elapsed_seconds));
            self.inner
                .set(
                    key,
                    serde_json::to_vec(&record).unwrap(),
                    backing_ttl_seconds,
                )
                .unwrap();
        }
        self.advance(elapsed_seconds);
    }

    fn virtual_now(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn expiry_for(&self, key: &str) -> Option<u64> {
        self.expires_at.lock().unwrap().get(key).copied()
    }

    fn record_oid4vp_ttl(&self, key: &str, ttl_seconds: u64) {
        if key.starts_with("oid4vp:session:") || key.starts_with("oid4vp:result:") {
            let expires_at = self.virtual_now().saturating_add(ttl_seconds);
            self.expires_at
                .lock()
                .unwrap()
                .insert(key.to_string(), expires_at);
            self.oid4vp_ttl_writes
                .lock()
                .unwrap()
                .push((key.to_string(), ttl_seconds));
        }
    }

    fn evict_if_expired(&self, key: &str) -> bool {
        let now = self.virtual_now();
        let expired = {
            let mut expiries = self.expires_at.lock().unwrap();
            if expiries
                .get(key)
                .is_some_and(|expires_at| now >= *expires_at)
            {
                expiries.remove(key);
                true
            } else {
                false
            }
        };
        if expired {
            self.inner.delete(key);
        }
        expired
    }

    fn forget_expiry(&self, key: &str) {
        self.expires_at.lock().unwrap().remove(key);
    }
}

impl SharedCache for ExpiringCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        if self.evict_if_expired(key) {
            return None;
        }
        let value = self.inner.get(key);
        if value.is_none() {
            self.forget_expiry(key);
        }
        value
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()> {
        self.inner.set(key, value, ttl_seconds)?;
        self.record_oid4vp_ttl(key, ttl_seconds);
        Ok(())
    }

    fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool> {
        self.evict_if_expired(key);
        let inserted = self.inner.set_if_absent(key, value, ttl_seconds)?;
        if inserted {
            self.record_oid4vp_ttl(key, ttl_seconds);
        }
        Ok(inserted)
    }

    fn delete(&self, key: &str) {
        self.inner.delete(key);
        self.forget_expiry(key);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        if self.evict_if_expired(key) {
            return None;
        }
        let value = self.inner.take(key);
        self.forget_expiry(key);
        value
    }

    fn take_and_replace_if_matches(
        &self,
        take_key: &str,
        match_key: &str,
        expected_match_value: &[u8],
        replacement_value: Vec<u8>,
        replacement_ttl_seconds: u64,
    ) -> QidResult<bool> {
        if self.evict_if_expired(take_key) || self.evict_if_expired(match_key) {
            return Ok(false);
        }
        let replaced = self.inner.take_and_replace_if_matches(
            take_key,
            match_key,
            expected_match_value,
            replacement_value,
            replacement_ttl_seconds,
        )?;
        if replaced {
            self.forget_expiry(take_key);
            self.record_oid4vp_ttl(match_key, replacement_ttl_seconds);
        }
        Ok(replaced)
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_counter_pair(
        &self,
        first_key: &str,
        first_max: u32,
        second_key: &str,
        second_max: u32,
        window_seconds: u64,
        first_candidate: ulid::Ulid,
        second_candidate: ulid::Ulid,
    ) -> QidResult<Option<qid_core::cache::CounterPairWindows>> {
        self.inner.reserve_counter_pair(
            first_key,
            first_max,
            second_key,
            second_max,
            window_seconds,
            first_candidate,
            second_candidate,
        )
    }

    fn release_counter_pair(
        &self,
        first_key: &str,
        first_generation: ulid::Ulid,
        second_key: &str,
        second_generation: ulid::Ulid,
        window_seconds: u64,
    ) -> QidResult<()> {
        self.inner.release_counter_pair(
            first_key,
            first_generation,
            second_key,
            second_generation,
            window_seconds,
        )
    }
}

#[tokio::test]
async fn result_expires_with_request_ttl() {
    // Comfortably live TTL keeps the first authenticated poll well inside both
    // the cache TTL and the wall-clock `exp`; expiry is then forced
    // deterministically between polls, with no sleeps or 1s TTL.
    let (app, state, requester, _other, _fixture, db) = setup(600).await;
    drop(app);
    let cache = Arc::new(ExpiringCache::new());
    let state = Arc::new(
        Arc::try_unwrap(state)
            .map_err(|_| "test state must be uniquely owned after dropping app")
            .unwrap()
            .with_shared_cache(cache.clone()),
    );
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());
    let token = issue_token(
        &state,
        &requester,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let wall_start = util::now_seconds();
    let (_, json) = post_initiation(app.clone(), &token).await;
    let state_token = json["state"].as_str().unwrap().to_string();
    let session_key = format!("oid4vp:session:{}:{state_token}", state_token.len());
    let result_key = format!("oid4vp:result:{}:{state_token}", state_token.len());
    let session_deadline = cache
        .expiry_for(&session_key)
        .expect("session TTL recorded");
    let result_deadline = cache.expiry_for(&result_key).expect("result TTL recorded");
    assert_eq!(session_deadline - cache.virtual_now(), 600);
    assert_eq!(result_deadline - cache.virtual_now(), 600);
    assert_eq!(session_deadline, result_deadline);
    {
        let ttl_writes = cache.oid4vp_ttl_writes.lock().unwrap();
        assert_eq!(ttl_writes.len(), 2, "one session and one pending result");
        assert!(ttl_writes.iter().all(|(_, ttl)| *ttl == 600));
    }

    // The result's stored expiry exactly matches the original signed request
    // expiry, and the cache entries both honor the configured request TTL.
    let session_bytes = cache.inner.get(&session_key).expect("stored session");
    let result_bytes = cache.inner.get(&result_key).expect("stored pending result");
    let session: serde_json::Value = serde_json::from_slice(&session_bytes).unwrap();
    let result: serde_json::Value = serde_json::from_slice(&result_bytes).unwrap();
    let session_exp = session["exp"].as_u64().unwrap();
    assert_eq!(result["exp"].as_u64().unwrap(), session_exp);
    let request_object = session["request_object"].as_str().unwrap();
    let request_parts: Vec<&str> = request_object.split('.').collect();
    assert_eq!(request_parts.len(), 3, "request object is a signed JWT");
    let request_payload = URL_SAFE_NO_PAD.decode(request_parts[1]).unwrap();
    let request_claims: serde_json::Value = serde_json::from_slice(&request_payload).unwrap();
    assert_eq!(request_claims["exp"].as_u64().unwrap(), session_exp);
    assert_eq!(
        request_claims["exp"].as_u64().unwrap() - request_claims["iat"].as_u64().unwrap(),
        600
    );
    assert!(session_exp > util::now_seconds());
    assert!(session_exp >= wall_start + 600);

    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    // The request and result remain available through 599 virtual seconds,
    // then both expire at the exact 600-second TTL boundary.
    cache.advance(599);
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    cache.advance(1);
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    db.close().await;
}

#[tokio::test]
async fn completed_result_keeps_original_request_deadline() {
    let (app, state, requester, _other, fixture, db) = setup(600).await;
    drop(app);
    let cache = Arc::new(ExpiringCache::new());
    let state = Arc::new(
        Arc::try_unwrap(state)
            .map_err(|_| "test state must be uniquely owned after dropping app")
            .unwrap()
            .with_shared_cache(cache.clone()),
    );
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());
    let token = issue_token(
        &state,
        &requester,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let (_, json) = post_initiation(app.clone(), &token).await;
    let state_token = json["state"].as_str().unwrap().to_string();
    let session_key = format!("oid4vp:session:{}:{state_token}", state_token.len());
    let result_key = format!("oid4vp:result:{}:{state_token}", state_token.len());
    let original_deadline = cache
        .expiry_for(&session_key)
        .expect("session TTL recorded");
    assert_eq!(
        original_deadline,
        cache
            .expiry_for(&result_key)
            .expect("pending result TTL recorded")
    );

    let initial_session: serde_json::Value =
        serde_json::from_slice(&cache.inner.get(&session_key).expect("stored session")).unwrap();
    let initial_result: serde_json::Value =
        serde_json::from_slice(&cache.inner.get(&result_key).expect("stored pending result"))
            .unwrap();
    let original_exp = initial_session["exp"].as_u64().unwrap();
    assert_eq!(initial_result["exp"].as_u64().unwrap(), original_exp);
    let request_object = initial_session["request_object"].as_str().unwrap();
    let request_parts: Vec<&str> = request_object.split('.').collect();
    let request_payload = URL_SAFE_NO_PAD.decode(request_parts[1]).unwrap();
    let request_claims: serde_json::Value = serde_json::from_slice(&request_payload).unwrap();
    let signed_request_exp = request_claims["exp"].as_u64().unwrap();
    assert_eq!(signed_request_exp, original_exp);

    // Model completion after 200 seconds have elapsed: the virtual cache is
    // advanced and the cached protocol expiries are shifted by the same
    // amount, preserving the original deadline at virtual time 600.
    cache.simulate_elapsed_request_time(&session_key, &result_key, 200, 600);
    assert_eq!(cache.virtual_now(), 200);
    assert_eq!(cache.expiry_for(&result_key), Some(original_deadline));

    state
        .repo
        .store_vc_credential_status(&common::live_status(&fixture))
        .await
        .unwrap();
    let session = qid_vc::peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap();
    let presentation = build_presentation(
        &fixture,
        &["email"],
        CLIENT_ID,
        &session.nonce,
        util::now_seconds(),
        None,
        fixture.issued_at,
        fixture.expires_at,
    );
    let wallet_response = post_wallet(app.clone(), &state_token, &presentation).await;
    let (wallet_status, wallet_json, wallet_text) = response_json(wallet_response).await;
    assert_eq!(wallet_status, StatusCode::OK);
    assert_eq!(wallet_json, serde_json::json!({ "status": "ok" }));
    assert!(!wallet_text.contains("holder@example.com"));
    assert!(!wallet_text.contains(&presentation));

    let completion_ttl = {
        let ttl_writes = cache.oid4vp_ttl_writes.lock().unwrap();
        assert_eq!(
            ttl_writes.len(),
            3,
            "session, pending result, and completion"
        );
        assert_eq!(ttl_writes[0].1, 600);
        assert_eq!(ttl_writes[1].1, 600);
        let completion_ttl = ttl_writes[2].1;
        assert!(completion_ttl > 0 && completion_ttl <= 400);
        completion_ttl
    };
    assert!(
        cache.expiry_for(&session_key).is_none(),
        "session is consumed"
    );
    let completed_deadline = cache.expiry_for(&result_key).expect("completed result TTL");
    assert!(completed_deadline <= original_deadline);
    assert_eq!(
        completed_deadline,
        cache.virtual_now() + completion_ttl,
        "replacement uses only the remaining request lifetime"
    );

    let session_exp_after_completion = session.exp;
    let result_bytes = cache
        .inner
        .get(&result_key)
        .expect("stored verified result");
    let result: serde_json::Value = serde_json::from_slice(&result_bytes).unwrap();
    let result_exp = result["exp"].as_u64().unwrap();
    assert_eq!(result_exp, session_exp_after_completion);
    assert!(result_exp <= signed_request_exp);

    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    let (status, json, _) = response_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json["verified_claims"],
        serde_json::json!({ "email": "holder@example.com" })
    );

    let remaining = completed_deadline - cache.virtual_now();
    assert!(remaining > 0);
    cache.advance(remaining - 1);
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::OK);
    cache.advance(1);
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    db.close().await;
}
