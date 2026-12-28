use super::*;

pub(super) fn cache_ttl_test_config(cache: Option<(u64, u64)>) -> QidConfig {
    let mut registration = serde_json::json!({
        "name": "egress-main",
        "decision": {"fail_policy": "deny"}
    });
    if let Some((negative_ttl, positive_ttl)) = cache {
        registration["decision"]["cache"] = serde_json::json!({
            "positive_ttl_seconds": positive_ttl,
            "negative_ttl_seconds": negative_ttl
        });
    }
    serde_json::from_value(serde_json::json!({
        "server": {"listen": "127.0.0.1:1", "public_base_url": "https://proxy.example.com"},
        "realms": [
            {
                "id": "test",
                "issuer": "https://proxy.example.com/realm-test",
                "pep_registrations": {
                    "enabled": true,
                    "registrations": [registration]
                }
            }
        ]
    }))
    .expect("test config must deserialize")
}

pub(super) async fn cache_ttl_state(config: QidConfig, default_decision: &str) -> StateFixture {
    state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": default_decision,
            "rules": []
        }),
    )
    .await
}

/// Default-allow bundle with a forbid rule on `document.deny`, so one boxcar
/// can cover both outcomes without a parallel harness.
pub(super) async fn allow_deny_boxcar_state() -> StateFixture {
    state_with_bundle(
        authzen_route_config(),
        serde_json::json!({
            "version": "1",
            "default_decision": "allow",
            "rules": [
                {"name": "deny-sensitive", "type": "forbid", "action": "document.deny"}
            ]
        }),
    )
    .await
}

pub(super) async fn state_with_bundle(
    config: QidConfig,
    compiled_json: serde_json::Value,
) -> StateFixture {
    let store = temp_file_repository().await;
    for realm in &config.realms {
        store
            .repo
            .create_realm(
                &qid_core::tenant::TenantId::from(realm.tenant_id.as_deref().unwrap_or("default")),
                &qid_core::tenant::RealmId::from(realm.id.clone()),
                &realm.issuer,
                realm.display_name.as_deref(),
            )
            .await
            .expect("configured realm binding stored");
    }
    store
        .repo
        .create_policy_bundle(&qid_core::models::PolicyBundle {
            id: "bundle-test".to_string(),
            realm_id: "test".to_string(),
            name: "bundle-test".to_string(),
            source_hash: "sha256:test".to_string(),
            compiled_json,
            version: 1,
            active: true,
        })
        .await
        .expect("policy bundle stored");
    let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-pep-decision-cache-ttl",
    ));
    let state = Arc::new(
        SharedState::new(
            config,
            Arc::new(store.repo.clone()),
            signer,
            serde_json::json!({}),
        )
        .expect("shared state"),
    );
    StateFixture {
        state,
        _repo: store,
    }
}

/// Revision of the effective policy snapshot `do_check` resolves for a request.
pub(super) async fn request_policy_revision(
    state: &SharedState<qid_storage::FileRepository>,
    req: &PepDecisionRequest,
) -> String {
    let realm = req
        .adapter_realm_id
        .as_deref()
        .or_else(|| state.config.realms.first().map(|realm| realm.id.as_str()))
        .unwrap_or_default();
    super::super::policy::load_effective_policy(state, realm)
        .await
        .expect("policy snapshot")
        .revision
}

/// How long the cached decision still lives, or `None` when the decision is
/// not cached.
pub(super) async fn cached_lifetime(
    state: &SharedState<qid_storage::FileRepository>,
    req: &PepDecisionRequest,
) -> Option<std::time::Duration> {
    let revision = request_policy_revision(state, req).await;
    let digest = pep_decision_cache_key(req, &revision)
        .expect("cache key")
        .digest;
    let cache = state.decision_cache.read().expect("cache lock");
    cache.get(&digest).map(|entry| {
        entry
            .expires_at
            .saturating_duration_since(std::time::Instant::now())
    })
}

#[tokio::test]
pub(super) async fn registration_lifetimes_bound_cached_decisions_and_defaults_apply_without_one() {
    for (cache, decision, expected_ttl_ms) in [
        (Some((2, 7)), "deny", 2_000),
        (Some((2, 7)), "allow", 7_000),
        (None, "allow", 30_000),
        (None, "deny", 5_000),
    ] {
        let fixture = cache_ttl_state(cache_ttl_test_config(cache), decision).await;
        let state = fixture.state();
        let req = request();
        // The first decision loads the policy bundle, so the second one can key the cache.
        for _ in 0..2 {
            let response = do_check(&state, &req).await.expect("decision");
            assert_eq!(response.decision, decision);
            assert_eq!(
                response.ttl_ms, expected_ttl_ms,
                "the wire names the lifetime the registration asks for"
            );
        }
        let remaining = cached_lifetime(&state, &req)
            .await
            .expect("the decision is cached");
        assert!(
            remaining <= std::time::Duration::from_millis(expected_ttl_ms),
            "{decision} lives for the registration's lifetime, not longer: {remaining:?}"
        );
    }
}

#[tokio::test]
pub(super) async fn a_zero_negative_lifetime_keeps_the_negative_decision_out_of_the_cache() {
    let fixture = cache_ttl_state(cache_ttl_test_config(Some((0, 7))), "deny").await;
    let state = fixture.state();
    let req = request();
    for _ in 0..2 {
        let response = do_check(&state, &req).await.expect("decision");
        assert_eq!(response.decision, "deny");
        assert_eq!(response.ttl_ms, 0, "a lifetime of zero is no lifetime");
        assert!(!response.cacheable);
    }
    assert!(
        cached_lifetime(&state, &req).await.is_none(),
        "a registration that names no negative lifetime keeps negative decisions out of the cache"
    );
}

#[tokio::test]
pub(super) async fn cached_decisions_are_separated_by_context_auth_age() {
    let fixture = state_with_bundle(
        cache_ttl_test_config(Some((5, 5))),
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "fresh-auth",
                "type": "allow",
                "action": "*",
                "conditions": [{
                    "field": "auth_age_seconds",
                    "op": "lt",
                    "value": 300
                }]
            }]
        }),
    )
    .await;
    let state = fixture.state();

    let mut fresh = request();
    fresh
        .context
        .insert("auth_age_seconds".to_string(), serde_json::json!(60));
    assert_eq!(
        do_check(&state, &fresh).await.expect("decision").decision,
        "allow"
    );
    let mut stale = request();
    stale
        .context
        .insert("auth_age_seconds".to_string(), serde_json::json!(900));
    assert_eq!(
        do_check(&state, &stale).await.expect("decision").decision,
        "deny",
        "a cached allow for fresh auth must not serve stale auth"
    );

    let mut nested_fresh = request();
    nested_fresh
        .context
        .insert("auth".to_string(), serde_json::json!({"age_seconds": 60}));
    assert_eq!(
        do_check(&state, &nested_fresh)
            .await
            .expect("decision")
            .decision,
        "allow"
    );
    let mut nested_stale = request();
    nested_stale
        .context
        .insert("auth".to_string(), serde_json::json!({"age_seconds": 900}));
    assert_eq!(
        do_check(&state, &nested_stale)
            .await
            .expect("decision")
            .decision,
        "deny"
    );
}
