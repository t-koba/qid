use super::*;

#[test]
fn jwks_uri_validation_accepts_https_and_loopback_http_only() {
    // HTTPS with query is allowed.
    validate_jwks_uri("https://idp.example.com/jwks?version=2").expect("https with query");
    // Loopback HTTP is allowed for tests and local IdPs.
    for loopback in [
        "http://127.0.0.1:8080/jwks",
        "http://127.0.0.5/jwks",
        "http://localhost/jwks",
        "http://[::1]/jwks",
        "http://127.0.0.1:8080/jwks?version=2",
    ] {
        validate_jwks_uri(loopback).unwrap_or_else(|_| panic!("loopback must pass: {loopback}"));
    }
    // Non-loopback HTTP, credentials, fragments and relative URLs fail.
    for bad in [
        "http://idp.example.com/jwks",
        "https://user:pass@idp.example.com/jwks",
        "https://user@idp.example.com/jwks",
        "https://idp.example.com/jwks#section",
        "https://idp.example.com@evil.example/jwks",
        "/relative/jwks",
        "not-a-url",
        "ftp://idp.example.com/jwks",
    ] {
        assert!(
            validate_jwks_uri(bad).is_err(),
            "must reject jwks_uri: {bad}"
        );
    }
}

#[tokio::test]
async fn cached_jwks_refreshes_once_on_kid_miss_and_throttles_repeats() {
    use crate::routes::transaction::test_support as tx_test;
    use std::sync::atomic::Ordering;

    let (base_url, server, rotate, requests, rotated_private, unknown_private) =
        tx_test::rotating_remote_jwks_stub().await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
    let realm = &fixture.state.config.realms[0];
    let realm_id = realm.id.clone();
    let fetch = realm.protocols.federation.jwks_fetch.clone();
    let provider =
        crate::routes::providers_from_config(&realm.protocols.federation.inbound_providers)
            .into_iter()
            .next()
            .expect("configured provider");
    let audience = provider.client_id.clone().expect("client id");

    let old = resolve_provider_jwks_with_source(&fixture.state, &realm_id, &provider, &fetch)
        .await
        .expect("initial JWKS fetch");
    assert_eq!(old.value["keys"][0]["kid"], "rotation-old");
    assert_eq!(requests.load(Ordering::SeqCst), 1);

    rotate.store(true, Ordering::SeqCst);
    let rotated_token = tx_test::loopback_id_token(&rotated_private, "rotation-new");
    let claims = verify_id_token_for_provider(
        &fixture.state,
        &realm_id,
        &provider,
        &rotated_token,
        &audience,
        &fetch,
    )
    .await
    .expect("unknown kid should refresh and verify");
    assert_eq!(claims["sub"], tx_test::LOOPBACK_ID_TOKEN_SUB);
    assert_eq!(requests.load(Ordering::SeqCst), 2);

    let unknown_token = tx_test::loopback_id_token(&unknown_private, "rotation-unknown");
    let error = verify_id_token_for_provider(
        &fixture.state,
        &realm_id,
        &provider,
        &unknown_token,
        &audience,
        &fetch,
    )
    .await
    .expect_err("unknown key still fails closed");
    assert_eq!(crate::federation_error_code(&error), "key_not_found");
    assert_eq!(
        requests.load(Ordering::SeqCst),
        2,
        "the per-provider cooldown bounds repeated unknown-kid refreshes"
    );

    // A still-fresh cached set remains available after the provider goes
    // offline, without issuing another upstream request.
    server.abort();
    let _ = server.await;
    let reused = resolve_provider_jwks_with_source(&fixture.state, &realm_id, &provider, &fetch)
        .await
        .expect("cached JWKS survives upstream outage within its TTL");
    assert!(reused.from_cache);
    assert_eq!(reused.value["keys"][0]["kid"], "rotation-new");
    assert_eq!(requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn unrepresentable_refresh_cooldown_fails_closed_without_poisoning_cache() {
    use crate::routes::transaction::test_support as tx_test;

    let (base_url, server, rotate, requests, rotated_private, _) =
        tx_test::rotating_remote_jwks_stub().await;
    let fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
    let realm = &fixture.state.config.realms[0];
    let realm_id = realm.id.clone();
    let provider =
        crate::routes::providers_from_config(&realm.protocols.federation.inbound_providers)
            .into_iter()
            .next()
            .expect("configured provider");
    let audience = provider.client_id.clone().expect("client id");
    let mut fetch = realm.protocols.federation.jwks_fetch.clone();

    resolve_provider_jwks_with_source(&fixture.state, &realm_id, &provider, &fetch)
        .await
        .expect("initial JWKS fetch");
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    rotate.store(true, std::sync::atomic::Ordering::SeqCst);
    fetch.refresh_cooldown_seconds = u64::MAX;

    let token = tx_test::loopback_id_token(&rotated_private, "rotation-new");
    let error = verify_id_token_for_provider(
        &fixture.state,
        &realm_id,
        &provider,
        &token,
        &audience,
        &fetch,
    )
    .await
    .expect_err("an unrepresentable cooldown fails closed rather than panicking");
    assert_eq!(crate::federation_error_code(&error), "jwks_refresh_failed");
    assert_eq!(
        requests.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "an unusable cooldown must not trigger an upstream refresh"
    );
    let cache_key = jwks_cache_key(&realm_id, &provider.id);
    assert!(fixture.state.shared_cache.get(&cache_key).is_some());
    assert!(
        fixture
            .state
            .shared_cache
            .set_if_absent("post-overflow-cache-health", b"ok".to_vec(), 60)
            .expect("the shared cache remains usable after the invalid TTL")
    );
    server.abort();
}

#[test]
fn jwks_cache_key_and_digest_bind_values_to_configured_url() {
    assert_eq!(
        jwks_cache_key("test", "corp-oidc"),
        "federation-jwks:test:corp-oidc"
    );
    let first = jwks_uri_digest("http://127.0.0.1:1/jwks");
    let second = jwks_uri_digest("http://127.0.0.1:2/jwks");
    assert_eq!(first.len(), 64);
    assert_ne!(first, second, "URL change must change the digest");
    assert_eq!(first, jwks_uri_digest("http://127.0.0.1:1/jwks"));
}
