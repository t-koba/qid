//! Remote JWKS resolution for inbound OIDC/social providers.
//!
//! Inline `provider.jwks`, when present, is used without any fetch. A remote
//! fetch happens only when an ID token is present and inline JWKS is absent.
//! Fetched sets are cached in `SharedState.shared_cache` keyed by
//! realm/provider; each cached value is bound to a digest of the configured
//! `jwks_uri` so a URL change cannot reuse stale keys. A `cache_ttl_seconds`
//! of zero disables caching.

use qid_core::{QidError, state::SharedState, web::parse_strict_json_value};
use qid_storage::prelude::*;
use std::time::Duration;

use crate::broker::{
    InboundIdentityProvider, extract_oidc_subject, verify_inbound_idp_token_with_jwks,
};
use crate::coded_error;

/// Namespace for cached remote JWKS values in the shared cache.
const JWKS_CACHE_NAMESPACE: &str = "federation-jwks:";

fn jwks_error(code: &str, message: impl Into<String>) -> QidError {
    coded_error(code, message)
}

/// Cache key for a realm/provider remote JWKS.
pub(crate) fn jwks_cache_key(realm_id: &str, provider_id: &str) -> String {
    format!("{JWKS_CACHE_NAMESPACE}{realm_id}:{provider_id}")
}

/// Digest binding a cached JWKS value to the `jwks_uri` it was fetched from.
pub(crate) fn jwks_uri_digest(jwks_uri: &str) -> String {
    qid_core::util::sha256_hex(jwks_uri)
}

fn is_loopback_host(host: Option<url::Host<&str>>) -> bool {
    match host {
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(addr)) => addr.octets()[0] == 127,
        Some(url::Host::Ipv6(addr)) => addr == std::net::Ipv6Addr::LOCALHOST,
        None => false,
    }
}

/// Validate a configured remote JWKS URL.
///
/// Requires an absolute HTTP(S) URL with a host, no credentials and no
/// fragment. Query strings are allowed. Plain HTTP is accepted only for
/// loopback hosts (`localhost`, `127.0.0.0/8`, `::1`); anything else must be
/// HTTPS. Redirects are disabled at fetch time, not here.
pub(crate) fn validate_jwks_uri(jwks_uri: &str) -> Result<url::Url, QidError> {
    let parsed = url::Url::parse(jwks_uri).map_err(|e| {
        jwks_error(
            "invalid_jwks_uri",
            format!("provider jwks_uri is not a valid absolute URL: {e}"),
        )
    })?;
    if parsed.host_str().is_none() {
        return Err(jwks_error(
            "invalid_jwks_uri",
            "provider jwks_uri must be an absolute URL with a host",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(jwks_error(
            "invalid_jwks_uri",
            "provider jwks_uri must not contain credentials",
        ));
    }
    if parsed.fragment().is_some() {
        return Err(jwks_error(
            "invalid_jwks_uri",
            "provider jwks_uri must not contain a fragment",
        ));
    }
    // Reject the empty-userinfo spelling (`https://@host/...`) that the parser
    // normalizes away, mirroring redirect-URI validation.
    if let Some((_, after_scheme)) = jwks_uri.split_once("://") {
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        if authority.contains('@') {
            return Err(jwks_error(
                "invalid_jwks_uri",
                "provider jwks_uri authority must not contain userinfo",
            ));
        }
    }
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if is_loopback_host(parsed.host()) => Ok(parsed),
        _ => Err(jwks_error(
            "invalid_jwks_uri",
            "provider jwks_uri must be HTTPS (HTTP is allowed only for loopback)",
        )),
    }
}

/// Fetch a remote JWKS document with redirect disabled and a streaming bound.
pub(crate) async fn fetch_remote_jwks(
    jwks_uri: &str,
    timeout_seconds: u64,
    max_response_bytes: u64,
) -> Result<serde_json::Value, QidError> {
    let url = validate_jwks_uri(jwks_uri)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_seconds))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| jwks_error("jwks_fetch_failed", format!("JWKS client failed: {e}")))?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| jwks_error("jwks_fetch_failed", format!("JWKS fetch failed: {e}")))?;
    let status = response.status();
    if !status.is_success() {
        return Err(jwks_error(
            "jwks_fetch_failed",
            format!("JWKS fetch returned {status}"),
        ));
    }
    let max = usize::try_from(max_response_bytes).unwrap_or(usize::MAX);
    let mut body: Vec<u8> = Vec::new();
    let mut stream = response;
    loop {
        let chunk = stream.chunk().await.map_err(|e| {
            jwks_error(
                "jwks_fetch_failed",
                format!("JWKS response read failed: {e}"),
            )
        })?;
        let Some(bytes) = chunk else { break };
        if body.len().saturating_add(bytes.len()) > max {
            return Err(jwks_error(
                "jwks_response_too_large",
                format!("JWKS response exceeds {max_response_bytes} bytes"),
            ));
        }
        body.extend_from_slice(&bytes);
    }
    let value = parse_strict_json_value(&body).map_err(|e| {
        jwks_error(
            "jwks_invalid_response",
            format!("JWKS is not strict JSON: {e}"),
        )
    })?;
    if value.get("keys").and_then(|v| v.as_array()).is_none() {
        return Err(jwks_error(
            "jwks_invalid_response",
            "JWKS must contain a `keys` array",
        ));
    }
    Ok(value)
}

/// Resolve the JWKS for a provider: inline `jwks` wins, otherwise fetch the
/// configured `jwks_uri` (with shared-cache TTL). Callers fetch only when an
/// ID token is present and inline JWKS is absent.
pub(crate) async fn resolve_provider_jwks<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    provider: &InboundIdentityProvider,
    fetch: &qid_core::config::FederationJwksFetchConfig,
) -> Result<serde_json::Value, QidError> {
    if let Some(inline) = provider.jwks.as_ref() {
        return Ok(inline.clone());
    }
    let jwks_uri = provider.jwks_uri.as_deref().ok_or_else(|| {
        jwks_error(
            "missing_jwks",
            "provider has neither inline jwks nor jwks_uri",
        )
    })?;
    // Validate before touching the cache so a misconfigured URL never hits it.
    validate_jwks_uri(jwks_uri)?;
    let digest = jwks_uri_digest(jwks_uri);
    let key = jwks_cache_key(realm_id, &provider.id);
    if fetch.cache_ttl_seconds > 0
        && let Some(cached) = state.shared_cache.get(&key)
        && let Ok(envelope) = parse_strict_json_value(&cached)
        && envelope
            .get("uri_digest")
            .and_then(|v| v.as_str())
            .is_some_and(|cached_digest| cached_digest == digest)
        // A lower configured TTL invalidates values written under a longer
        // policy, even when a shared backend survives a process restart.
        && envelope
            .get("cache_ttl_seconds")
            .and_then(|v| v.as_u64())
            .is_some_and(|cached_ttl| cached_ttl <= fetch.cache_ttl_seconds)
        && let Some(jwks) = envelope.get("jwks")
        && jwks.get("keys").and_then(|v| v.as_array()).is_some()
    {
        return Ok(jwks.clone());
    }
    let jwks = fetch_remote_jwks(jwks_uri, fetch.timeout_seconds, fetch.max_response_bytes).await?;
    if fetch.cache_ttl_seconds > 0 {
        let envelope = serde_json::json!({
            "uri_digest": digest,
            "cache_ttl_seconds": fetch.cache_ttl_seconds,
            "jwks": jwks
        });
        if let Ok(bytes) = serde_json::to_vec(&envelope) {
            state.shared_cache.set(&key, bytes, fetch.cache_ttl_seconds);
        }
    }
    Ok(jwks)
}

/// Shared async ID-token resolution/verification for the OIDC and social
/// callbacks: inline JWKS is used directly, otherwise the remote `jwks_uri`
/// is fetched (and cached). Verification keeps the existing asymmetric-`alg`,
/// `iss`/`aud`/`exp` and audience-trust checks. Errors return before any
/// identity effects and must not fall back to userinfo.
pub(crate) async fn verify_id_token_for_provider<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    provider: &InboundIdentityProvider,
    id_token: &str,
    expected_audience: &str,
    fetch: &qid_core::config::FederationJwksFetchConfig,
) -> Result<serde_json::Value, QidError> {
    if let Some(inline) = provider.jwks.as_ref() {
        return verify_inbound_idp_token_with_jwks(
            id_token,
            inline,
            &provider.trusted_audiences,
            &provider.issuer,
            expected_audience,
        );
    }
    let jwks = resolve_provider_jwks(state, realm_id, provider, fetch).await?;
    verify_inbound_idp_token_with_jwks(
        id_token,
        &jwks,
        &provider.trusted_audiences,
        &provider.issuer,
        expected_audience,
    )
}

/// Build [`crate::ExternalIdentityClaims`] from already-verified ID-token
/// claims without re-decoding the token or touching userinfo.
pub(crate) fn external_claims_from_verified_token(
    verified_claims: serde_json::Value,
    expected_issuer: &str,
) -> Result<crate::ExternalIdentityClaims, QidError> {
    let subject = extract_oidc_subject(&verified_claims, "ID token")?;
    let mut map = std::collections::BTreeMap::new();
    if let Some(object) = verified_claims.as_object() {
        for (key, value) in object {
            map.insert(key.clone(), value.clone());
        }
    }
    Ok(crate::ExternalIdentityClaims {
        issuer: expected_issuer.to_string(),
        subject,
        claims: map,
    })
}

#[cfg(test)]
mod tests {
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
            validate_jwks_uri(loopback)
                .unwrap_or_else(|_| panic!("loopback must pass: {loopback}"));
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
}
