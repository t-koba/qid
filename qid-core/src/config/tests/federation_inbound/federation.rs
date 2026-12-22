use super::*;

#[test]
fn federation_transaction_ttl_defaults_to_a_positive_policy() {
    let config = minimal_config();
    assert_eq!(
        config.realms[0]
            .protocols
            .federation
            .transaction_ttl_seconds,
        DEFAULT_FEDERATION_TRANSACTION_TTL_SECONDS
    );
    let parsed: FederationProtocolConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(
        parsed.transaction_ttl_seconds,
        DEFAULT_FEDERATION_TRANSACTION_TTL_SECONDS
    );

    let mut invalid = config;
    invalid.realms[0]
        .protocols
        .federation
        .transaction_ttl_seconds = 0;
    assert!(invalid.validate().is_err());
}

#[test]
fn federation_jwks_fetch_defaults_match_documented_policy() {
    let config = minimal_config();
    let fetch = &config.realms[0].protocols.federation.jwks_fetch;
    assert_eq!(
        fetch.timeout_seconds,
        DEFAULT_FEDERATION_JWKS_FETCH_TIMEOUT_SECONDS
    );
    assert_eq!(
        fetch.timeout_seconds, 30,
        "documented jwks_fetch timeout default is 30 seconds"
    );
    assert_eq!(
        fetch.max_response_bytes,
        DEFAULT_FEDERATION_JWKS_FETCH_MAX_RESPONSE_BYTES
    );
    assert_eq!(
        fetch.max_response_bytes, 1_048_576,
        "documented jwks_fetch response bound is 1 MiB"
    );
    assert_eq!(
        fetch.cache_ttl_seconds,
        DEFAULT_FEDERATION_JWKS_FETCH_CACHE_TTL_SECONDS
    );
    assert_eq!(
        fetch.cache_ttl_seconds, 300,
        "documented jwks_fetch cache TTL default is 300 seconds"
    );
    assert_eq!(
        fetch.refresh_cooldown_seconds,
        DEFAULT_FEDERATION_JWKS_FETCH_REFRESH_COOLDOWN_SECONDS
    );
    assert_eq!(
        fetch.refresh_cooldown_seconds, 30,
        "documented jwks_fetch refresh cooldown default is 30 seconds"
    );

    let parsed: FederationProtocolConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(parsed.jwks_fetch, FederationJwksFetchConfig::default());
}

#[test]
fn federation_jwks_fetch_rejects_invalid_values() {
    for (mutate, expected) in [
        (
            (Box::new(|fetch: &mut FederationJwksFetchConfig| fetch.timeout_seconds = 0)
                as Box<dyn Fn(&mut FederationJwksFetchConfig)>),
            "timeout_seconds must be positive",
        ),
        (
            (Box::new(|fetch: &mut FederationJwksFetchConfig| fetch.max_response_bytes = 0)
                as Box<dyn Fn(&mut FederationJwksFetchConfig)>),
            "max_response_bytes must be positive",
        ),
        (
            (Box::new(|fetch: &mut FederationJwksFetchConfig| fetch.refresh_cooldown_seconds = 0)
                as Box<dyn Fn(&mut FederationJwksFetchConfig)>),
            "refresh_cooldown_seconds must be greater than zero",
        ),
    ] {
        let mut config = minimal_config();
        mutate(&mut config.realms[0].protocols.federation.jwks_fetch);
        let message = config.validate().unwrap_err().message().to_string();
        assert!(
            message.contains(expected),
            "unexpected validation result: {message}"
        );
    }

    // Zero TTL disables caching and stays valid; boundary values stay valid.
    let mut valid = minimal_config();
    valid.realms[0]
        .protocols
        .federation
        .jwks_fetch
        .cache_ttl_seconds = 0;
    valid.validate().expect("zero cache TTL disables caching");
    let mut boundary = minimal_config();
    boundary.realms[0]
        .protocols
        .federation
        .jwks_fetch
        .timeout_seconds = 61;
    boundary.realms[0]
        .protocols
        .federation
        .jwks_fetch
        .max_response_bytes = 16 * 1024 * 1024 + 1;
    boundary.realms[0]
        .protocols
        .federation
        .jwks_fetch
        .cache_ttl_seconds = 86401;
    boundary.realms[0]
        .protocols
        .federation
        .jwks_fetch
        .refresh_cooldown_seconds = 600;
    boundary
        .validate()
        .expect("operator-selected cooldowns longer than five minutes are accepted");

    // Unknown keys stay rejected.
    assert!(
        serde_json::from_value::<FederationProtocolConfig>(
            serde_json::json!({"jwks_fetch": {"unknown_key": true}})
        )
        .is_err()
    );
}

#[test]
fn federation_trust_chain_depth_accepts_any_positive_bound() {
    let mut config = minimal_config();
    assert_eq!(config.server.trust_chain_max_depth, 5);
    let err = serde_json::from_str::<FederationProtocolConfig>(r#"{"trust_chain_max_depth":2}"#)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("unknown field `trust_chain_max_depth`")
    );
    let parsed: ServerConfig = serde_json::from_str(
        r#"{"listen":"127.0.0.1:8080","public_base_url":"https://id.example.com"}"#,
    )
    .unwrap();
    assert_eq!(parsed.trust_chain_max_depth, 5);
    config.validate().unwrap();
    config.server.trust_chain_max_depth = 0;
    assert!(
        config
            .validate()
            .unwrap_err()
            .message()
            .contains("trust_chain_max_depth must be positive")
    );
    config.server.trust_chain_max_depth = u64::MAX;
    config.validate().unwrap();
}

#[test]
fn federation_provider_response_max_bytes_defaults_and_rejects_invalid_values() {
    let config = minimal_config();
    assert_eq!(
        config.realms[0]
            .protocols
            .federation
            .provider_response_max_bytes,
        DEFAULT_FEDERATION_PROVIDER_RESPONSE_MAX_BYTES
    );
    assert_eq!(
        config.realms[0]
            .protocols
            .federation
            .provider_response_max_bytes,
        1_048_576,
        "documented federation provider response bound is 1 MiB"
    );
    let parsed: FederationProtocolConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(
        parsed.provider_response_max_bytes,
        DEFAULT_FEDERATION_PROVIDER_RESPONSE_MAX_BYTES
    );

    let mut invalid = minimal_config();
    invalid.realms[0]
        .protocols
        .federation
        .provider_response_max_bytes = 0;
    let message = invalid.validate().unwrap_err().message().to_string();
    assert!(
        message.contains("provider_response_max_bytes must be positive"),
        "unexpected validation result: {message}"
    );

    // Any positive bound is operator policy: the streaming reader enforces
    // exactly what is configured, so values above the old 16 MiB ceiling
    // stay valid.
    for valid in [16 * 1024 * 1024, 64 * 1024 * 1024, u64::MAX] {
        let mut config = minimal_config();
        config.realms[0]
            .protocols
            .federation
            .provider_response_max_bytes = valid;
        config
            .validate()
            .expect("operator-selected provider response bounds stay valid");
    }

    assert!(
        serde_json::from_value::<FederationProtocolConfig>(
            serde_json::json!({"provider_response_max_bytes": "large"})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<FederationProtocolConfig>(
            serde_json::json!({"unknown_key": true})
        )
        .is_err()
    );
}
