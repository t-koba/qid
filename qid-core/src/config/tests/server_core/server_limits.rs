use super::*;

#[test]
fn server_cors_rejects_wildcard_credentials_and_non_origins() {
    let mut config = minimal_config();
    config.server.cors.allowed_origins = vec!["*".to_string()];
    config.server.cors.allow_credentials = true;
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("wildcard origin"));

    let mut config = minimal_config();
    config.server.cors.allowed_origins = vec!["https://app.example.com/callback".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("path"));
}

#[test]
fn server_max_dcr_request_bytes_defaults_and_rejects_zero() {
    assert_eq!(DEFAULT_MAX_DCR_REQUEST_BYTES, 2 * 1024 * 1024);
    let config = minimal_config();
    assert_eq!(
        config.server.max_dcr_request_bytes,
        DEFAULT_MAX_DCR_REQUEST_BYTES
    );
    assert!(config.validate().is_ok());

    let mut config = minimal_config();
    config.server.max_dcr_request_bytes = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("server.max_dcr_request_bytes must be positive"),
        "{err}"
    );
}

#[test]
fn device_verification_user_code_rate_limit_defaults_and_rejects_zero() {
    let config = minimal_config();
    assert_eq!(
        config
            .server
            .device_verification_user_code_rate_limit
            .max_attempts_per_ip,
        DEFAULT_DEVICE_VERIFICATION_USER_CODE_MAX_ATTEMPTS_PER_IP
    );
    assert_eq!(
        config
            .server
            .device_verification_user_code_rate_limit
            .window_seconds,
        DEFAULT_DEVICE_VERIFICATION_USER_CODE_WINDOW_SECONDS
    );
    assert!(config.validate().is_ok());

    let configured: ServerConfig = Figment::new()
        .merge(Yaml::string(
            "listen: 127.0.0.1:8080\npublic_base_url: https://id.example.com\ndevice_verification_user_code_rate_limit:\n  max_attempts_per_ip: 7",
        ))
        .extract()
        .unwrap();
    assert_eq!(
        configured
            .device_verification_user_code_rate_limit
            .max_attempts_per_ip,
        7
    );
    assert_eq!(
        configured
            .device_verification_user_code_rate_limit
            .window_seconds,
        DEFAULT_DEVICE_VERIFICATION_USER_CODE_WINDOW_SECONDS
    );

    let mut config = minimal_config();
    config
        .server
        .device_verification_user_code_rate_limit
        .max_attempts_per_ip = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("max_attempts_per_ip must be positive")
    );

    let mut config = minimal_config();
    config
        .server
        .device_verification_user_code_rate_limit
        .window_seconds = 0;
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("window_seconds must be positive"));
}

#[test]
fn server_dcr_registration_access_token_ttl_defaults_and_rejects_zero() {
    assert_eq!(DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS, 3600);
    let config = minimal_config();
    assert_eq!(
        config.server.dcr_registration_access_token_ttl_seconds,
        DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS
    );
    assert!(config.validate().is_ok());

    let mut config = minimal_config();
    config.server.dcr_registration_access_token_ttl_seconds = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("server.dcr_registration_access_token_ttl_seconds must be positive"),
        "{err}"
    );

    let mut config = minimal_config();
    config.server.dcr_registration_access_token_ttl_seconds = usize::MAX as u64;
    assert!(config.validate().is_ok());

    if (usize::MAX as u64) < u64::MAX {
        let mut config = minimal_config();
        config.server.dcr_registration_access_token_ttl_seconds =
            (usize::MAX as u64).saturating_add(1);
        let err = config.validate().unwrap_err();
        assert!(
            err.message().contains(
                "server.dcr_registration_access_token_ttl_seconds must fit the expiry claim representation (usize)"
            ),
            "{err}"
        );
    }
}

#[test]
fn http_message_signature_keys_require_one_supported_key() {
    let secret = "s".repeat(32);
    let ed = r#"{"kty":"OKP","crv":"Ed25519","x":"coordinate"}"#;
    for (fields, valid) in [
        (String::new(), false),
        (format!("shared_secret: {secret}"), true),
        ("shared_secret: short".into(), false),
        (format!("public_key_jwk: '{ed}'"), true),
        (
            format!("shared_secret: {secret}\n    public_key_jwk: '{ed}'"),
            false,
        ),
        (
            r#"public_key_jwk: '{"kty":"RSA","crv":"Ed25519","x":"x"}'"#.into(),
            false,
        ),
        (
            r#"public_key_jwk: '{"kty":"OKP","crv":"Ed25519"}'"#.into(),
            false,
        ),
        (
            r#"public_key_jwk: '{"kty":"EC","crv":"P-256","x":"x"}'"#.into(),
            false,
        ),
        (
            r#"public_key_jwk: '{"kty":"EC","crv":"P-256","x":"x","y":"y"}'"#.into(),
            true,
        ),
    ] {
        let yaml = format!("enabled: true\nkeys:\n  - key_id: signer\n    {fields}");
        let config: HttpMessageSignaturesConfig =
            Figment::new().merge(Yaml::string(&yaml)).extract().unwrap();
        if valid {
            config.validate().unwrap();
        } else {
            assert!(
                config
                    .validate()
                    .unwrap_err()
                    .message()
                    .contains("server.http_message_signatures.keys")
            );
        }
    }
}

#[test]
fn server_max_dcr_limit_above_content_digest_cap_rejected_with_digest() {
    assert_eq!(CONTENT_DIGEST_MAX_BODY_BYTES, 16 * 1024 * 1024);
    let mut config = minimal_config();
    config.server.http_message_signatures.enabled = true;
    config.server.http_message_signatures.shared_secret =
        Some("01234567890123456789012345678901".to_string());
    config.server.http_message_signatures.require_content_digest = true;
    config.server.max_dcr_request_bytes = CONTENT_DIGEST_MAX_BODY_BYTES;
    assert!(config.validate().is_ok(), "{:?}", config.validate().err());

    config.server.max_dcr_request_bytes = CONTENT_DIGEST_MAX_BODY_BYTES + 1;
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("content-digest buffering limit"),
        "{err}"
    );

    // Without digest verification the configured limit stands on its own.
    config.server.http_message_signatures.require_content_digest = false;
    assert!(config.validate().is_ok(), "{:?}", config.validate().err());

    // With signatures disabled the digest verifier never buffers a body, so
    // the flag alone must not reject the configuration.
    config.server.http_message_signatures.enabled = false;
    config.server.http_message_signatures.require_content_digest = true;
    assert!(config.validate().is_ok(), "{:?}", config.validate().err());
}
