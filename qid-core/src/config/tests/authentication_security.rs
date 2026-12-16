use super::super::*;
use super::{es256_public_jwk, minimal_config};

#[test]
fn crypto_config_rejects_unsafe_keyrings() {
    let mut config = minimal_config();
    config.crypto.default_alg = "HS256".to_string();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("crypto.default_alg"));

    config.crypto.default_alg = "EdDSA".to_string();
    config.crypto.keyrings = vec![KeyringConfig {
        name: "corp-main".to_string(),
        realm_id: Some("corp".to_string()),
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig {
            r#type: "kms".to_string(),
            uri: None,
            public_jwk: None,
            timeout_ms: None,
        },
        rotation: RotationConfig::default(),
    }];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("requires uri"));

    config.crypto.keyrings[0].signer.uri = Some("hsm://slot/1".to_string());
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("signer kms uri"));

    config.crypto.keyrings[0].signer.uri = Some("kms://alias/qid-corp".to_string());
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("requires public_jwk"));
    assert_eq!(
        config.crypto.keyrings[0].signer.effective_timeout_ms(),
        30_000
    );

    config.crypto.keyrings[0].signer.timeout_ms = Some(0);
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("timeout_ms must be greater than zero")
    );
    config.crypto.keyrings[0].signer.timeout_ms = None;

    let mut local_timeout = minimal_config();
    local_timeout.crypto.keyrings = vec![KeyringConfig {
        name: "local-main".to_string(),
        realm_id: None,
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig {
            r#type: "local".to_string(),
            uri: None,
            public_jwk: None,
            timeout_ms: Some(1000),
        },
        rotation: RotationConfig::default(),
    }];
    let err = local_timeout.validate().unwrap_err();
    assert!(
        err.message()
            .contains("local signer must not set timeout_ms")
    );

    let mut private_jwk = es256_public_jwk("corp-main");
    private_jwk["d"] = serde_json::json!("must-not-be-accepted");
    config.crypto.keyrings[0].signer.public_jwk = Some(private_jwk);
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("public_jwk must not contain private member d")
    );

    let mut encryption_jwk = es256_public_jwk("corp-main");
    encryption_jwk["use"] = serde_json::json!("enc");
    config.crypto.keyrings[0].signer.public_jwk = Some(encryption_jwk);
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("public_jwk.use must be sig"));

    config.crypto.keyrings[0].signer.public_jwk = Some(es256_public_jwk("corp-main"));
    config
        .crypto
        .keyrings
        .push(config.crypto.keyrings[0].clone());
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("duplicate crypto keyring"),
        "{}",
        err.message()
    );

    config.crypto.keyrings.truncate(1);
    config.crypto.keyrings[0].signer.uri = Some("aws-kms://alias/qid-corp".to_string());
    config.crypto.keyrings[0].rotation.overlap_days = 91;
    config.crypto.keyrings[0].rotation.max_age_days = 90;
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("rotation.overlap_days"));

    config.crypto.keyrings[0].rotation.overlap_days = 14;
    assert!(config.validate().is_ok());

    config.crypto.keyrings[0].purposes = vec!["pep_assertion".to_string()];
    assert!(config.validate().is_ok());

    config.crypto.keyrings[0].purposes =
        vec!["pep_assertion".to_string(), "pep_assertion".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("duplicate purpose"));

    config.crypto.keyrings[0].purposes = vec!["weak-purpose".to_string()];
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("unsupported purpose"));
}

#[test]
fn admin_security_config_rejects_unsafe_step_up_and_elevation() {
    let mut config = minimal_config();
    assert!(config.admin.security.require_reason);
    assert!(config.admin.security.require_step_up);
    assert_eq!(config.admin.security.required_acr, "phr");
    assert_eq!(config.admin.security.required_amr, ["webauthn"]);
    assert_eq!(config.admin.security.max_elevation_seconds, 900);

    config.admin.security.required_amr.clear();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("required_amr"));

    let mut config = minimal_config();
    config.admin.security.max_elevation_seconds = 0;
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("max_elevation_seconds"));

    let mut config = minimal_config();
    config.admin.security.require_approval = true;
    config.admin.security.max_approval_age_seconds = 0;
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("max_approval_age_seconds"));
}

#[test]
fn browser_session_cookie_settings_accept_defaults_and_valid_tokens() {
    minimal_config()
        .validate()
        .expect("the default browser cookie settings are valid");

    let mut config = minimal_config();
    config.realms[0].sessions.browser.cookie_name = "qid_session+v1.0~prod".to_string();
    config.realms[0].sessions.browser.same_site = "None".to_string();
    config
        .validate()
        .expect("a token cookie name and a supported SameSite value are valid");
}

#[test]
fn browser_session_same_site_cannot_carry_more_cookie_attributes() {
    let mut config = minimal_config();
    config.realms[0].sessions.browser.same_site = "Lax; Domain=evil.test".to_string();
    let err = config
        .validate()
        .expect_err("an injected cookie attribute is rejected");
    assert!(
        err.message().contains("same_site") && err.message().contains("corp"),
        "the error names the key and the realm: {err}"
    );
}

#[test]
fn browser_session_cookie_name_must_be_a_single_token() {
    for name in ["qid; Domain=evil.test", "qid=other", "qid with space", ""] {
        let mut config = minimal_config();
        config.realms[0].sessions.browser.cookie_name = name.to_string();
        let err = config
            .validate()
            .expect_err("a non-token cookie name is rejected");
        assert!(
            err.message().contains("cookie_name") && err.message().contains("corp"),
            "the error names the key and the realm: {err}"
        );
    }
}

#[test]
fn the_removed_mfa_keys_are_rejected() {
    // `required_for_admins` named a realm policy the product never applied:
    // administrators are tenant records whose elevation carries the
    // authentication methods, and `admin.security` owns that requirement.
    // `allowed_certificate_attributes` named an allowlist for a factor the
    // product cannot perform: the client-certificate factor has no route and
    // no registry of user certificates, so the switch is gone with it. The
    // `allowed` list was a label nothing read, and the TOTP digits and period
    // belong to the credential rather than to the realm configuration. A
    // configuration that still sets them is a configuration error, not a
    // silently ignored key.
    let err =
        serde_json::from_str::<AuthenticationConfig>(r#"{"mfa":{"required_for_admins":true}}"#)
            .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("required_for_admins"),
        "the error names the removed key: {err}"
    );

    // The whole client-certificate block is gone, so the error names the
    // block the operator set.
    let err = serde_json::from_str::<AuthenticationConfig>(
        r#"{"mfa":{"client_certificate":{"allowed_certificate_attributes":["san_uri"]}}}"#,
    )
    .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("client_certificate"),
        "the error names the removed key: {err}"
    );

    let err = serde_json::from_str::<AuthenticationConfig>(
        r#"{"mfa":{"client_certificate":{"enabled":true}}}"#,
    )
    .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("client_certificate"),
        "the error names the removed key: {err}"
    );

    let err = serde_json::from_str::<AuthenticationConfig>(r#"{"mfa":{"allowed":["totp"]}}"#)
        .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("allowed"),
        "the error names the removed key: {err}"
    );

    let err = serde_json::from_str::<AuthenticationConfig>(r#"{"mfa":{"totp":{"digits":8}}}"#)
        .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("digits"),
        "the error names the removed key: {err}"
    );

    let err = serde_json::from_str::<AuthenticationConfig>(r#"{"mfa":{"totp":{"period":60}}}"#)
        .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("period"),
        "the error names the removed key: {err}"
    );
}

#[test]
fn the_removed_sms_mfa_switch_is_rejected() {
    // The product has no SMS factor, no SMS delivery adapter and no SMS
    // route, so the switch named a factor the deployment could never
    // perform. A configuration that still sets it is a configuration error
    // naming the key.
    let err = serde_json::from_str::<AuthenticationConfig>(r#"{"mfa":{"sms":{"enabled":true}}}"#)
        .expect_err("the removed switch is rejected");
    assert!(
        err.to_string().contains("sms"),
        "the error names the removed key: {err}"
    );
}

#[test]
fn the_removed_par_required_for_setting_is_rejected() {
    // The list-valued `oauth.par.required_for` setting named client IDs but
    // was never applied. Per-client policy is now the RFC 9126 metadata on
    // Client; this obsolete config shape remains a configuration error.
    let err = serde_json::from_str::<OAuthProtocolConfig>(r#"{"par":{"required_for":["openid"]}}"#)
        .expect_err("the removed setting is rejected");
    assert!(
        err.to_string().contains("required_for"),
        "the error names the removed key: {err}"
    );
}

#[test]
fn the_legacy_string_passkey_attestation_setting_is_rejected() {
    // Attestation is now a typed required-packed policy, never an unchecked
    // browser conveyance preference (including the old "enterprise" value).
    assert!(
        serde_json::from_str::<AuthenticationConfig>(
            r#"{"passkeys":{"enabled":true,"attestation":"enterprise"}}"#,
        )
        .is_err()
    );
    let defaults: PasskeyConfig = serde_json::from_str("{}").unwrap();
    assert!(defaults.attestation.is_none());
    assert!(PasskeyConfig::default().attestation.is_none());
}

#[test]
fn passkey_preference_defaults_to_false_and_requires_enabled_passkeys() {
    let default: PasskeyConfig = serde_json::from_str("{}").unwrap();
    assert!(!default.preferred);
    assert!(!PasskeyConfig::default().preferred);
    let preferred: AuthenticationConfig =
        serde_json::from_str(r#"{"passkeys":{"enabled":true,"preferred":true}}"#).unwrap();
    assert!(preferred.passkeys.preferred);
    let mut config = minimal_config();
    config.realms[0].authentication = preferred;
    config.validate().unwrap();
    config.realms[0].authentication.passkeys.enabled = false;
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("passkeys.preferred"));
    config.realms[0].authentication.passkeys.preferred = false;
    config.validate().unwrap();
}

#[test]
fn the_totp_attempt_policy_defaults_are_conservative() {
    let config = TotpConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.max_failed_attempts, 5);
    assert_eq!(config.failed_attempt_window_seconds, 300);
}

#[test]
fn a_realm_totp_attempt_policy_outside_its_bounds_is_rejected() {
    // A realm that admits no TOTP proof at all would refuse every proof, so
    // both numbers must stay positive; any positive deployment policy loads.
    for (attempts, window) in [(0, 300), (5, 0)] {
        let mut config = minimal_config();
        config.realms[0].authentication.mfa.totp.enabled = true;
        config.realms[0].authentication.mfa.totp.max_failed_attempts = attempts;
        config.realms[0]
            .authentication
            .mfa
            .totp
            .failed_attempt_window_seconds = window;
        let err = config
            .validate()
            .expect_err("an out-of-bounds TOTP policy is rejected");
        let message = err.message();
        assert!(
            message.contains("mfa.totp"),
            "the error names the key: {message}"
        );
    }

    for (attempts, window) in [(1, 300), (5, 1), (101, 300), (5, 86_401)] {
        let mut config = minimal_config();
        config.realms[0].authentication.mfa.totp.enabled = true;
        config.realms[0].authentication.mfa.totp.max_failed_attempts = attempts;
        config.realms[0]
            .authentication
            .mfa
            .totp
            .failed_attempt_window_seconds = window;
        config.validate().expect("a positive TOTP policy loads");
    }

    let mut config = minimal_config();
    config.realms[0].authentication.mfa.totp.enabled = true;
    config.realms[0].authentication.mfa.totp.max_failed_attempts = 5;
    config.realms[0]
        .authentication
        .mfa
        .totp
        .failed_attempt_window_seconds = 300;
    config.validate().expect("a bounded TOTP policy loads");
}

#[test]
fn the_totp_switch_is_read() {
    let enabled: AuthenticationConfig =
        serde_json::from_str(r#"{"mfa":{"totp":{"enabled":true}}}"#).expect("the switch parses");
    assert!(enabled.mfa.totp.enabled);
    assert_eq!(enabled.mfa.totp.max_failed_attempts, 5);
    assert_eq!(enabled.mfa.totp.failed_attempt_window_seconds, 300);
    let disabled: AuthenticationConfig =
        serde_json::from_str(r#"{"mfa":{"totp":{"enabled":false}}}"#).expect("the switch parses");
    assert!(!disabled.mfa.totp.enabled);
}

#[test]
fn the_obsolete_password_pepper_reference_is_rejected() {
    // The obsolete unversioned reference is still unsupported.
    let err = serde_json::from_str::<PasswordConfig>(
        r#"{"pepper_ref":"secret://qid/retail/password-pepper"}"#,
    )
    .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("pepper_ref"),
        "the error names the removed key: {err}"
    );
}

#[test]
fn a_realm_password_hash_the_product_cannot_create_is_rejected() {
    // `hash` names the algorithm the product creates credentials with,
    // and the product creates Argon2id only. Any other value names a
    // capability the product does not have, so it is a configuration
    // error naming the key.
    let mut config = minimal_config();
    config.realms[0].authentication.password.hash = "bcrypt".to_string();
    let err = config
        .validate()
        .expect_err("the hash algorithm is rejected");
    let message = err.message();
    assert!(
        message.contains("hash"),
        "the error names the key: {message}"
    );
    assert!(
        message.contains("argon2id"),
        "the error names the accepted algorithm: {message}"
    );
}

#[test]
fn a_realm_password_lockout_limit_of_zero_is_rejected() {
    // A realm that locks the account after zero failed attempts would
    // lock every account on the first login, so the limit must be a
    // usable number.
    let mut config = minimal_config();
    config.realms[0].authentication.password.max_failed_attempts = 0;
    let err = config
        .validate()
        .expect_err("a zero failed-attempt limit is rejected");
    let message = err.message();
    assert!(
        message.contains("max_failed_attempts"),
        "the error names the key: {message}"
    );

    let mut config = minimal_config();
    config.realms[0]
        .authentication
        .password
        .lockout_duration_seconds = 0;
    let err = config
        .validate()
        .expect_err("a zero lockout duration is rejected");
    assert!(
        err.message().contains("lockout_duration_seconds"),
        "the error names the key: {}",
        err.message()
    );
}

#[test]
fn a_realm_password_budget_of_zero_is_rejected() {
    // A realm that accepts no failed login at all would refuse every
    // password login, so the budget must be a usable number.
    let mut config = minimal_config();
    config.realms[0]
        .authentication
        .password
        .max_failed_attempts_per_realm = 0;
    let err = config
        .validate()
        .expect_err("a zero realm failure budget is rejected");
    assert!(
        err.message().contains("max_failed_attempts_per_realm"),
        "the error names the key: {}",
        err.message()
    );
}

#[test]
fn a_realm_password_argon2id_cost_the_product_cannot_use_is_rejected() {
    // The cost is the calibration the product hashes with, so a cost the
    // Argon2id parameters cannot express must fail at load time rather
    // than at the first password the realm creates.
    let mut config = minimal_config();
    config.realms[0].authentication.password.argon2id.time_cost = 0;
    let err = config.validate().expect_err("a zero time cost is rejected");
    assert!(
        err.message().contains("time_cost"),
        "the error names the key: {}",
        err.message()
    );

    let mut config = minimal_config();
    config.realms[0]
        .authentication
        .password
        .argon2id
        .parallelism = 0;
    let err = config
        .validate()
        .expect_err("a zero parallelism is rejected");
    assert!(
        err.message().contains("parallelism"),
        "the error names the key: {}",
        err.message()
    );

    let mut config = minimal_config();
    config.realms[0].authentication.password.argon2id.memory_kib = 8;
    config.realms[0]
        .authentication
        .password
        .argon2id
        .parallelism = 2;
    let err = config
        .validate()
        .expect_err("a memory cost below 8 KiB per lane is rejected");
    assert!(
        err.message().contains("memory_kib"),
        "the error names the key: {}",
        err.message()
    );
}

#[test]
fn realm_password_pepper_sources_are_explicit_and_validated() {
    let config: PasswordConfig = Figment::new()
        .merge(Yaml::string(
            r#"
pepper:
  active: key2
  keys:
    key1: { env: QID_TEST_PASSWORD_KEY_ONE }
    key2: { file: ./test-pepper.key }
"#,
        ))
        .extract()
        .unwrap();
    config.validate("test").unwrap();
    for value in [
        serde_json::json!({"active":"unknown", "keys":{"key1":{"env":"TEST"}}}),
        serde_json::json!({"active":"123456789", "keys":{"123456789":{"env":"TEST"}}}),
        serde_json::json!({"active":"key1", "keys":{"key1":{"env":""}}}),
        serde_json::json!({"active":"key1", "keys":{"key1":{"file":""}}}),
    ] {
        let invalid: PasswordConfig =
            serde_json::from_value(serde_json::json!({"pepper":value})).unwrap();
        assert!(invalid.validate("test").is_err());
    }
    for source in [
        serde_json::json!("inline secret"),
        serde_json::json!({"env":"TEST", "file":"test"}),
        serde_json::json!({"value":"secret"}),
    ] {
        assert!(
            serde_json::from_value::<PasswordConfig>(
                serde_json::json!({"pepper":{"active":"key1", "keys":{"key1":source}}})
            )
            .is_err()
        );
    }
}

#[test]
fn email_verification_policy_defaults_and_bounds() {
    let mut config = minimal_config();
    let policy = &config.realms[0].authentication.email_verification;
    assert_eq!(
        (
            policy.ttl_seconds,
            policy.max_attempts,
            policy.max_issuances_per_window,
            policy.issuance_window_seconds
        ),
        (600, 5, 5, 3600)
    );
    for (ttl, attempts, issuances, window) in [
        (1, 1, 1, 1),
        (3600, 10, 100, 86400),
        (3601, 5, 5, 3600),
        (600, 5, 101, 3600),
        (600, 5, 5, 86401),
    ] {
        config.realms[0].authentication.email_verification = EmailVerificationConfig {
            ttl_seconds: ttl,
            max_attempts: attempts,
            max_issuances_per_window: issuances,
            issuance_window_seconds: window,
        };
        config.validate().unwrap();
    }
    for (ttl, attempts, issuances, window) in [
        (0, 5, 5, 3600),
        (600, 0, 5, 3600),
        (600, 5, 0, 3600),
        (600, 5, 5, 0),
    ] {
        config.realms[0].authentication.email_verification = EmailVerificationConfig {
            ttl_seconds: ttl,
            max_attempts: attempts,
            max_issuances_per_window: issuances,
            issuance_window_seconds: window,
        };
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("email_verification")
        );
    }
    assert!(
        serde_json::from_value::<EmailVerificationConfig>(serde_json::json!({"unexpected":1}))
            .is_err()
    );
    let parsed: AuthenticationConfig = serde_json::from_value(serde_json::json!({
        "email_verification":{"ttl_seconds":120,"max_attempts":2}
    }))
    .unwrap();
    assert_eq!(
        (
            parsed.email_verification.ttl_seconds,
            parsed.email_verification.max_attempts,
            parsed.email_verification.max_issuances_per_window,
            parsed.email_verification.issuance_window_seconds
        ),
        (120, 2, 5, 3600)
    );
    for (json, issuances, window) in [
        (serde_json::json!({"max_issuances_per_window": 2}), 2, 3600),
        (serde_json::json!({"issuance_window_seconds": 60}), 5, 60),
    ] {
        let policy: EmailVerificationConfig = serde_json::from_value(json).unwrap();
        assert_eq!((policy.ttl_seconds, policy.max_attempts), (600, 5));
        assert_eq!(
            (
                policy.max_issuances_per_window,
                policy.issuance_window_seconds
            ),
            (issuances, window)
        );
        policy.validate().unwrap();
    }
}

#[test]
fn password_reset_policy_and_notification_capacity_defaults_and_bounds() {
    let mut config = minimal_config();
    assert_eq!(
        config.realms[0].authentication.password_reset,
        PasswordResetConfig::default()
    );
    let notification: ServerNotificationConfig = serde_json::from_value(serde_json::json!({
        "provider":"https://delivery.example.com"
    }))
    .unwrap();
    assert_eq!(notification.max_concurrent_deliveries, 16);
    config.server.notification = Some(notification);
    for (ttl, max, window, valid) in [
        (900, 5, 3600, true),
        (1, 1, 1, true),
        (1800, u32::MAX, 86400, true),
        (1801, 5, 3600, true),
        (900, 5, 86401, true),
        (0, 5, 3600, false),
        (900, 0, 3600, false),
        (900, 5, 0, false),
    ] {
        config.realms[0].authentication.password_reset = PasswordResetConfig {
            ttl_seconds: ttl,
            max_issuances_per_window: max,
            issuance_window_seconds: window,
        };
        assert_eq!(config.validate().is_ok(), valid, "{ttl}/{max}/{window}");
    }
    config.realms[0].authentication.password_reset = PasswordResetConfig::default();
    for (limit, valid) in [
        (0, false),
        (1, true),
        (16, true),
        (1024, true),
        (1025, true),
        (usize::MAX, true),
    ] {
        config
            .server
            .notification
            .as_mut()
            .unwrap()
            .max_concurrent_deliveries = limit;
        assert_eq!(config.validate().is_ok(), valid, "{limit}");
    }
    assert!(
        serde_json::from_value::<PasswordResetConfig>(serde_json::json!({"unknown":1})).is_err()
    );
}

#[test]
fn email_magic_link_defaults_validation_and_runtime_policy() {
    let mut config = minimal_config();
    let policy = &config.realms[0].authentication.email_magic_link;
    assert!(!policy.enabled);
    assert_eq!(
        (
            policy.ttl_seconds,
            policy.max_attempts,
            policy.max_issuances_per_window,
            policy.issuance_window_seconds
        ),
        (600, 5, 5, 3600)
    );
    config.realms[0].authentication.email_magic_link.enabled = true;
    assert!(config.validate().is_err());
    config.server.notification = Some(ServerNotificationConfig {
        provider: "https://delivery.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 1,
    });
    config.validate().unwrap();
    let mut collision = config.clone();
    let mut other = collision.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://id.example.com/realms/other".into();
    other.sessions.browser.cookie_name = EMAIL_MAGIC_LINK_BINDING_COOKIE_NAME.into();
    collision.realms.push(other);
    assert!(collision.validate().is_err());
    let plan = crate::plan::RuntimePlan::from_config(&config).unwrap();
    assert!(plan.realms[0].email_magic_link.enabled);
    for id in [".", ".."] {
        let mut bad = config.clone();
        bad.realms[0].id = id.into();
        assert!(bad.validate().is_err());
    }
    for base in [
        "http://id.example.com",
        "https://user@id.example.com",
        "https://id.example.com/?query",
        "https://id.example.com/#fragment",
    ] {
        let mut bad = config.clone();
        bad.server.public_base_url = base.into();
        assert!(bad.validate().is_err(), "{base}");
    }
    for (ttl, attempts, issuances, window) in [
        (3601, 5, 5, 3600),
        (600, 21, 5, 3600),
        (600, 5, 101, 3600),
        (600, 5, 5, 86401),
    ] {
        let policy = EmailMagicLinkConfig {
            enabled: false,
            ttl_seconds: ttl,
            max_attempts: attempts,
            max_issuances_per_window: issuances,
            issuance_window_seconds: window,
        };
        assert!(policy.validate().is_ok());
    }
    for (ttl, attempts, issuances, window) in [
        (0, 5, 5, 3600),
        (600, 0, 5, 3600),
        (600, 5, 0, 3600),
        (600, 5, 5, 0),
    ] {
        let policy = EmailMagicLinkConfig {
            enabled: false,
            ttl_seconds: ttl,
            max_attempts: attempts,
            max_issuances_per_window: issuances,
            issuance_window_seconds: window,
        };
        assert!(policy.validate().is_err());
    }
    for path in [
        "/verify",
        "//:realm/verify",
        "/:realm/../verify",
        "/:realm/verify?redirect=x",
        "/:realm/:realm",
        "/:realm/:other",
        "/:realm/%2fverify",
        "/:realm/*tail",
    ] {
        let mut bad = config.clone();
        bad.server.paths.auth_email_magic_link_verify = path.into();
        assert!(bad.validate().is_err(), "{path}");
    }
    let paths: ServerPaths = serde_json::from_value(serde_json::json!({
        "auth_email_magic_link_send": "/mail/:realm/send", "auth_email_magic_link_verify": "/mail/:realm/verify"
    })).unwrap();
    config.server.paths = paths;
    config.validate().unwrap();
    let auth: AuthenticationConfig =
        serde_json::from_value(serde_json::json!({"email_magic_link": {"enabled": true}})).unwrap();
    assert_eq!(auth.email_magic_link.ttl_seconds, 600);
    assert!(
        serde_json::from_value::<AuthenticationConfig>(
            serde_json::json!({"email_magic_link": {"redirect_url": "https://evil.example"}})
        )
        .is_err()
    );
}

#[test]
fn password_screening_is_opt_in_and_validates_sources_and_bounds() {
    assert!(PasswordConfig::default().screening.is_none());
    let parse = |screening| {
        serde_json::from_value::<PasswordConfig>(serde_json::json!({"screening":screening}))
    };
    let valid = serde_json::json!({"sha256_hex":["aB".repeat(32)]});
    let config = parse(valid.clone()).unwrap();
    config.validate("test").unwrap();
    let screening = config.screening.unwrap();
    assert_eq!(screening.on_unavailable, ScreeningUnavailable::Deny);
    assert_eq!(screening.timeout_ms, 3000);
    assert_eq!(screening.max_retries, 0);
    assert_eq!(screening.retry_delay_ms, 250);
    assert_eq!(screening.max_response_bytes, 1024 * 1024);
    for invalid in [
        serde_json::json!({}),
        serde_json::json!({"sha256_hex":["a".repeat(63)]}),
        serde_json::json!({"sha256_hex":["g".repeat(64)]}),
        serde_json::json!({"sha256_hex":["é".repeat(32)]}),
        serde_json::json!({"range_url":"http://range.example/range"}),
        serde_json::json!({"range_url":"https://user@range.example/range"}),
        serde_json::json!({"range_url":"https://range.example/range?q=1"}),
        serde_json::json!({"range_url":"https://range.example/range#fragment"}),
        serde_json::json!({"range_url":"https:///"}),
        serde_json::json!({"range_url":"not a URL"}),
        serde_json::json!({"sha256_hex":["a".repeat(64)],"timeout_ms":0}),
        serde_json::json!({"sha256_hex":["a".repeat(64)],"max_response_bytes":0}),
    ] {
        assert!(parse(invalid).unwrap().validate("test").is_err());
    }
    assert!(
        parse(serde_json::json!({"sha256_hex":["a".repeat(64)],"on_unavailable":"ignore"}))
            .is_err()
    );
    let config = parse(
        serde_json::json!({"range_url":"https://range.example/range/", "on_unavailable":"allow",
            "max_retries":2, "retry_delay_ms":0}),
    )
    .unwrap();
    config.validate("test").unwrap();
    let screening = config.screening.unwrap();
    assert_eq!(screening.on_unavailable, ScreeningUnavailable::Allow);
    assert_eq!(screening.max_retries, 2);
    assert_eq!(screening.retry_delay_ms, 0);
}

#[test]
fn sms_recovery_defaults_validation_and_redaction() {
    let mut config = minimal_config();
    let policy = &config.realms[0].authentication.mfa.sms_recovery;
    assert!(!policy.enabled && policy.destinations.is_empty());
    assert_eq!(
        (
            policy.ttl_seconds,
            policy.max_attempts,
            policy.max_issuances_per_window,
            policy.issuance_window_seconds
        ),
        (300, 5, 5, 3600)
    );
    config.realms[0].authentication.mfa.sms_recovery.enabled = true;
    assert!(config.validate().is_err());
    config.server.notification = Some(ServerNotificationConfig {
        provider: "https://notify.example.com".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 1,
    });
    config.realms[0]
        .authentication
        .mfa
        .sms_recovery
        .destinations
        .insert("account".into(), "+12025550123".into());
    config.validate().unwrap();
    let plan = crate::plan::RuntimePlan::from_config(&config).unwrap();
    assert!(plan.realms[0].mfa.sms_recovery.enabled);
    assert!(
        !format!("{:?}", config.realms[0].authentication.mfa.sms_recovery).contains("+12025550123")
    );
    for base in [
        "http://id.example.com",
        "https://u:p@id.example.com",
        "https://id.example.com/?query",
        "https://id.example.com/#fragment",
    ] {
        let mut bad = config.clone();
        bad.server.public_base_url = base.into();
        assert!(bad.validate().is_err());
    }
    // Any positive deployment policy loads, including windows above the
    // previously documented ceiling.
    for window in [86401, u64::MAX] {
        let mut wide = config.clone();
        wide.realms[0]
            .authentication
            .mfa
            .sms_recovery
            .issuance_window_seconds = window;
        assert!(wide.validate().is_ok());
    }
    for case in [
        "ttl",
        "attempts",
        "issuances",
        "window",
        "destination",
        "cookie",
    ] {
        let mut bad = config.clone();
        let p = &mut bad.realms[0].authentication.mfa.sms_recovery;
        match case {
            "ttl" => p.ttl_seconds = 0,
            "attempts" => p.max_attempts = 0,
            "issuances" => p.max_issuances_per_window = 0,
            "window" => p.issuance_window_seconds = 0,
            "destination" => {
                p.destinations
                    .insert("account".into(), "request supplied phone".into());
            }
            _ => {
                bad.realms[0].sessions.browser.cookie_name = SMS_RECOVERY_BINDING_COOKIE_NAME.into()
            }
        }
        assert!(bad.validate().is_err());
    }
    let mfa: MfaConfig =
        serde_json::from_value(serde_json::json!({"sms_recovery":{"enabled":true}})).unwrap();
    assert!(mfa.sms_recovery.enabled);
    assert!(
        serde_json::from_value::<MfaConfig>(
            serde_json::json!({"sms_recovery":{"phone":"untrusted"}})
        )
        .is_err()
    );
}

#[test]
fn browser_session_timeouts_must_be_positive() {
    let mut config = minimal_config();
    config.validate().expect("defaults are valid");
    config.realms[0].sessions.browser.idle_timeout_minutes = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("sessions.browser.idle_timeout_minutes"),
        "{}",
        err.message()
    );
    let mut config = minimal_config();
    config.realms[0].sessions.browser.absolute_timeout_hours = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("sessions.browser")
            && err.message().contains("absolute_timeout_hours"),
        "{}",
        err.message()
    );
}
