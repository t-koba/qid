use super::super::super::*;
use super::super::minimal_config;

#[test]
fn token_ttl_default_values() {
    let ttl = TokenTtlConfig::default();
    assert_eq!(ttl.access_token_ttl_seconds, 3600);
    assert_eq!(ttl.refresh_token_ttl_seconds, 86400);
    assert_eq!(ttl.id_token_ttl_seconds, 3600);
    assert_eq!(ttl.auth_code_ttl_seconds, 300);
    assert_eq!(ttl.par_request_ttl_seconds, 300);
    assert_eq!(ttl.device_code_ttl_seconds, 1800);
    assert_eq!(ttl.backchannel_authentication_ttl_seconds, 600);
    assert_eq!(ttl.access_token_format, TokenFormat::Jwt);
}

#[test]
fn token_ttl_defaults_validate() {
    TokenTtlConfig::default().validate("corp").unwrap();
    minimal_config().validate().unwrap();
}

#[test]
fn token_ttl_zero_rejected() {
    fn with_zero(field: &str) -> TokenTtlConfig {
        let mut ttl = TokenTtlConfig::default();
        match field {
            "access_token_ttl_seconds" => ttl.access_token_ttl_seconds = 0,
            "refresh_token_ttl_seconds" => ttl.refresh_token_ttl_seconds = 0,
            "id_token_ttl_seconds" => ttl.id_token_ttl_seconds = 0,
            "auth_code_ttl_seconds" => ttl.auth_code_ttl_seconds = 0,
            "par_request_ttl_seconds" => ttl.par_request_ttl_seconds = 0,
            "device_code_ttl_seconds" => ttl.device_code_ttl_seconds = 0,
            "backchannel_authentication_ttl_seconds" => {
                ttl.backchannel_authentication_ttl_seconds = 0
            }
            other => panic!("unknown token TTL field {other}"),
        }
        ttl
    }
    for field in [
        "access_token_ttl_seconds",
        "refresh_token_ttl_seconds",
        "id_token_ttl_seconds",
        "auth_code_ttl_seconds",
        "par_request_ttl_seconds",
        "device_code_ttl_seconds",
        "backchannel_authentication_ttl_seconds",
    ] {
        let err = with_zero(field)
            .validate("corp")
            .expect_err(&format!("{field} zero"));
        assert!(
            err.message().contains("protocols.oauth.tokens") && err.message().contains("positive"),
            "{field}: {err}"
        );
        let mut config = minimal_config();
        let tokens = &mut config.realms[0].protocols.oauth.tokens;
        match field {
            "access_token_ttl_seconds" => tokens.access_token_ttl_seconds = 0,
            "refresh_token_ttl_seconds" => tokens.refresh_token_ttl_seconds = 0,
            "id_token_ttl_seconds" => tokens.id_token_ttl_seconds = 0,
            "auth_code_ttl_seconds" => tokens.auth_code_ttl_seconds = 0,
            "par_request_ttl_seconds" => tokens.par_request_ttl_seconds = 0,
            "device_code_ttl_seconds" => tokens.device_code_ttl_seconds = 0,
            "backchannel_authentication_ttl_seconds" => {
                tokens.backchannel_authentication_ttl_seconds = 0
            }
            _ => unreachable!(),
        }
        let err = config.validate().unwrap_err();
        assert!(
            err.message().contains("protocols.oauth.tokens"),
            "{field}: {err}"
        );
    }
}

#[test]
fn token_ttl_expiry_representational_bound() {
    // Ten years in seconds stays representable, as does i64::MAX itself.
    for ttl_seconds in [315_360_000u64, i64::MAX as u64] {
        let ttl = TokenTtlConfig {
            access_token_ttl_seconds: ttl_seconds,
            refresh_token_ttl_seconds: ttl_seconds,
            id_token_ttl_seconds: ttl_seconds,
            auth_code_ttl_seconds: ttl_seconds,
            par_request_ttl_seconds: ttl_seconds,
            device_code_ttl_seconds: ttl_seconds,
            backchannel_authentication_ttl_seconds: ttl_seconds,
            ..TokenTtlConfig::default()
        };
        ttl.validate("corp")
            .unwrap_or_else(|err| panic!("token TTL {ttl_seconds} must validate: {err}"));
    }
    // Anything above i64::MAX is rejected, including the boundary neighbour.
    for ttl_seconds in [(i64::MAX as u64) + 1, u64::MAX] {
        for field in [
            "access_token_ttl_seconds",
            "refresh_token_ttl_seconds",
            "id_token_ttl_seconds",
            "auth_code_ttl_seconds",
            "par_request_ttl_seconds",
            "device_code_ttl_seconds",
            "backchannel_authentication_ttl_seconds",
        ] {
            let mut ttl = TokenTtlConfig::default();
            match field {
                "access_token_ttl_seconds" => ttl.access_token_ttl_seconds = ttl_seconds,
                "refresh_token_ttl_seconds" => ttl.refresh_token_ttl_seconds = ttl_seconds,
                "id_token_ttl_seconds" => ttl.id_token_ttl_seconds = ttl_seconds,
                "auth_code_ttl_seconds" => ttl.auth_code_ttl_seconds = ttl_seconds,
                "par_request_ttl_seconds" => ttl.par_request_ttl_seconds = ttl_seconds,
                "device_code_ttl_seconds" => ttl.device_code_ttl_seconds = ttl_seconds,
                "backchannel_authentication_ttl_seconds" => {
                    ttl.backchannel_authentication_ttl_seconds = ttl_seconds
                }
                _ => unreachable!(),
            }
            let err = ttl
                .validate("corp")
                .expect_err(&format!("{field} {ttl_seconds}"));
            assert!(
                err.message().contains(field) && err.message().contains("representable"),
                "{field} {ttl_seconds}: {err}"
            );
        }
    }
}

#[test]
fn auth_ttl_expiry_representational_bound() {
    // Time-independent bound: stored expiries are i64 epoch seconds and
    // issuance times are non-negative, so a TTL above i64::MAX can never
    // yield a representable expiry. The bound below is deterministic and
    // clock-independent.
    for ttl in [315_360_000u64, i64::MAX as u64] {
        assert!(
            EmailMagicLinkConfig {
                ttl_seconds: ttl,
                ..EmailMagicLinkConfig::default()
            }
            .validate()
            .is_ok(),
            "email_magic_link {ttl}"
        );
        assert!(
            PasswordResetConfig {
                ttl_seconds: ttl,
                ..PasswordResetConfig::default()
            }
            .validate()
            .is_ok(),
            "password_reset {ttl}"
        );
        assert!(
            EmailVerificationConfig {
                ttl_seconds: ttl,
                ..EmailVerificationConfig::default()
            }
            .validate()
            .is_ok(),
            "email_verification {ttl}"
        );
        assert!(
            PushConfig {
                ttl_seconds: ttl,
                ..PushConfig::default()
            }
            .validate()
            .is_ok(),
            "push {ttl}"
        );
        assert!(
            SmsRecoveryConfig {
                ttl_seconds: ttl,
                ..SmsRecoveryConfig::default()
            }
            .validate()
            .is_ok(),
            "sms_recovery {ttl}"
        );
    }
    // Anything above i64::MAX is rejected, including the boundary neighbour.
    for ttl in [(i64::MAX as u64) + 1, u64::MAX] {
        let err = EmailMagicLinkConfig {
            ttl_seconds: ttl,
            ..EmailMagicLinkConfig::default()
        }
        .validate()
        .expect_err(&format!("email_magic_link {ttl}"));
        assert!(err.to_string().contains("representable"), "{err}");
        let err = PasswordResetConfig {
            ttl_seconds: ttl,
            ..PasswordResetConfig::default()
        }
        .validate()
        .expect_err(&format!("password_reset {ttl}"));
        assert!(err.to_string().contains("representable"), "{err}");
        let err = EmailVerificationConfig {
            ttl_seconds: ttl,
            ..EmailVerificationConfig::default()
        }
        .validate()
        .expect_err(&format!("email_verification {ttl}"));
        assert!(err.to_string().contains("representable"), "{err}");
        let err = PushConfig {
            ttl_seconds: ttl,
            ..PushConfig::default()
        }
        .validate()
        .expect_err(&format!("push {ttl}"));
        assert!(err.to_string().contains("representable"), "{err}");
        let err = SmsRecoveryConfig {
            ttl_seconds: ttl,
            ..SmsRecoveryConfig::default()
        }
        .validate()
        .expect_err(&format!("sms_recovery {ttl}"));
        assert!(err.to_string().contains("representable"), "{err}");
    }
    // Zero stays rejected with the positive-only message, and defaults load.
    assert!(
        EmailMagicLinkConfig {
            ttl_seconds: 0,
            ..EmailMagicLinkConfig::default()
        }
        .validate()
        .expect_err("email_magic_link zero")
        .to_string()
        .contains("positive")
    );
    assert!(
        PasswordResetConfig {
            ttl_seconds: 0,
            ..PasswordResetConfig::default()
        }
        .validate()
        .expect_err("password_reset zero")
        .to_string()
        .contains("positive")
    );
    assert!(
        EmailVerificationConfig {
            ttl_seconds: 0,
            ..EmailVerificationConfig::default()
        }
        .validate()
        .expect_err("email_verification zero")
        .to_string()
        .contains("positive")
    );
    assert!(
        PushConfig {
            ttl_seconds: 0,
            ..PushConfig::default()
        }
        .validate()
        .expect_err("push zero")
        .to_string()
        .contains("positive")
    );
    assert!(
        SmsRecoveryConfig {
            ttl_seconds: 0,
            ..SmsRecoveryConfig::default()
        }
        .validate()
        .expect_err("sms_recovery zero")
        .to_string()
        .contains("positive")
    );
    assert!(EmailMagicLinkConfig::default().validate().is_ok());
    assert!(PasswordResetConfig::default().validate().is_ok());
    assert!(EmailVerificationConfig::default().validate().is_ok());
    assert!(PushConfig::default().validate().is_ok());
    assert!(SmsRecoveryConfig::default().validate().is_ok());
}

#[test]
fn vc_max_credential_lifetime_must_be_positive() {
    let mut config = minimal_config();
    config.validate().expect("defaults are valid");
    config.realms[0]
        .protocols
        .vc
        .max_credential_lifetime_seconds = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("max_credential_lifetime_seconds"),
        "{}",
        err.message()
    );
}
