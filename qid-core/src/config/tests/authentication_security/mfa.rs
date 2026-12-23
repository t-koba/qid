use super::*;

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
