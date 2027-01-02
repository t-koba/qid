use super::*;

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
    config.realms[0].sessions.browser.cookie_name = "__Host-qid_session+v1.0~prod".to_string();
    config.realms[0].sessions.browser.same_site = "None".to_string();
    config
        .validate()
        .expect("a host-prefixed token cookie name and a supported SameSite value are valid");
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
fn browser_session_cookie_name_must_be_host_prefixed_and_a_single_token() {
    for name in [
        "qid",
        "__host-qid",
        "qid; Domain=evil.test",
        "qid=other",
        "qid with space",
        "",
    ] {
        let mut config = minimal_config();
        config.realms[0].sessions.browser.cookie_name = name.to_string();
        let err = config
            .validate()
            .expect_err("an unprefixed or non-token cookie name is rejected");
        assert!(
            err.message().contains("cookie_name") && err.message().contains("corp"),
            "the error names the key and the realm: {err}"
        );
    }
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
