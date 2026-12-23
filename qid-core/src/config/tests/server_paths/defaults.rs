use super::*;

#[test]
fn server_paths_default_values() {
    let p = ServerPaths::default();
    assert_eq!(p.health, "/health");
    assert_eq!(p.ready, "/ready");
    assert_eq!(p.jwks, "/jwks");
    assert_eq!(
        p.well_known_openid_configuration,
        "/.well-known/openid-configuration"
    );
    assert_eq!(
        p.well_known_oauth_authorization_server,
        "/.well-known/oauth-authorization-server"
    );
    assert_eq!(
        p.well_known_oauth_protected_resource,
        "/.well-known/oauth-protected-resource"
    );
    assert_eq!(
        p.well_known_authzen_configuration,
        "/.well-known/authzen-configuration"
    );
    assert_eq!(p.authorize, "/oauth2/authorize");
    assert_eq!(p.par, "/oauth2/par");
    assert_eq!(p.device_authorization, "/oauth2/device_authorization");
    assert_eq!(p.device_verification, "/oauth2/device");
    assert_eq!(
        p.backchannel_authentication,
        "/oauth2/backchannel-authentication"
    );
    assert_eq!(p.dynamic_client_registration, "/oauth2/register");
    assert_eq!(
        p.dynamic_client_registration_management,
        "/oauth2/register/:client_id"
    );
    assert_eq!(p.userinfo, "/oidc/userinfo");
    assert_eq!(p.token, "/oauth2/token");
    assert_eq!(p.introspect, "/oauth2/introspect");
    assert_eq!(p.revoke, "/oauth2/revoke");
    assert_eq!(p.pep_decision, "/pep/decision/v1/evaluate");
    assert_eq!(p.authzen_evaluation, "/access/v1/evaluation");
    assert_eq!(p.authzen_evaluations, "/access/v1/evaluations");
    assert_eq!(p.authzen_evaluations_max, DEFAULT_AUTHZEN_EVALUATIONS_MAX);
    assert_eq!(DEFAULT_AUTHZEN_EVALUATIONS_MAX, 100);
    assert_eq!(p.authzen_search_subject, "/access/v1/search/subject");
    assert_eq!(p.authzen_search_resource, "/access/v1/search/resource");
    assert_eq!(p.authzen_search_action, "/access/v1/search/action");
    assert_eq!(p.authzen_search_max, DEFAULT_AUTHZEN_SEARCH_MAX);
    assert_eq!(DEFAULT_AUTHZEN_SEARCH_MAX, 100);
    assert_eq!(p.authzen_search_scan_max, DEFAULT_AUTHZEN_SEARCH_SCAN_MAX);
    assert_eq!(DEFAULT_AUTHZEN_SEARCH_SCAN_MAX, 1000);
    assert_eq!(p.assertion, "/pep/:realm/assertion");
    assert_eq!(p.auth_password, "/api/v1/:realm/auth/password");
    assert_eq!(
        p.auth_email_magic_link_send,
        "/api/v1/:realm/auth/email-magic-link/send"
    );
    assert_eq!(
        p.auth_email_magic_link_verify,
        "/api/v1/:realm/auth/email-magic-link/verify"
    );
    assert_eq!(
        p.auth_session_refresh,
        "/api/v1/:realm/auth/session/refresh"
    );
    assert_eq!(p.auth_session_revoke, "/api/v1/:realm/auth/session/revoke");
    assert_eq!(p.logout, "/oidc/logout");
    assert_eq!(p.backchannel_logout, "/oidc/logout/backchannel");
    assert_eq!(p.auth_webauthn_start, "/api/v1/:realm/auth/webauthn/start");
    assert_eq!(
        p.auth_webauthn_finish,
        "/api/v1/:realm/auth/webauthn/finish"
    );
    assert_eq!(
        p.auth_webauthn_auth_start,
        "/api/v1/:realm/auth/webauthn/auth/start"
    );
    assert_eq!(
        p.auth_webauthn_auth_finish,
        "/api/v1/:realm/auth/webauthn/auth/finish"
    );
}

#[test]
fn server_paths_capport_details_default_and_validation() {
    let paths = ServerPaths::default();
    assert_eq!(
        paths.capport_details,
        "/api/v1/:realm/captive-portal/api/v1/details"
    );

    let mut config = minimal_config();
    config.server.paths.capport_details = "/capport/custom/:realm/details".to_string();
    assert!(config.validate().is_ok());

    let mut config = minimal_config();
    config.server.paths.capport_details = "/capport/without-realm/details".to_string();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("capport_details"));

    let mut config = minimal_config();
    config.server.paths.capport_details = "/capport/foo:realm/details".to_string();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("capport_details"));

    let mut config = minimal_config();
    config.server.paths.capport_details = String::new();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("must not be empty"));

    let mut config = minimal_config();
    config.server.paths.capport_details = "no-leading-slash/:realm".to_string();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("must start with '/'"));

    let mut config = minimal_config();
    config.server.paths.capport_details = config.server.paths.health.clone();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("duplicate"));

    for reserved in [CAPPORT_BIND_PATH, CAPPORT_UNBIND_PATH, CAPPORT_LOOKUP_PATH] {
        let mut config = minimal_config();
        config.server.paths.capport_details = reserved.to_string();
        let err = config.validate().unwrap_err();
        assert!(err.message().contains("fixed CAPPORT control route"));
    }
}
