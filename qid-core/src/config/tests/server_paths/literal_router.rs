use super::*;

#[test]
fn server_paths_literal_router_metacharacters_rejected() {
    // Every contractually-literal `server.paths` field is mounted as-is with
    // `.route(&paths.<name>, ..)` and treated as a fixed string by its
    // handler (or by CSRF/URL-building use); a `:` or `*` would silently
    // become Axum param/wildcard syntax. Each literal field must reject both.
    fn set_literal_path(paths: &mut ServerPaths, name: &str, value: String) {
        match name {
            "health" => paths.health = value,
            "ready" => paths.ready = value,
            "jwks" => paths.jwks = value,
            "well_known_openid_configuration" => paths.well_known_openid_configuration = value,
            "well_known_oauth_authorization_server" => {
                paths.well_known_oauth_authorization_server = value
            }
            "well_known_oauth_protected_resource" => {
                paths.well_known_oauth_protected_resource = value
            }
            "authorize" => paths.authorize = value,
            "par" => paths.par = value,
            "device_authorization" => paths.device_authorization = value,
            "device_verification" => paths.device_verification = value,
            "backchannel_authentication" => paths.backchannel_authentication = value,
            "dynamic_client_registration" => paths.dynamic_client_registration = value,
            "userinfo" => paths.userinfo = value,
            "token" => paths.token = value,
            "introspect" => paths.introspect = value,
            "revoke" => paths.revoke = value,
            "pep_decision" => paths.pep_decision = value,
            "authzen_evaluation" => paths.authzen_evaluation = value,
            "authzen_evaluations" => paths.authzen_evaluations = value,
            "authzen_search_subject" => paths.authzen_search_subject = value,
            "authzen_search_resource" => paths.authzen_search_resource = value,
            "authzen_search_action" => paths.authzen_search_action = value,
            "logout" => paths.logout = value,
            "backchannel_logout" => paths.backchannel_logout = value,
            other => panic!("unknown literal path field: {other}"),
        }
    }
    let names = [
        "health",
        "ready",
        "jwks",
        "well_known_openid_configuration",
        "well_known_oauth_authorization_server",
        "well_known_oauth_protected_resource",
        "authorize",
        "par",
        "device_authorization",
        "device_verification",
        "backchannel_authentication",
        "dynamic_client_registration",
        "userinfo",
        "token",
        "introspect",
        "revoke",
        "pep_decision",
        "authzen_evaluation",
        "authzen_evaluations",
        "authzen_search_subject",
        "authzen_search_resource",
        "authzen_search_action",
        "logout",
        "backchannel_logout",
    ];
    for name in names {
        for value in [
            format!("/custom/{name}/:param"),
            format!("/custom/{name}/*"),
        ] {
            let mut config = minimal_config();
            set_literal_path(&mut config.server.paths, name, value.clone());
            let err = config
                .validate()
                .expect_err("metacharacter literal path must fail");
            assert!(err.message().contains(name), "{name} {value}: {err}");
            assert!(err.message().contains(&value), "{name} {value}: {err}");
        }
    }
}

#[test]
fn server_paths_intentional_pattern_params_remain_valid() {
    // Intentional-pattern fields capture Axum `:param` segments their
    // handlers extract (`Path(realm)`, `Path(client_id)`), so `:param`
    // values must keep validating here; only the literal fields above
    // reject router metacharacters.
    let mut config = minimal_config();
    config.server.paths.assertion = "/custom/:realm/assertion".to_string();
    config.server.paths.auth_password = "/custom/:realm/login".to_string();
    config.server.paths.auth_session_refresh = "/custom/:realm/refresh".to_string();
    config.server.paths.auth_session_revoke = "/custom/:realm/revoke".to_string();
    config.server.paths.auth_webauthn_start = "/custom/:realm/webauthn/start".to_string();
    config.server.paths.auth_webauthn_finish = "/custom/:realm/webauthn/finish".to_string();
    config.server.paths.auth_webauthn_auth_start = "/custom/:realm/webauthn/auth/start".to_string();
    config.server.paths.auth_webauthn_auth_finish =
        "/custom/:realm/webauthn/auth/finish".to_string();
    config.server.paths.auth_webauthn_discoverable_start =
        "/custom/:realm/webauthn/discoverable/start".to_string();
    config.server.paths.auth_webauthn_discoverable_finish =
        "/custom/:realm/webauthn/discoverable/finish".to_string();
    config.server.paths.dynamic_client_registration_management =
        "/custom/register/:client_id".to_string();
    config.server.paths.capport_details = "/custom/:realm/details".to_string();
    config.server.paths.auth_email_magic_link_send = "/mail/:realm/send".to_string();
    config.server.paths.auth_email_magic_link_verify = "/mail/:realm/confirm".to_string();
    config
        .validate()
        .expect("intentional :param values must validate");
}
