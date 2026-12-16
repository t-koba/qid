use super::super::*;
use super::minimal_config;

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
    assert_eq!(p.frontchannel_logout, "/oidc/logout/frontchannel");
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

#[test]
fn server_paths_well_known_authzen_trimmed_collision_rejected() {
    // pep_decision_routes registers the trimmed well-known authzen
    // configuration plus the identifier path as exact GET routes, so a
    // trimmed collision with another exact path would panic at router
    // construction.
    let mut config = minimal_config();
    config.server.paths.jwks = "/custom".to_string();
    config.server.paths.well_known_authzen_configuration = "/custom/".to_string();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("collision"), "{err}");
    assert!(
        err.message().contains("well_known_authzen_configuration"),
        "{err}"
    );
    assert!(err.message().contains("jwks"), "{err}");

    // Reversed pairing trims the other way: the slash form collides too.
    let mut config = minimal_config();
    config.server.paths.jwks = "/custom/".to_string();
    config.server.paths.well_known_authzen_configuration = "/custom".to_string();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("collision"), "{err}");
    assert!(
        err.message().contains("well_known_authzen_configuration"),
        "{err}"
    );
    assert!(err.message().contains("jwks"), "{err}");
}

#[test]
fn server_paths_well_known_authzen_computed_discovery_collision_rejected() {
    // pep_decision_routes mounts B + identifier_path(public_base_url) as the
    // discovery GET route (plus the slash form). With a non-root identifier
    // the mounted route moves off the bare base, so a collision there is
    // invisible to the trimmed-base check and must be rejected here.
    let mut config = minimal_config();
    config.server.public_base_url = "https://example.com/tenant".to_string();
    let discovery = config
        .server
        .paths
        .authzen_discovery_route(&config.server.public_base_url);
    assert_eq!(
        discovery, "/.well-known/authzen-configuration/tenant",
        "shared derivation must match the router"
    );
    config.server.paths.authzen_evaluation = discovery.clone();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("collision"), "{err}");
    assert!(
        err.message().contains("well_known_authzen_configuration"),
        "{err}"
    );
    assert!(err.message().contains("authzen_evaluation"), "{err}");
    assert!(err.message().contains(&discovery), "{err}");
}

#[test]
fn server_paths_well_known_authzen_computed_discovery_slash_collision_rejected() {
    // The trailing-slash form of the computed discovery route is mounted too,
    // so an exact match against it must fail validation the same way the
    // bare-base slash form does.
    let mut config = minimal_config();
    config.server.public_base_url = "https://example.com/tenant".to_string();
    let discovery = config
        .server
        .paths
        .authzen_discovery_route(&config.server.public_base_url);
    config.server.paths.authzen_evaluation = format!("{discovery}/");
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("collision"), "{err}");
    assert!(
        err.message().contains("well_known_authzen_configuration"),
        "{err}"
    );
    assert!(err.message().contains("authzen_evaluation"), "{err}");
}

#[test]
fn server_paths_well_known_authzen_computed_discovery_no_collision_passes() {
    // A non-root identifier with no overlapping path validates fine, and the
    // shared helper keeps root identifiers on the bare base.
    let mut config = minimal_config();
    config.server.public_base_url = "https://example.com/tenant".to_string();
    config
        .validate()
        .expect("non-root identifier without collisions validates");
    let root = minimal_config();
    assert_eq!(
        root.server
            .paths
            .authzen_discovery_route(&root.server.public_base_url),
        "/.well-known/authzen-configuration",
        "root identifier stays on the trimmed base"
    );
    assert_eq!(
        authzen_identifier_path("https://example.com/tenant"),
        "/tenant"
    );
    assert_eq!(authzen_identifier_path("https://example.com/"), "");
    assert_eq!(authzen_identifier_path("https://example.com"), "");
}

#[test]
fn server_paths_authzen_identifier_metacharacters_rejected() {
    // Axum 0.7 treats `:` and `*` in the route pattern as parameter/wildcard
    // syntax, so an identifier path containing either anywhere must fail
    // validation before any router construction.
    for url in [
        "https://example.com/tenant/:id",
        "https://example.com/tenant/*",
        "https://example.com/tenant/a:b",
        "https://example.com/tenant/ab*cd",
    ] {
        let mut config = minimal_config();
        config.server.public_base_url = url.to_string();
        let err = config
            .validate()
            .expect_err("metacharacter identifier must fail");
        assert!(
            err.message().contains("server.public_base_url"),
            "{url}: {err}"
        );
        let identifier = authzen_identifier_path(url);
        assert!(
            !identifier.is_empty(),
            "{url}: expected non-root identifier"
        );
        assert!(err.message().contains(&identifier), "{url}: {err}");
    }
}

#[test]
fn server_paths_authzen_identifier_plain_and_root_pass() {
    // Plain non-root identifiers and root identifiers contain no router
    // metacharacters and must keep validating.
    for url in [
        "https://example.com/tenant",
        "https://example.com",
        "https://example.com/",
    ] {
        let mut config = minimal_config();
        config.server.public_base_url = url.to_string();
        config
            .validate()
            .unwrap_or_else(|e| panic!("{url} must validate: {e}"));
    }
}

#[test]
fn server_paths_well_known_authzen_configuration_metacharacters_rejected() {
    // The discovery base is literal by contract: it is concatenated with the
    // identifier path and mounted by `pep_decision_routes`. A `:` or `*`
    // anywhere in the trimmed base would silently become Axum param/wildcard
    // syntax, so validation must reject it before any router construction.
    for well_known in [
        "/.well-known/authzen-configuration/:id",
        "/.well-known/authzen-configuration/*",
        "/.well-known/auth:zen-configuration",
        "/.well-known/authzen-config*uration",
        "/.well-known/authzen-configuration/:realm",
    ] {
        let mut config = minimal_config();
        config.server.paths.well_known_authzen_configuration = well_known.to_string();
        let err = config
            .validate()
            .expect_err("metacharacter discovery base must fail");
        assert!(
            err.message().contains("well_known_authzen_configuration"),
            "{well_known}: {err}"
        );
        assert!(
            err.message().contains(well_known.trim_end_matches('/')),
            "{well_known}: {err}"
        );
    }
}

#[test]
fn server_paths_well_known_authzen_configuration_plain_passes() {
    // The default base contains no router metacharacters and must keep
    // validating, with and without a trailing slash.
    for well_known in [
        "/.well-known/authzen-configuration",
        "/.well-known/authzen-configuration/",
    ] {
        let mut config = minimal_config();
        config.server.paths.well_known_authzen_configuration = well_known.to_string();
        config
            .validate()
            .unwrap_or_else(|e| panic!("{well_known} must validate: {e}"));
    }
}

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
            "frontchannel_logout" => paths.frontchannel_logout = value,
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
        "frontchannel_logout",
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

#[test]
fn server_paths_well_known_authzen_empty_trimmed_rejected() {
    for well_known in ["/", "//"] {
        let mut config = minimal_config();
        config.server.paths.well_known_authzen_configuration = well_known.to_string();
        let err = config.validate().expect_err("empty trimmed base must fail");
        assert!(
            err.message().contains("well_known_authzen_configuration"),
            "{err}"
        );
    }
}

#[test]
fn server_paths_authzen_search_custom_paths_are_honored() {
    let mut config = minimal_config();
    config.server.paths.authzen_search_subject = "/custom/search/subjects".to_string();
    config.server.paths.authzen_search_resource = "/custom/search/resources".to_string();
    config.server.paths.authzen_search_action = "/custom/search/actions".to_string();
    config.server.paths.authzen_search_max = 10;
    config.validate().expect("custom search paths validate");
    assert_eq!(
        config.server.paths.authzen_search_subject,
        "/custom/search/subjects"
    );
    assert_eq!(config.server.paths.authzen_search_max, 10);
}

#[test]
fn server_paths_authzen_search_duplicate_path_rejected() {
    for field in [
        "authzen_search_subject",
        "authzen_search_resource",
        "authzen_search_action",
    ] {
        let mut config = minimal_config();
        let health = config.server.paths.health.clone();
        match field {
            "authzen_search_subject" => config.server.paths.authzen_search_subject = health,
            "authzen_search_resource" => config.server.paths.authzen_search_resource = health,
            _ => config.server.paths.authzen_search_action = health,
        }
        let err = config.validate().unwrap_err();
        assert!(err.message().contains("duplicate"), "{field}: {err}");
    }
}

#[test]
fn server_paths_authzen_search_max_must_be_at_least_one() {
    let mut config = minimal_config();
    config.server.paths.authzen_search_max = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("authzen_search_max must be at least 1"),
        "{err}"
    );
}

#[test]
fn server_paths_authzen_search_scan_max_defaults_and_validates() {
    let parsed: ServerPaths = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(
        parsed.authzen_search_scan_max,
        DEFAULT_AUTHZEN_SEARCH_SCAN_MAX
    );
    let mut config = minimal_config();
    config.server.paths.authzen_search_scan_max = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("authzen_search_scan_max must be at least 1"),
        "{err}"
    );
}
