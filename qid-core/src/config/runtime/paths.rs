//! Server URL path configuration.

use super::*;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerPaths {
    #[serde(default = "default_health_path")]
    pub health: String,
    #[serde(default = "default_ready_path")]
    pub ready: String,
    #[serde(default = "default_jwks_path")]
    pub jwks: String,
    #[serde(default = "default_well_known_openid_configuration")]
    pub well_known_openid_configuration: String,
    #[serde(default = "default_well_known_oauth_authorization_server")]
    pub well_known_oauth_authorization_server: String,
    #[serde(default = "default_well_known_oauth_protected_resource")]
    pub well_known_oauth_protected_resource: String,
    #[serde(default = "default_well_known_authzen_configuration")]
    pub well_known_authzen_configuration: String,
    #[serde(default = "default_authorize_path")]
    pub authorize: String,
    #[serde(default = "default_par_path")]
    pub par: String,
    #[serde(default = "default_device_authorization_path")]
    pub device_authorization: String,
    #[serde(default = "default_device_verification_path")]
    pub device_verification: String,
    #[serde(default = "default_backchannel_authentication_path")]
    pub backchannel_authentication: String,
    #[serde(default = "default_dynamic_client_registration_path")]
    pub dynamic_client_registration: String,
    #[serde(default = "default_dynamic_client_registration_management_path")]
    pub dynamic_client_registration_management: String,
    #[serde(default = "default_userinfo_path")]
    pub userinfo: String,
    #[serde(default = "default_token_path")]
    pub token: String,
    #[serde(default = "default_introspect_path")]
    pub introspect: String,
    #[serde(default = "default_revoke_path")]
    pub revoke: String,
    #[serde(default = "default_pep_decision_path")]
    pub pep_decision: String,
    #[serde(default = "default_authzen_evaluation_path")]
    pub authzen_evaluation: String,
    #[serde(default = "default_authzen_evaluations_path")]
    pub authzen_evaluations: String,
    #[serde(default = "default_authzen_evaluations_max")]
    pub authzen_evaluations_max: usize,
    #[serde(default = "default_authzen_search_subject_path")]
    pub authzen_search_subject: String,
    #[serde(default = "default_authzen_search_resource_path")]
    pub authzen_search_resource: String,
    #[serde(default = "default_authzen_search_action_path")]
    pub authzen_search_action: String,
    #[serde(default = "default_authzen_search_max")]
    pub authzen_search_max: usize,
    #[serde(default = "default_authzen_search_scan_max")]
    pub authzen_search_scan_max: usize,
    #[serde(default = "default_assertion_path")]
    pub assertion: String,
    #[serde(default = "default_auth_password_path")]
    pub auth_password: String,
    #[serde(default = "default_auth_email_magic_link_send_path")]
    pub auth_email_magic_link_send: String,
    #[serde(default = "default_auth_email_magic_link_verify_path")]
    pub auth_email_magic_link_verify: String,
    #[serde(default = "default_auth_session_refresh_path")]
    pub auth_session_refresh: String,
    #[serde(default = "default_auth_session_revoke_path")]
    pub auth_session_revoke: String,
    #[serde(default = "default_logout_path")]
    pub logout: String,
    #[serde(default = "default_backchannel_logout_path")]
    pub backchannel_logout: String,
    #[serde(default = "default_auth_webauthn_start_path")]
    pub auth_webauthn_start: String,
    #[serde(default = "default_auth_webauthn_finish_path")]
    pub auth_webauthn_finish: String,
    #[serde(default = "default_auth_webauthn_auth_start_path")]
    pub auth_webauthn_auth_start: String,
    #[serde(default = "default_auth_webauthn_auth_finish_path")]
    pub auth_webauthn_auth_finish: String,
    #[serde(default = "default_auth_webauthn_discoverable_start_path")]
    pub auth_webauthn_discoverable_start: String,
    #[serde(default = "default_auth_webauthn_discoverable_finish_path")]
    pub auth_webauthn_discoverable_finish: String,
    #[serde(default = "default_capport_details_path")]
    pub capport_details: String,
}

impl Default for ServerPaths {
    fn default() -> Self {
        Self {
            health: default_health_path(),
            ready: default_ready_path(),
            jwks: default_jwks_path(),
            well_known_openid_configuration: default_well_known_openid_configuration(),
            well_known_oauth_authorization_server: default_well_known_oauth_authorization_server(),
            well_known_oauth_protected_resource: default_well_known_oauth_protected_resource(),
            well_known_authzen_configuration: default_well_known_authzen_configuration(),
            authorize: default_authorize_path(),
            par: default_par_path(),
            device_authorization: default_device_authorization_path(),
            device_verification: default_device_verification_path(),
            backchannel_authentication: default_backchannel_authentication_path(),
            dynamic_client_registration: default_dynamic_client_registration_path(),
            dynamic_client_registration_management:
                default_dynamic_client_registration_management_path(),
            userinfo: default_userinfo_path(),
            token: default_token_path(),
            introspect: default_introspect_path(),
            revoke: default_revoke_path(),
            pep_decision: default_pep_decision_path(),
            authzen_evaluation: default_authzen_evaluation_path(),
            authzen_evaluations: default_authzen_evaluations_path(),
            authzen_evaluations_max: default_authzen_evaluations_max(),
            authzen_search_subject: default_authzen_search_subject_path(),
            authzen_search_resource: default_authzen_search_resource_path(),
            authzen_search_action: default_authzen_search_action_path(),
            authzen_search_max: default_authzen_search_max(),
            authzen_search_scan_max: default_authzen_search_scan_max(),
            assertion: default_assertion_path(),
            auth_password: default_auth_password_path(),
            auth_email_magic_link_send: default_auth_email_magic_link_send_path(),
            auth_email_magic_link_verify: default_auth_email_magic_link_verify_path(),
            auth_session_refresh: default_auth_session_refresh_path(),
            auth_session_revoke: default_auth_session_revoke_path(),
            logout: default_logout_path(),
            backchannel_logout: default_backchannel_logout_path(),
            auth_webauthn_start: default_auth_webauthn_start_path(),
            auth_webauthn_finish: default_auth_webauthn_finish_path(),
            auth_webauthn_auth_start: default_auth_webauthn_auth_start_path(),
            auth_webauthn_auth_finish: default_auth_webauthn_auth_finish_path(),
            auth_webauthn_discoverable_start: default_auth_webauthn_discoverable_start_path(),
            auth_webauthn_discoverable_finish: default_auth_webauthn_discoverable_finish_path(),
            capport_details: default_capport_details_path(),
        }
    }
}

/// Axum 0.7 treats `:` (path params) and `*` (wildcards) as router syntax
/// anywhere in a route pattern, so a literally-mounted `server.paths` value
/// containing either would mount a parameter/wildcard route instead of the
/// intended fixed path. Shared by [`ServerPaths::validate`], which rejects
/// such values before any router construction, regardless of collision
/// outcome.
fn contains_router_metacharacters(value: &str) -> bool {
    value.contains(':') || value.contains('*')
}

/// Identifier path for Authorization API 1.0 §9.2 discovery routing: the
/// path component of the configured PDP identifier
/// (`server.public_base_url`). A root identifier yields `""`;
/// `https://example.com/tenant` yields `"/tenant"`. Shared with
/// `qid-proxy::pep_decision::pep_decision_routes`, which mounts the computed
/// discovery route; keep the derivation identical here so validation rejects
/// every collision the router would panic on.
pub fn authzen_identifier_path(public_base_url: &str) -> String {
    let after_scheme = match public_base_url.find("://") {
        Some(idx) => &public_base_url[idx + 3..],
        None => match public_base_url.find('/') {
            Some(slash) => return public_base_url[slash..].trim_end_matches('/').to_string(),
            None => return String::new(),
        },
    };
    match after_scheme.find('/') {
        Some(slash) => after_scheme[slash..].trim_end_matches('/').to_string(),
        None => String::new(),
    }
}

impl ServerPaths {
    /// Computed AuthZEN discovery route mounted by
    /// `qid-proxy::pep_decision::pep_decision_routes`: the trimmed
    /// `well_known_authzen_configuration` base plus
    /// [`authzen_identifier_path`]. Shares the exact derivation the router
    /// uses so validation and routing cannot drift.
    pub fn authzen_discovery_route(&self, public_base_url: &str) -> String {
        format!(
            "{}{}",
            self.well_known_authzen_configuration.trim_end_matches('/'),
            authzen_identifier_path(public_base_url)
        )
    }

    pub(super) fn validate(&self, public_base_url: &str) -> QidResult<()> {
        let paths = self.validate_path_entries()?;
        self.validate_literal_paths()?;
        self.validate_authzen_base()?;
        self.validate_authzen_trimmed_collisions(public_base_url, &paths)?;
        self.validate_authzen_discovery_collisions(public_base_url, &paths)?;
        self.validate_authzen_limits()?;
        self.validate_email_magic_link_paths()?;
        self.validate_capport_paths()?;
        Ok(())
    }

    fn validate_path_entries(&self) -> QidResult<Vec<(&str, &str)>> {
        let mut seen = std::collections::HashSet::new();
        let paths: Vec<(&str, &str)> = vec![
            ("health", self.health.as_str()),
            ("ready", self.ready.as_str()),
            ("jwks", self.jwks.as_str()),
            (
                "well_known_openid_configuration",
                self.well_known_openid_configuration.as_str(),
            ),
            (
                "well_known_oauth_authorization_server",
                self.well_known_oauth_authorization_server.as_str(),
            ),
            (
                "well_known_oauth_protected_resource",
                self.well_known_oauth_protected_resource.as_str(),
            ),
            (
                "well_known_authzen_configuration",
                self.well_known_authzen_configuration.as_str(),
            ),
            ("authorize", self.authorize.as_str()),
            ("par", self.par.as_str()),
            ("device_authorization", self.device_authorization.as_str()),
            ("device_verification", self.device_verification.as_str()),
            (
                "backchannel_authentication",
                self.backchannel_authentication.as_str(),
            ),
            (
                "dynamic_client_registration",
                self.dynamic_client_registration.as_str(),
            ),
            (
                "dynamic_client_registration_management",
                self.dynamic_client_registration_management.as_str(),
            ),
            ("userinfo", self.userinfo.as_str()),
            ("token", self.token.as_str()),
            ("introspect", self.introspect.as_str()),
            ("revoke", self.revoke.as_str()),
            ("pep_decision", self.pep_decision.as_str()),
            ("authzen_evaluation", self.authzen_evaluation.as_str()),
            ("authzen_evaluations", self.authzen_evaluations.as_str()),
            (
                "authzen_search_subject",
                self.authzen_search_subject.as_str(),
            ),
            (
                "authzen_search_resource",
                self.authzen_search_resource.as_str(),
            ),
            ("authzen_search_action", self.authzen_search_action.as_str()),
            ("assertion", self.assertion.as_str()),
            ("auth_password", self.auth_password.as_str()),
            (
                "auth_email_magic_link_send",
                self.auth_email_magic_link_send.as_str(),
            ),
            (
                "auth_email_magic_link_verify",
                self.auth_email_magic_link_verify.as_str(),
            ),
            ("auth_session_refresh", self.auth_session_refresh.as_str()),
            ("auth_session_revoke", self.auth_session_revoke.as_str()),
            ("logout", self.logout.as_str()),
            ("backchannel_logout", self.backchannel_logout.as_str()),
            ("auth_webauthn_start", self.auth_webauthn_start.as_str()),
            ("auth_webauthn_finish", self.auth_webauthn_finish.as_str()),
            (
                "auth_webauthn_auth_start",
                self.auth_webauthn_auth_start.as_str(),
            ),
            (
                "auth_webauthn_auth_finish",
                self.auth_webauthn_auth_finish.as_str(),
            ),
            (
                "auth_webauthn_discoverable_start",
                self.auth_webauthn_discoverable_start.as_str(),
            ),
            (
                "auth_webauthn_discoverable_finish",
                self.auth_webauthn_discoverable_finish.as_str(),
            ),
            ("capport_details", self.capport_details.as_str()),
        ];
        for (_, p) in &paths {
            if p.is_empty() {
                return Err(QidError::Config {
                    message: "server.paths value must not be empty".to_string(),
                });
            }
            if !p.starts_with('/') {
                return Err(QidError::Config {
                    message: format!("server.paths value must start with '/': {p}"),
                });
            }
            if !seen.insert(*p) {
                return Err(QidError::Config {
                    message: format!("server.paths contains duplicate value: {p}"),
                });
            }
        }
        Ok(paths)
    }

    fn validate_literal_paths(&self) -> QidResult<()> {
        // Axum 0.7 treats `:` and `*` as router syntax anywhere in a route
        // pattern, so a literally-mounted path containing either would mount
        // a parameter/wildcard route instead of the intended fixed path
        // (the seq915 defect class). The fields below are contractually
        // literal: each is mounted as-is with `.route(&paths.<name>, ..)`
        // and its handler (or CSRF/URL-building use) treats the value as a
        // fixed string, while no default, test, or example config gives any
        // of them an intentional `:param` use. Intentional-pattern fields
        // (`assertion`, `auth_password`, `auth_email_magic_link_*`,
        // `auth_session_*`, `auth_webauthn_*`, `capport_details`,
        // `dynamic_client_registration_management`) are excluded here and
        // keep their own per-field rules. Reject before any collision check,
        // regardless of collision outcome; derivation and collision logic
        // below are unchanged for accepted inputs.
        let literal_paths: Vec<(&str, &str)> = vec![
            ("health", self.health.as_str()),
            ("ready", self.ready.as_str()),
            ("jwks", self.jwks.as_str()),
            (
                "well_known_openid_configuration",
                self.well_known_openid_configuration.as_str(),
            ),
            (
                "well_known_oauth_authorization_server",
                self.well_known_oauth_authorization_server.as_str(),
            ),
            (
                "well_known_oauth_protected_resource",
                self.well_known_oauth_protected_resource.as_str(),
            ),
            ("authorize", self.authorize.as_str()),
            ("par", self.par.as_str()),
            ("device_authorization", self.device_authorization.as_str()),
            ("device_verification", self.device_verification.as_str()),
            (
                "backchannel_authentication",
                self.backchannel_authentication.as_str(),
            ),
            (
                "dynamic_client_registration",
                self.dynamic_client_registration.as_str(),
            ),
            ("userinfo", self.userinfo.as_str()),
            ("token", self.token.as_str()),
            ("introspect", self.introspect.as_str()),
            ("revoke", self.revoke.as_str()),
            ("pep_decision", self.pep_decision.as_str()),
            ("authzen_evaluation", self.authzen_evaluation.as_str()),
            ("authzen_evaluations", self.authzen_evaluations.as_str()),
            (
                "authzen_search_subject",
                self.authzen_search_subject.as_str(),
            ),
            (
                "authzen_search_resource",
                self.authzen_search_resource.as_str(),
            ),
            ("authzen_search_action", self.authzen_search_action.as_str()),
            ("logout", self.logout.as_str()),
            ("backchannel_logout", self.backchannel_logout.as_str()),
        ];
        for (name, value) in &literal_paths {
            if contains_router_metacharacters(value) {
                return Err(QidError::Config {
                    message: format!(
                        "server.paths.{name} '{value}' must not contain ':' or '*' (route would be interpreted as a router pattern)"
                    ),
                });
            }
        }
        Ok(())
    }

    fn validate_authzen_base(&self) -> QidResult<()> {
        // The discovery base is literal by contract: it is concatenated with
        // the identifier path and mounted by `pep_decision_routes`, so a `:`
        // or `*` anywhere in the trimmed base would silently become Axum
        // param/wildcard syntax. Reject it here like the identifier path.
        if contains_router_metacharacters(
            self.well_known_authzen_configuration.trim_end_matches('/'),
        ) {
            return Err(QidError::Config {
                message: format!(
                    "server.paths.well_known_authzen_configuration '{}' must not contain ':' or '*' (AuthZEN discovery route would be interpreted as a router pattern)",
                    self.well_known_authzen_configuration.trim_end_matches('/'),
                ),
            });
        }
        Ok(())
    }

    fn validate_authzen_trimmed_collisions(
        &self,
        public_base_url: &str,
        paths: &[(&str, &str)],
    ) -> QidResult<()> {
        // pep_decision_routes registers the trimmed well-known authzen
        // configuration plus the PDP identifier path as exact GET routes
        // (plus the trailing-slash form), so a trimmed collision with any
        // other exact path would panic at router construction. The raw
        // duplicate check above stays unchanged; only the trimmed exact
        // forms are compared here.
        let effective = self.well_known_authzen_configuration.trim_end_matches('/');
        if effective.is_empty() {
            return Err(QidError::Config {
                message: "server.paths.well_known_authzen_configuration must not be empty: trimmed route is empty"
                    .to_string(),
            });
        }
        // Axum 0.7 treats `:` (path params) and `*` (wildcard) in the
        // route pattern as router syntax, so an identifier path containing
        // either would mount a parameter/wildcard route instead of the
        // literal discovery route. Reject it here, before any router
        // construction, regardless of collision outcome. A root
        // identifier (empty path) always passes.
        let identifier = authzen_identifier_path(public_base_url);
        if !identifier.is_empty() && (identifier.contains(':') || identifier.contains('*')) {
            return Err(QidError::Config {
                message: format!(
                    "server.public_base_url identifier path '{identifier}' must not contain ':' or '*' (AuthZEN discovery route would be interpreted as a router pattern)"
                ),
            });
        }
        let slash_form = format!("{effective}/");
        for (name, value) in paths {
            if *name == "well_known_authzen_configuration" {
                continue;
            }
            if *value == effective || *value == slash_form {
                return Err(QidError::Config {
                    message: format!(
                        "server.paths.{name} collides with server.paths.well_known_authzen_configuration: trimmed route '{effective}' collision with '{value}'"
                    ),
                });
            }
        }
        Ok(())
    }

    fn validate_authzen_discovery_collisions(
        &self,
        public_base_url: &str,
        paths: &[(&str, &str)],
    ) -> QidResult<()> {
        let effective = self.well_known_authzen_configuration.trim_end_matches('/');
        // The router mounts the computed discovery route (trimmed base
        // plus the identifier path derived from `public_base_url`) and
        // its trailing-slash form, using the shared
        // `authzen_discovery_route` derivation. A non-root identifier
        // moves the mounted route off the bare base, so collisions there
        // are invisible to the trimmed-base check above and must be
        // rejected here with the same exact-match normalization (other
        // values compare untrimmed against the discovery route and its
        // slash form). When the identifier is root, discovery equals the
        // trimmed base already checked above, so there is nothing more
        // to compare.
        let discovery = self.authzen_discovery_route(public_base_url);
        if discovery != effective {
            let discovery_slash = format!("{discovery}/");
            for (name, value) in paths {
                if *name == "well_known_authzen_configuration" {
                    continue;
                }
                if *value == discovery || *value == discovery_slash {
                    return Err(QidError::Config {
                        message: format!(
                            "server.paths.{name} collides with server.paths.well_known_authzen_configuration: computed discovery route '{discovery}' collision with '{value}'"
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_authzen_limits(&self) -> QidResult<()> {
        if self.authzen_evaluations_max == 0 {
            return Err(QidError::Config {
                message: "server.paths.authzen_evaluations_max must be at least 1".to_string(),
            });
        }
        if self.authzen_search_max == 0 {
            return Err(QidError::Config {
                message: "server.paths.authzen_search_max must be at least 1".to_string(),
            });
        }
        if self.authzen_search_scan_max == 0 {
            return Err(QidError::Config {
                message: "server.paths.authzen_search_scan_max must be at least 1".to_string(),
            });
        }
        Ok(())
    }

    fn validate_email_magic_link_paths(&self) -> QidResult<()> {
        for path in [
            &self.auth_email_magic_link_send,
            &self.auth_email_magic_link_verify,
        ] {
            let segments: Vec<_> = path[1..].split('/').collect();
            if segments.iter().filter(|s| **s == ":realm").count() != 1
                || segments.iter().any(|s| {
                    *s != ":realm"
                        && (s.is_empty()
                            || *s == "."
                            || *s == ".."
                            || !s
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_~.".contains(&b)))
                })
            {
                return Err(QidError::Config { message: "email magic link paths require one :realm segment and literal URL-safe path segments".into() });
            }
        }
        Ok(())
    }

    fn validate_capport_paths(&self) -> QidResult<()> {
        if !self
            .capport_details
            .split('/')
            .any(|segment| segment == ":realm")
        {
            return Err(QidError::Config {
                message: "server.paths.capport_details must contain a ':realm' segment".to_string(),
            });
        }
        if [CAPPORT_BIND_PATH, CAPPORT_UNBIND_PATH, CAPPORT_LOOKUP_PATH]
            .contains(&self.capport_details.as_str())
        {
            return Err(QidError::Config {
                message:
                    "server.paths.capport_details must not overlap a fixed CAPPORT control route"
                        .to_string(),
            });
        }
        Ok(())
    }
}

fn default_health_path() -> String {
    "/health".to_string()
}
fn default_ready_path() -> String {
    "/ready".to_string()
}
fn default_jwks_path() -> String {
    "/jwks".to_string()
}
fn default_well_known_openid_configuration() -> String {
    "/.well-known/openid-configuration".to_string()
}
fn default_well_known_oauth_authorization_server() -> String {
    "/.well-known/oauth-authorization-server".to_string()
}
fn default_well_known_oauth_protected_resource() -> String {
    "/.well-known/oauth-protected-resource".to_string()
}
fn default_well_known_authzen_configuration() -> String {
    "/.well-known/authzen-configuration".to_string()
}
fn default_authorize_path() -> String {
    "/oauth2/authorize".to_string()
}
fn default_par_path() -> String {
    "/oauth2/par".to_string()
}
fn default_device_authorization_path() -> String {
    "/oauth2/device_authorization".to_string()
}

fn default_device_verification_path() -> String {
    "/oauth2/device".to_string()
}
fn default_backchannel_authentication_path() -> String {
    "/oauth2/backchannel-authentication".to_string()
}
fn default_dynamic_client_registration_path() -> String {
    "/oauth2/register".to_string()
}
fn default_dynamic_client_registration_management_path() -> String {
    "/oauth2/register/:client_id".to_string()
}
fn default_userinfo_path() -> String {
    "/oidc/userinfo".to_string()
}
fn default_token_path() -> String {
    "/oauth2/token".to_string()
}
fn default_introspect_path() -> String {
    "/oauth2/introspect".to_string()
}
fn default_revoke_path() -> String {
    "/oauth2/revoke".to_string()
}
fn default_pep_decision_path() -> String {
    "/pep/decision/v1/evaluate".to_string()
}
fn default_authzen_evaluation_path() -> String {
    "/access/v1/evaluation".to_string()
}
fn default_authzen_evaluations_path() -> String {
    "/access/v1/evaluations".to_string()
}
fn default_authzen_evaluations_max() -> usize {
    DEFAULT_AUTHZEN_EVALUATIONS_MAX
}
fn default_authzen_search_subject_path() -> String {
    "/access/v1/search/subject".to_string()
}
fn default_authzen_search_resource_path() -> String {
    "/access/v1/search/resource".to_string()
}
fn default_authzen_search_action_path() -> String {
    "/access/v1/search/action".to_string()
}
fn default_authzen_search_max() -> usize {
    DEFAULT_AUTHZEN_SEARCH_MAX
}
fn default_authzen_search_scan_max() -> usize {
    DEFAULT_AUTHZEN_SEARCH_SCAN_MAX
}
fn default_assertion_path() -> String {
    "/pep/:realm/assertion".to_string()
}
fn default_logout_path() -> String {
    "/oidc/logout".to_string()
}
fn default_backchannel_logout_path() -> String {
    "/oidc/logout/backchannel".to_string()
}
fn default_auth_password_path() -> String {
    "/api/v1/:realm/auth/password".to_string()
}
fn default_auth_session_refresh_path() -> String {
    "/api/v1/:realm/auth/session/refresh".to_string()
}
fn default_auth_session_revoke_path() -> String {
    "/api/v1/:realm/auth/session/revoke".to_string()
}
fn default_auth_webauthn_start_path() -> String {
    "/api/v1/:realm/auth/webauthn/start".to_string()
}
fn default_auth_webauthn_finish_path() -> String {
    "/api/v1/:realm/auth/webauthn/finish".to_string()
}
fn default_auth_webauthn_auth_start_path() -> String {
    "/api/v1/:realm/auth/webauthn/auth/start".to_string()
}
fn default_auth_webauthn_auth_finish_path() -> String {
    "/api/v1/:realm/auth/webauthn/auth/finish".to_string()
}
fn default_auth_webauthn_discoverable_start_path() -> String {
    "/api/v1/:realm/auth/webauthn/discoverable/start".to_string()
}
fn default_auth_webauthn_discoverable_finish_path() -> String {
    "/api/v1/:realm/auth/webauthn/discoverable/finish".to_string()
}
fn default_capport_details_path() -> String {
    "/api/v1/:realm/captive-portal/api/v1/details".to_string()
}
