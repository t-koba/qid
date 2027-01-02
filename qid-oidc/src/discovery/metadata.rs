use super::protected_resource::protected_resource_identifiers;
use super::*;

pub(super) async fn openid_configuration<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
) -> Response {
    openid_configuration_response(&state, None)
}

pub(super) async fn openid_configuration_for_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
) -> Response {
    openid_configuration_response(&state, Some(&realm))
}

fn openid_configuration_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: Option<&str>,
) -> Response {
    let base = state.plan.public_base_url.trim_end_matches('/');
    let realm = match metadata_realm(state, realm_id) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let issuer = realm.issuer.clone();
    let oauth = Some(&realm.protocols.oauth);
    let oidc = Some(&realm.protocols.oidc);
    let oidc_config = &realm.protocols.oidc;
    if !oidc_config.enabled {
        return qid_http::error_response(bad_request("OIDC is disabled"));
    }
    let grant_types =
        grant_types_supported(oauth, Some(oidc_config), realm.protocols.federation.enabled);
    let auth_methods = token_endpoint_auth_methods_supported(oauth);
    let mut metadata = Map::new();
    metadata.insert("issuer".to_string(), json!(issuer));
    if oidc_config.authorization_code.enabled {
        metadata.insert(
            "authorization_endpoint".to_string(),
            json!(format!("{}{}", base, state.paths.authorize)),
        );
    }
    metadata.insert(
        "token_endpoint".to_string(),
        json!(format!("{}{}", base, state.paths.token)),
    );
    if oidc_config.userinfo {
        metadata.insert(
            "userinfo_endpoint".to_string(),
            json!(format!("{}{}", base, state.paths.userinfo)),
        );
    }
    metadata.insert(
        "jwks_uri".to_string(),
        json!(format!("{}{}", base, state.paths.jwks)),
    );
    if oidc_config.session_management {
        let check_session_iframe = if realm_id.is_some() {
            format!("{}/realms/{}/session/check", base, realm.id)
        } else {
            format!("{}/session/check", base)
        };
        metadata.insert(
            "check_session_iframe".to_string(),
            json!(check_session_iframe),
        );
    }
    insert_optional_oauth_endpoints(&mut metadata, base, &state.paths, realm);
    if oidc_config.logout.backchannel || oidc_config.logout.frontchannel {
        metadata.insert(
            "end_session_endpoint".to_string(),
            json!(format!("{}{}", base, state.paths.logout)),
        );
    }
    metadata.insert(
        "backchannel_logout_supported".to_string(),
        json!(oidc_config.logout.backchannel),
    );
    metadata.insert(
        "frontchannel_logout_supported".to_string(),
        json!(oidc_config.logout.frontchannel),
    );
    metadata.insert(
        "response_types_supported".to_string(),
        if oidc_config.authorization_code.enabled {
            json!(["code"])
        } else {
            json!([])
        },
    );
    metadata.insert("grant_types_supported".to_string(), json!(grant_types));
    metadata.insert(
        "subject_types_supported".to_string(),
        json!(["public", "pairwise"]),
    );
    metadata.insert(
        "id_token_signing_alg_values_supported".to_string(),
        json!(["ES256"]),
    );
    metadata.insert(
        "acr_values_supported".to_string(),
        json!([
            "phr",
            "urn:qid:acr:password",
            "urn:qid:acr:totp",
            "urn:qid:acr:email_magic_link",
            "urn:qid:acr:ciba"
        ]),
    );
    metadata.insert(
        "token_endpoint_auth_methods_supported".to_string(),
        json!(auth_methods),
    );
    metadata.insert(
        "code_challenge_methods_supported".to_string(),
        json!(["S256"]),
    );
    metadata.insert(
        "scopes_supported".to_string(),
        json!(
            oidc_config
                .default_scope
                .split_whitespace()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        ),
    );
    metadata.insert("request_parameter_supported".to_string(), json!(true));
    metadata.insert("request_uri_parameter_supported".to_string(), json!(true));
    metadata.insert(
        "request_object_signing_alg_values_supported".to_string(),
        json!(request_object_alg_values_supported(oidc)),
    );
    metadata.insert(
        "response_modes_supported".to_string(),
        json!(response_modes_supported(oauth, true)),
    );
    insert_attestation_metadata(&mut metadata, realm);
    Json(Value::Object(metadata)).into_response()
}

fn insert_attestation_metadata(
    metadata: &mut Map<String, Value>,
    realm: &qid_core::config::RealmConfig,
) {
    let oidc_config = &realm.protocols.oidc;
    if realm.protocols.ciam.identity_proofing
        && realm.protocols.ciam.consent
        && oidc_config.enabled
        && oidc_config.authorization_code.enabled
        && !realm
            .protocols
            .ciam
            .attestation
            .allowed_frameworks
            .is_empty()
        && !realm.protocols.ciam.attestation.allowed_claims.is_empty()
        && !realm
            .protocols
            .ciam
            .attestation
            .release_client_ids
            .is_empty()
    {
        let mut frameworks = realm.protocols.ciam.attestation.allowed_frameworks.clone();
        frameworks.sort();
        frameworks.dedup();
        let mut claims = realm.protocols.ciam.attestation.allowed_claims.clone();
        claims.sort();
        claims.dedup();
        metadata.insert("trust_frameworks_supported".to_string(), json!(frameworks));
        metadata.insert(
            "claims_in_verified_claims_supported".to_string(),
            json!(claims),
        );
    }
}

pub(super) async fn oauth_authorization_server<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
) -> Response {
    oauth_authorization_server_response(&state, None)
}

pub(super) async fn oauth_authorization_server_for_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
) -> Response {
    oauth_authorization_server_response(&state, Some(&realm))
}

fn oauth_authorization_server_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: Option<&str>,
) -> Response {
    let base = state.plan.public_base_url.trim_end_matches('/');
    let realm = match metadata_realm(state, realm_id) {
        Ok(realm) => realm,
        Err(error) => return qid_http::error_response(error),
    };
    let issuer = realm.issuer.clone();
    let oauth = Some(&realm.protocols.oauth);
    let oidc = Some(&realm.protocols.oidc);
    let grant_types = grant_types_supported(oauth, oidc, realm.protocols.federation.enabled);
    let auth_methods = token_endpoint_auth_methods_supported(oauth);
    let subject_token_types = subject_token_types_supported(realm.protocols.federation.enabled);
    let protected_resources =
        protected_resource_identifiers(&realm.protocols.oauth.resource_servers);
    let mut metadata = Map::new();
    metadata.insert("issuer".to_string(), json!(issuer));
    metadata.insert(
        "token_endpoint".to_string(),
        json!(format!("{}{}", base, state.paths.token)),
    );
    metadata.insert(
        "authorization_endpoint".to_string(),
        json!(format!("{}{}", base, state.paths.authorize)),
    );
    insert_optional_oauth_endpoints(&mut metadata, base, &state.paths, realm);
    if oauth.is_some_and(|o| o.introspection.enabled) {
        metadata.insert(
            "introspection_endpoint".to_string(),
            json!(format!("{}{}", base, state.paths.introspect)),
        );
        if let Some(algorithm) = realm
            .protocols
            .oauth
            .introspection
            .supported_signing_algorithm(state.signer.as_ref())
        {
            metadata.insert(
                "introspection_signing_alg_values_supported".to_string(),
                json!([algorithm]),
            );
        }
    }
    if oauth.is_some_and(|o| o.revocation.enabled) {
        metadata.insert(
            "revocation_endpoint".to_string(),
            json!(format!("{}{}", base, state.paths.revoke)),
        );
    }
    metadata.insert(
        "jwks_uri".to_string(),
        json!(format!("{}{}", base, state.paths.jwks)),
    );
    metadata.insert("grant_types_supported".to_string(), json!(grant_types));
    if oauth.is_some_and(|config| {
        config.identity_chaining.enabled && !config.identity_chaining.destinations.is_empty()
    }) {
        metadata.insert(
            "identity_chaining_requested_token_types_supported".to_string(),
            json!(["urn:ietf:params:oauth:token-type:jwt"]),
        );
    }
    metadata.insert(
        "token_endpoint_auth_methods_supported".to_string(),
        json!(auth_methods),
    );
    metadata.insert(
        "code_challenge_methods_supported".to_string(),
        json!(["S256"]),
    );
    metadata.insert(
        "token_endpoint_auth_signing_alg_values_supported".to_string(),
        json!(["ES256"]),
    );
    metadata.insert(
        "subject_token_types_supported".to_string(),
        json!(subject_token_types),
    );
    metadata.insert(
        "protected_resources".to_string(),
        json!(protected_resources),
    );
    metadata.insert(
        "authorization_response_iss_parameter_supported".to_string(),
        json!(true),
    );
    // draft-ietf-oauth-refresh-token-expiration-03 (work in progress, not an
    // RFC): qid always returns both refresh expiration values with every
    // refresh token, so both types are unconditionally advertised.
    metadata.insert(
        "refresh_token_expiration_types_supported".to_string(),
        json!(["authorization", "token_timeout"]),
    );
    metadata.insert(
        "dpop_signing_alg_values_supported".to_string(),
        if oauth.is_some_and(|o| o.dpop.enabled) {
            json!(["ES256", "EdDSA", "RS256"])
        } else {
            json!([])
        },
    );
    metadata.insert("request_parameter_supported".to_string(), json!(true));
    metadata.insert("request_uri_parameter_supported".to_string(), json!(true));
    metadata.insert(
        "request_object_signing_alg_values_supported".to_string(),
        json!(request_object_alg_values_supported(oidc)),
    );
    metadata.insert(
        "response_modes_supported".to_string(),
        json!(response_modes_supported(oauth, false)),
    );
    Json(Value::Object(metadata)).into_response()
}

fn insert_optional_oauth_endpoints(
    metadata: &mut Map<String, Value>,
    base: &str,
    paths: &ServerPaths,
    realm: &qid_core::config::RealmConfig,
) {
    if qid_oauth::client_metadata::supported(realm) {
        metadata.insert("client_id_metadata_document_supported".into(), json!(true));
    }
    let oauth = &realm.protocols.oauth;
    if oauth.par.enabled {
        metadata.insert(
            "pushed_authorization_request_endpoint".to_string(),
            json!(format!("{}{}", base, paths.par)),
        );
        if oauth.require_pushed_authorization_requests {
            metadata.insert(
                "require_pushed_authorization_requests".to_string(),
                json!(true),
            );
        }
    }
    if oauth.device_authorization.enabled {
        metadata.insert(
            "device_authorization_endpoint".to_string(),
            json!(format!("{}{}", base, paths.device_authorization)),
        );
    }
    if oauth.ciba.enabled {
        metadata.insert(
            "backchannel_authentication_endpoint".to_string(),
            json!(format!("{}{}", base, paths.backchannel_authentication)),
        );
    }
    if oauth.dynamic_client_registration.enabled {
        metadata.insert(
            "registration_endpoint".to_string(),
            json!(format!("{}{}", base, paths.dynamic_client_registration)),
        );
        metadata.insert(
            "registration_management_endpoint".to_string(),
            json!(format!(
                "{}{}",
                base, paths.dynamic_client_registration_management
            )),
        );
    }
}

pub(super) fn metadata_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm_id: Option<&str>,
) -> QidResult<&'a qid_core::config::RealmConfig> {
    if let Some(realm_id) = realm_id {
        return state
            .config
            .realms
            .iter()
            .find(|realm| realm.id == realm_id)
            .ok_or_else(|| not_found(format!("realm {realm_id}")));
    }
    let mut realms = state.config.realms.iter();
    let Some(first) = realms.next() else {
        return Err(bad_request("no realm is configured"));
    };
    if realms.next().is_some() {
        return Err(bad_request(
            "global OIDC/OAuth metadata is ambiguous for multiple realms; use realm-scoped discovery",
        ));
    }
    let global_issuer = state.plan.public_base_url.trim_end_matches('/');
    if first.issuer.trim_end_matches('/') != global_issuer {
        return Err(bad_request(
            "global OIDC/OAuth metadata is only available when the realm issuer matches server.public_base_url; use realm-scoped discovery",
        ));
    }
    Ok(first)
}

pub(super) fn realm_by_issuer<'a, R: Repository>(
    state: &'a SharedState<R>,
    issuer: &str,
) -> Option<&'a qid_core::config::RealmConfig> {
    state
        .config
        .realms
        .iter()
        .find(|realm| realm.issuer == issuer)
}

fn grant_types_supported(
    oauth: Option<&OAuthProtocolConfig>,
    oidc: Option<&OidcProtocolConfig>,
    federation_enabled: bool,
) -> Vec<&'static str> {
    // The token endpoint implements the advanced subject grants whenever a
    // client lists them in its grant_types allowlist; like
    // client_credentials they are realm-level supported grants (RFC 8414),
    // while per-client authorization stays enforced at the token endpoint.
    // The SAML2 bearer grant is the exception: the token endpoint rejects
    // every SAML assertion while inbound federation is disabled, so it is
    // advertised only with the federation functionality switch on (trust
    // providers are per-assertion material, not realm functionality).
    let mut grant_types = vec![
        "client_credentials",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:token-exchange",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
    ];
    if federation_enabled {
        grant_types.push("urn:ietf:params:oauth:grant-type:saml2-bearer");
    }
    if oidc.is_some_and(|o| o.enabled && o.authorization_code.enabled) {
        grant_types.push("authorization_code");
    }
    if oauth.is_some_and(|o| o.device_authorization.enabled) {
        grant_types.push("urn:ietf:params:oauth:grant-type:device_code");
    }
    if oauth.is_some_and(|o| o.ciba.enabled) {
        grant_types.push("urn:openid:params:grant-type:ciba");
    }
    grant_types
}

fn token_endpoint_auth_methods_supported(oauth: Option<&OAuthProtocolConfig>) -> Vec<&'static str> {
    let mut auth_methods = vec!["client_secret_basic", "client_secret_post", "none"];
    if oauth.is_some_and(|o| o.private_key_jwt.enabled) {
        auth_methods.push("private_key_jwt");
    }
    if oauth.is_some_and(|o| o.mtls.enabled) {
        auth_methods.push("tls_client_auth");
        auth_methods.push("self_signed_tls_client_auth");
    }
    auth_methods
}

fn response_modes_supported(
    oauth: Option<&OAuthProtocolConfig>,
    include_form_post: bool,
) -> Vec<&'static str> {
    if oauth.is_some_and(|oauth| oauth.jarm.enabled) {
        return vec!["jwt"];
    }
    let mut modes = vec!["query"];
    if include_form_post {
        modes.push("form_post");
    }
    modes
}

fn request_object_alg_values_supported(oidc: Option<&OidcProtocolConfig>) -> Vec<String> {
    oidc.map(|oidc| {
        oidc.authorization_code
            .request_object_signing_alg_values
            .clone()
    })
    .unwrap_or_default()
}

fn subject_token_types_supported(federation_enabled: bool) -> Vec<&'static str> {
    let mut subject_token_types = vec![
        "urn:ietf:params:oauth:token-type:access_token",
        "urn:ietf:params:oauth:token-type:jwt",
    ];
    if federation_enabled {
        subject_token_types.push("urn:ietf:params:oauth:token-type:saml2");
    }
    subject_token_types
}
