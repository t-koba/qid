use super::*;

#[derive(Debug, Deserialize)]
pub(super) struct ProtectedResourceQuery {
    resource: Option<String>,
    audience: Option<String>,
}

pub(super) async fn oauth_protected_resource<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Query(query): Query<ProtectedResourceQuery>,
) -> Response {
    let Some((realm, resource_server)) = select_realm_resource_server(&state, &query) else {
        return qid_http::error_response(bad_request(
            "resource or audience must identify a configured protected resource",
        ));
    };
    protected_resource_response(&state, realm, resource_server)
}

/// RFC 9728 §3.1 path-inserted metadata: the resource path suffix after the
/// configured well-known base must derive the exact configured resource
/// identifier, e.g. `/.well-known/oauth-protected-resource/mcp` for resource
/// `https://id.example.com/mcp`. Query identifiers on the inserted URL are
/// ignored; anything else fails closed with 400.
pub(super) async fn oauth_protected_resource_path_inserted<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(suffix): Path<String>,
    Query(query): Query<ProtectedResourceQuery>,
) -> Response {
    let base = state.plan.public_base_url.trim_end_matches('/');
    let suffix = suffix.trim_matches('/');
    if !suffix.is_empty() {
        let candidate = format!("{base}/{suffix}");
        let path_query = ProtectedResourceQuery {
            resource: Some(candidate),
            audience: None,
        };
        let Some((realm, resource_server)) = select_realm_resource_server(&state, &path_query)
        else {
            return qid_http::error_response(bad_request(
                "resource or audience must identify a configured protected resource",
            ));
        };
        return protected_resource_response(&state, realm, resource_server);
    }
    let Some((realm, resource_server)) = select_realm_resource_server(&state, &query) else {
        return qid_http::error_response(bad_request(
            "resource or audience must identify a configured protected resource",
        ));
    };
    protected_resource_response(&state, realm, resource_server)
}

fn protected_resource_response<R: Repository>(
    state: &SharedState<R>,
    realm: &qid_core::config::RealmConfig,
    resource_server: &OAuthResourceServerConfig,
) -> Response {
    let base = state.plan.public_base_url.trim_end_matches('/');
    let jwks_uri = format!("{}{}", base, state.paths.jwks);
    Json(json!({
        "resource": resource_server
            .resources
            .first()
            .cloned()
            .unwrap_or_else(|| resource_server.audience.clone()),
        "audience": resource_server.audience.clone(),
        "resource_indicators_supported": resource_server.resources.clone(),
        "authorization_servers": [realm.issuer.clone()],
        "jwks_uri": jwks_uri,
        "bearer_methods_supported": ["header"],
        "scopes_supported": resource_server.scopes.clone(),
        "sender_constrained_access_tokens": resource_server.require_sender_constraint || resource_server.high_risk,
        "resource_signing_alg_values_supported": ["ES256"],
        "dpop_signing_alg_values_supported": if realm.protocols.oauth.dpop.enabled { json!(["ES256", "EdDSA", "RS256"]) } else { json!([]) },
        "mtls_endpoint_aliases_supported": realm.protocols.oauth.mtls.enabled,
    }))
    .into_response()
}

/// RFC 9728 §5 pointer for the userinfo resource. Returns `None` unless the
/// userinfo endpoint URL itself is a configured protected-resource identifier
/// that selects unambiguously; a bare well-known URL would 400 under multi-RS
/// and a foreign `resource` value would mismatch the requesting resource.
pub(super) fn userinfo_resource_metadata_url<R: Repository>(
    state: &SharedState<R>,
) -> Option<String> {
    let base = state.plan.public_base_url.trim_end_matches('/');
    let userinfo_url = format!("{base}{}", state.paths.userinfo);
    let query = ProtectedResourceQuery {
        resource: Some(userinfo_url.clone()),
        audience: None,
    };
    select_realm_resource_server(state, &query)?;
    Some(format!(
        "{}{}?resource={}",
        base,
        state.paths.well_known_oauth_protected_resource,
        urlencoding::encode(&userinfo_url)
    ))
}

fn select_realm_resource_server<'a, R: Repository>(
    state: &'a SharedState<R>,
    query: &ProtectedResourceQuery,
) -> Option<(
    &'a qid_core::config::RealmConfig,
    &'a OAuthResourceServerConfig,
)> {
    let mut found = None;
    for realm in &state.config.realms {
        if let Some(resource_server) =
            select_resource_server(&realm.protocols.oauth.resource_servers, query)
        {
            if found.is_some() {
                return None;
            }
            found = Some((realm, resource_server));
        }
    }
    found
}

pub(super) fn protected_resource_identifiers(
    resource_servers: &[OAuthResourceServerConfig],
) -> Vec<String> {
    resource_servers
        .iter()
        .flat_map(|server| {
            let mut identifiers = Vec::with_capacity(server.resources.len() + 1);
            identifiers.push(server.audience.clone());
            identifiers.extend(server.resources.iter().cloned());
            identifiers
        })
        .collect()
}

fn select_resource_server<'a>(
    resource_servers: &'a [OAuthResourceServerConfig],
    query: &ProtectedResourceQuery,
) -> Option<&'a OAuthResourceServerConfig> {
    if let Some(audience) = &query.audience {
        return resource_servers
            .iter()
            .find(|server| server.audience == *audience);
    }
    if let Some(resource) = &query.resource {
        return resource_servers.iter().find(|server| {
            server.audience == *resource
                || server
                    .resources
                    .iter()
                    .any(|candidate| candidate == resource)
        });
    }
    if resource_servers.len() == 1 {
        resource_servers.first()
    } else {
        None
    }
}

/// Extract the UserInfo access token, accepting the `Bearer` and `DPoP`
/// authorization schemes (RFC 9449 section 7.1). Binding enforcement stays in
/// `enforce_sender_constrained_access_token`; other credential surfaces keep
/// using the shared Bearer-only extractor unchanged.
pub(super) fn extract_userinfo_token(headers: &axum::http::HeaderMap) -> QidResult<(&str, bool)> {
    let value = qid_http::sole_header_value(headers, &axum::http::header::AUTHORIZATION)
        .map_err(|_| unauthorized("ambiguous Authorization header"))?
        .ok_or_else(|| unauthorized("bearer access token is required"))?
        .trim();
    let Some((scheme, token)) = value.split_once(' ') else {
        return Err(unauthorized(
            "Authorization header must use the Bearer or DPoP scheme",
        ));
    };
    let is_dpop = scheme.eq_ignore_ascii_case("DPoP");
    if !is_dpop && !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(unauthorized(
            "Authorization header must use the Bearer or DPoP scheme",
        ));
    }
    let token = token.trim();
    if token.is_empty() || token.contains(' ') {
        return Err(unauthorized("access token is malformed"));
    }
    Ok((token, is_dpop))
}
