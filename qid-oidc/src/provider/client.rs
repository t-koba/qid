use super::*;

pub(super) async fn discover_client<R: Repository>(
    state: &SharedState<R>,
    id: &str,
) -> QidResult<Option<Client>> {
    client_metadata::resolve(state, id)
        .await
        .map_err(|error| match error {
            client_metadata::ResolutionError::Storage(e) => e,
            client_metadata::ResolutionError::Metadata(_) => {
                unauthorized("client metadata unavailable")
            }
        })
}

pub(super) fn validate_authorize_request(
    config: &qid_core::config::QidConfig,
    req: &AuthorizeParameters,
    client: &Client,
) -> QidResult<()> {
    let realm = config
        .realms
        .iter()
        .find(|r| r.id == client.realm_id)
        .ok_or_else(|| {
            tracing::warn!(realm = %client.realm_id, "client references missing realm");
            QidError::Config {
                message: "authorization request is not available".to_string(),
            }
        })?;
    let oidc = &realm.protocols.oidc;
    let oauth = &realm.protocols.oauth;
    if !oidc.enabled || !oidc.authorization_code.enabled {
        return Err(bad_request("OIDC authorization code flow is disabled"));
    }

    if req.response_type != "code" {
        return Err(bad_request("unsupported response_type"));
    }
    if !matches!(
        req.response_mode.as_deref(),
        None | Some("query") | Some("form_post") | Some("jwt")
    ) {
        return Err(bad_request("unsupported response_mode"));
    }
    if oauth.jarm.enabled && req.response_mode.as_deref() != Some("jwt") {
        return Err(bad_request("JARM response_mode=jwt is required"));
    }

    if !qid_core::oauth::registered_redirect_uri_matches(
        &client.redirect_uris,
        &req.redirect_uri,
        client.client_type == qid_core::models::ClientType::Public,
    ) {
        tracing::warn!(
            client_id = %client.client_id,
            realm = %client.realm_id,
            "authorization request redirect_uri is not registered"
        );
        return Err(unauthorized("authorization request is not allowed"));
    }
    // Storage and import paths can predate shared validation. Re-check the
    // exact registered URI here so a reserved query name cannot collide with
    // the response parameters appended below.
    if qid_core::oauth::validate_redirect_uri(&req.redirect_uri).is_err() {
        tracing::warn!(
            client_id = %client.client_id,
            realm = %client.realm_id,
            "authorization request redirect_uri failed validation"
        );
        return Err(unauthorized("authorization request is not allowed"));
    }

    if !client
        .grant_types
        .contains(&"authorization_code".to_string())
    {
        return Err(unauthorized("grant type not allowed"));
    }

    match (
        req.code_challenge.as_deref(),
        req.code_challenge_method.as_deref(),
    ) {
        (Some(challenge), Some("S256")) => {
            if !valid_code_challenge(Some("S256"), challenge) {
                return Err(bad_request("invalid S256 PKCE challenge"));
            }
        }
        (Some(_), _) => {
            return Err(bad_request(
                "S256 PKCE is required when a challenge is supplied",
            ));
        }
        (None, Some(_)) => {
            return Err(bad_request(
                "code_challenge is required with code_challenge_method",
            ));
        }
        (None, None) => {}
    }
    if req.cimd {
        let scopes = req.explicit_scopes().unwrap_or_default();
        if !client_metadata::supported(realm)
            || req.authorization_details.is_some()
            || !oauth
                .cimd_admission(&client.client_id)
                .is_some_and(|admission| admission.allows(req.resource.as_slice(), &scopes))
        {
            return Err(bad_request("invalid client metadata authorization target"));
        }
    } else if config.realms.iter().any(|r| {
        r.protocols
            .oauth
            .cimd_admission(&client.client_id)
            .is_some()
    }) {
        // A stored collision cannot enter through PAR, JAR or a continuation.
        return Err(unauthorized("authorization request is not allowed"));
    }
    let pkce_required = oidc.authorization_code.pkce_required
        || req.cimd
        || client.client_type == qid_core::models::ClientType::Public;
    if pkce_required && req.code_challenge.is_none() {
        return Err(bad_request("S256 PKCE is required"));
    }
    if let Some(details) = &req.authorization_details {
        qid_core::oauth::validate_authorization_details(details)?;
    }
    if let Some(jkt) = req.dpop_jkt.as_deref() {
        qid_oauth::dpop::validate_dpop_jkt(jkt)?;
        if !oauth.dpop.enabled {
            return Err(bad_request("DPoP is disabled for client realm"));
        }
    }

    Ok(())
}

/// The client the request names, when it names one.
///
/// A request that carries no client id names no client, so the request is
/// refused for the missing parameter rather than for an unknown client.
pub(super) async fn resolve_client_by_id<R: Repository>(
    state: &SharedState<R>,
    client_id: &str,
) -> QidResult<Option<Client>> {
    if client_id.is_empty() {
        return Ok(None);
    }
    Ok(Some(find_client_across_realms(state, client_id).await?))
}

/// The realms the deployment configures.
///
/// Only these realms can serve a request, so a lookup across realms names
/// them and reads no other realm.
pub(super) fn configured_realm_ids<R: Repository>(state: &SharedState<R>) -> Vec<RealmId> {
    state
        .config
        .realms
        .iter()
        .map(|realm_config| RealmId::from(realm_config.id.clone()))
        .collect()
}

pub(super) async fn find_client_across_realms<R: Repository>(
    state: &SharedState<R>,
    client_id: &str,
) -> QidResult<Client> {
    // One read answers the client id in every configured realm.
    match qid_storage::lookup_client_across_realms(
        state.repo.as_ref(),
        &configured_realm_ids(state),
        client_id,
    )
    .await?
    {
        qid_storage::ClientLookup::Found(client) => Ok(*client),
        qid_storage::ClientLookup::Unknown => {
            tracing::warn!(client_id = %client_id, "authorization request client is unknown");
            Err(unauthorized("authorization request is not allowed"))
        }
        qid_storage::ClientLookup::Ambiguous => {
            tracing::warn!(client_id = %client_id, "authorization request client realm is ambiguous");
            Err(unauthorized("authorization request is not allowed"))
        }
    }
}
