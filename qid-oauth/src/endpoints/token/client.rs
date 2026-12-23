use super::*;

/// Parse the client identity carried by a private_key_jwt assertion, if any.
pub(super) fn client_id_from_assertion(
    req: &TokenRequest,
) -> Result<Option<String>, TokenEndpointError> {
    client_assertion_client_id(
        req.client_assertion.as_deref(),
        req.client_assertion_type.as_deref(),
    )
    .map_err(TokenEndpointError::InvalidClient)
}

/// Gather every client credential the request presents, without interpreting it.
pub(super) fn presented_client_credentials<'a>(
    req: &'a TokenRequest,
    basic: Option<&'a BasicClientAuth>,
    mtls_x5t_s256: Option<&'a str>,
    asserted_client_id: Option<&'a str>,
) -> ClientCredentials<'a> {
    ClientCredentials {
        client_assertion: req.client_assertion.as_deref(),
        asserted_client_id,
        basic,
        form_client_secret: req.client_secret.as_deref(),
        mtls_x5t_s256,
    }
}

/// An authorization-code request may omit client_id; recover it from the code.
pub(super) async fn infer_client_id<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    presented_client_id: Option<&str>,
) -> Result<Option<String>, TokenEndpointError> {
    if presented_client_id.unwrap_or("").is_empty() && req.grant_type == "authorization_code" {
        Ok(infer_authorization_code_client_id(state, req).await?)
    } else {
        Ok(None)
    }
}

pub(super) fn require_effective_client_id<'a>(
    presented_client_id: Option<&'a str>,
    inferred_client_id: Option<&'a str>,
) -> Result<&'a str, TokenEndpointError> {
    let effective_client_id = presented_client_id.or(inferred_client_id).unwrap_or("");
    if effective_client_id.is_empty() {
        return Err(TokenEndpointError::malformed("client_id required"));
    }
    Ok(effective_client_id)
}

/// Resolve the client, preferring dynamic metadata for authorization-code
/// requests and otherwise searching across realms. The flag reports whether
/// the client came from metadata (CIMD).
pub(super) async fn resolve_client<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    effective_client_id: &str,
) -> Result<(Client, bool), TokenEndpointError> {
    use crate::client_metadata::{self, MetadataError, ResolutionError};
    let discovered = if req.grant_type == "authorization_code" {
        client_metadata::resolve(state, effective_client_id)
            .await
            .map_err(|error| match error {
                ResolutionError::Metadata(MetadataError::Transient) => {
                    TokenEndpointError::MetadataUnavailable
                }
                ResolutionError::Metadata(_) => {
                    TokenEndpointError::InvalidClient(QidError::Unauthorized {
                        message: "invalid client metadata".into(),
                    })
                }
                ResolutionError::Storage(e) => TokenEndpointError::Other(e),
            })?
    } else {
        None
    };
    let cimd = discovered.is_some();
    let client = match discovered {
        Some(client) => client,
        None => super::super::find_client_across_realms(state, effective_client_id)
            .await
            .map_err(|err| match err {
                QidError::Unauthorized { .. } => TokenEndpointError::InvalidClient(err),
                other => TokenEndpointError::Other(other),
            })?,
    };
    Ok((client, cimd))
}

/// Validate a presented DPoP proof against the client realm and return its
/// key thumbprint.
pub(super) fn dpop_confirmation_jkt<R: Repository>(
    state: &SharedState<R>,
    dpop_header: Option<&str>,
    realm_config: &qid_core::config::RealmConfig,
) -> Result<Option<String>, TokenEndpointError> {
    let Some(dpop) = dpop_header else {
        return Ok(None);
    };
    if !realm_config.protocols.oauth.dpop.enabled {
        return Err(QidError::BadRequest {
            message: "DPoP is disabled for client realm".to_string(),
        }
        .into());
    }
    let token = crate::dpop::extract_dpop_jkt(dpop)?;
    let htu = state.plan.public_base_url.trim_end_matches('/').to_string();
    let htu = format!("{htu}{}", state.paths.token);
    crate::dpop::validate_dpop_proof(
        &state.dpop_state,
        &token,
        "POST",
        &htu,
        required_dpop_nonce_for_realm(realm_config, &token)?.as_deref(),
        state.signer.as_ref(),
    )?;
    Ok(Some(crate::dpop::dpop_jkt_from_proof(&token)?))
}

/// Sender-constraint members bound into the issued token.
pub(super) fn confirmation_claims(
    dpop_jkt: Option<&str>,
    mtls_x5t_s256: Option<&str>,
) -> Option<serde_json::Value> {
    let mut cnf_claims = Map::new();
    if let Some(jkt) = dpop_jkt {
        cnf_claims.insert(
            "jkt".to_string(),
            serde_json::Value::String(jkt.to_string()),
        );
    }
    if let Some(x5t) = mtls_x5t_s256 {
        cnf_claims.insert(
            "x5t#S256".to_string(),
            serde_json::Value::String(x5t.to_string()),
        );
    }
    (!cnf_claims.is_empty()).then_some(serde_json::Value::Object(cnf_claims))
}

/// A supplied form client_id is untrusted routing: when it disagrees with
/// the authenticated client (Basic or private_key_jwt take precedence
/// over the form), fail before any device/CIBA grant is consumed, so one
/// confidential client cannot redeem another client's grant by naming it.
pub(super) fn reject_untrusted_client_id(
    req: &TokenRequest,
    client: &Client,
) -> Result<(), TokenEndpointError> {
    if matches!(
        req.grant_type.as_str(),
        "urn:ietf:params:oauth:grant-type:device_code" | "urn:openid:params:grant-type:ciba"
    ) {
        reject_client_id_mismatch(&client.client_id, req.client_id.as_deref())?;
    }
    Ok(())
}

pub(super) fn required_dpop_nonce_for_realm(
    realm: &qid_core::config::RealmConfig,
    dpop_proof: &str,
) -> QidResult<Option<String>> {
    if !realm.protocols.oauth.dpop.nonce {
        return Ok(None);
    }
    let nonce =
        crate::dpop::dpop_nonce_from_proof(dpop_proof)?.ok_or_else(|| QidError::DpopNonce {
            message: "DPoP proof nonce is required".to_string(),
        })?;
    Ok(Some(nonce))
}
