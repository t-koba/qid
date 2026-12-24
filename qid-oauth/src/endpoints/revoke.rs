use axum::{
    Form,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use qid_core::{
    error::{QidError, QidResult},
    jwt::JwtClaims,
    models::{Client, ClientType},
    state::SharedState,
};
use qid_storage::prelude::*;
use std::sync::Arc;

use super::{
    ClientCredentials, RevokeRequest, decode_opaque_access_token, extract_basic_client_auth,
    verify_client_secret,
};

pub async fn revoke<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Form(req): Form<RevokeRequest>,
) -> Response {
    match handle_revoke(&state, &headers, &req).await {
        Ok(revoked) => {
            if revoked {
                metrics::counter!("qid_token_revoked_total").increment(1);
            }
            axum::http::StatusCode::OK.into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

async fn handle_revoke<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    req: &RevokeRequest,
) -> QidResult<bool> {
    let client = authenticate_revocation_client(state, headers, req).await?;
    if !state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == client.realm_id)
        .is_some_and(|realm| realm.protocols.oauth.revocation.enabled)
    {
        return Err(QidError::BadRequest {
            message: "revocation is disabled".to_string(),
        });
    }
    // RFC 7009: hints are optional optimizations, never token-type restrictions.
    // Use the same lookup order for every hint, including unrecognized values.
    if let Some(jti) = decode_opaque_access_token(&req.token)
        && revoke_access_token_if_owned(state, jti, &client).await?
    {
        return Ok(true);
    }

    let data = match state.signer.decode_signature_only(&req.token) {
        Ok(data) => data,
        Err(_) => return Ok(false),
    };
    if let Some(jti) = data.claims.jti.as_deref()
        && revoke_access_token_if_owned(state, jti, &client).await?
    {
        return Ok(true);
    }
    revoke_refresh_token_family_if_owned(state, &data.claims, &client).await
}

async fn authenticate_revocation_client<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    req: &RevokeRequest,
) -> QidResult<Client> {
    let basic_client_auth = extract_basic_client_auth(headers)?;
    let credentials = ClientCredentials {
        client_assertion: None,
        asserted_client_id: None,
        basic: basic_client_auth.as_ref(),
        form_client_secret: req.client_secret.as_deref(),
        mtls_x5t_s256: None,
    };
    credentials.ensure_single_client_auth_method()?;
    let client_id = credentials
        .routed_client_id(req.client_id.as_deref())
        .ok_or_else(|| QidError::Unauthorized {
            message: "client_id is required for revocation".to_string(),
        })?;
    let client = super::find_client_across_realms_with_messages(
        state,
        client_id,
        "revocation client realm is ambiguous",
        "unknown client",
    )
    .await?;
    let used_auth_method = credentials.used_auth_method(&client);
    let presented_secret = credentials
        .basic
        .map(|auth| auth.client_secret.as_str())
        .or(req.client_secret.as_deref());
    match client.client_type {
        ClientType::Public => {
            if used_auth_method != "none" || client.token_endpoint_auth_method != "none" {
                return Err(QidError::Unauthorized {
                    message: "public revocation client must not use confidential authentication"
                        .to_string(),
                });
            }
        }
        ClientType::Confidential => {
            if client.token_endpoint_auth_method != used_auth_method {
                return Err(QidError::Unauthorized {
                    message: format!(
                        "revocation client must authenticate with {}",
                        client.token_endpoint_auth_method
                    ),
                });
            }
            if !matches!(
                used_auth_method,
                "client_secret_basic" | "client_secret_post"
            ) {
                return Err(QidError::Unauthorized {
                    message: "revocation client authentication method is not supported".to_string(),
                });
            }
            verify_client_secret(&client, presented_secret)?;
        }
    }
    Ok(client)
}

async fn revoke_access_token_if_owned<R: Repository>(
    state: &SharedState<R>,
    jti: &str,
    client: &Client,
) -> QidResult<bool> {
    let Some(record) = state.repo.get_access_token(jti).await? else {
        return Ok(false);
    };
    if record.client_id != client.client_id || record.realm_id != client.realm_id {
        tracing::info!(
            target: "audit",
            "token_revoke_owner_mismatch jti={} requested_by={}/{} actual_owner={}/{}",
            jti,
            client.realm_id,
            client.client_id,
            record.realm_id,
            record.client_id,
        );
        return Ok(false);
    }
    let repo = &*state.repo;
    #[cfg(test)]
    let repo = tests::ObservedTokens(repo);
    repo.revoke_access_token(jti, &client.realm_id).await?;
    Ok(true)
}

async fn revoke_refresh_token_family_if_owned<R: Repository>(
    state: &SharedState<R>,
    claims: &JwtClaims,
    client: &Client,
) -> QidResult<bool> {
    if !claims.aud_contains(&client.client_id) {
        return Ok(false);
    }
    let Some(family_id) = claims
        .extra
        .get("family_id")
        .and_then(|value| value.as_str())
    else {
        return Ok(false);
    };
    let Some(family) = state.repo.get_token_family(family_id).await? else {
        return Ok(false);
    };
    if family.client_id != client.client_id
        || family.realm_id != client.realm_id
        || !qid_core::oauth::client_registration_matches(
            family.client_registration_id.as_deref(),
            client,
        )
    {
        return Ok(false);
    }
    let repo = &*state.repo;
    #[cfg(test)]
    let repo = tests::ObservedTokens(repo);
    repo.revoke_token_family(family_id, &family.realm_id)
        .await?;
    Ok(true)
}

#[cfg(test)]
mod tests;
