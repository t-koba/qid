//! Opt-in OID4VP verifier request initiation and `request_uri` retrieval.
//!
//! The authenticated `POST /vc/v1/verifier/request` endpoint binds the
//! bearer token's realm and requester identity (`realm_id`, OAuth
//! `client_id`, `user_id`), requires only the realm's configured verifier
//! request audience (preserving sender-constrained checks), builds a signed
//! request object from the fixed realm config with fresh `state`/`nonce`,
//! parks it with the committed atomic session helper alongside a pending
//! result record sharing the session TTL, and returns a no-store HTTPS
//! `request_uri`, the exact wallet-facing `client_id`, plus the `state`
//! for easy correlation. Result creation
//! shares the session fate: if the pending record cannot be parked, the
//! session is removed and no `request_uri` is returned. The public
//! `GET /vc/v1/verifier/request/:state` endpoint checks the stored
//! session's realm binding against the enabled verifier config and serves
//! only the stored request object with `application/oauth-authz-req+jwt`
//! and no-store headers via non-consuming `peek_oid4vp_session`. No
//! `direct_post` response parsing happens here; verified claims are read
//! later through the authenticated result route, never from this endpoint.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use qid_core::{
    error::{QidError, QidResult},
    state::SharedState,
};
use qid_storage::prelude::*;
use std::sync::Arc;

use crate::oid4vp::{OID4VP_REQUEST_OBJECT_TYP, Oid4VpRequestParams, build_oid4vp_request_object};
use crate::oid4vp_result::{NewOid4VpResult, create_pending_oid4vp_result};
use crate::oid4vp_session::{
    NewOid4VpSession, create_oid4vp_session, delete_oid4vp_session, peek_oid4vp_session,
};
use crate::{bearer_token, error_response, require_target_audience};

fn missing_or_used() -> QidError {
    QidError::BadRequest {
        message: "OID4VP session is missing, expired, or already used".to_string(),
    }
}

fn verifier_disabled(realm_id: &str) -> QidError {
    QidError::NotFound {
        resource: format!("OID4VP verifier for realm {realm_id}"),
    }
}

fn bad_request(message: impl Into<String>) -> QidError {
    QidError::BadRequest {
        message: message.into(),
    }
}

/// Authenticated request initiation: bearer realm and requester binding,
/// request-audience gate, sender-constraint enforcement, signed request
/// object, atomic session plus pending-result park, no-store
/// `request_uri`, wallet-facing `client_id`, and `state` response.
pub(crate) async fn request_initiation_endpoint<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
) -> Response {
    match initiate_request(&state, &headers).await {
        Ok((request_uri, client_id, state_token)) => (
            StatusCode::OK,
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::PRAGMA, "no-cache"),
            ],
            Json(
                serde_json::json!({ "request_uri": request_uri, "client_id": client_id, "state": state_token }),
            ),
        )
            .into_response(),
        Err(error) => error_response(error),
    }
}

async fn initiate_request<R: Repository>(
    state: &Arc<SharedState<R>>,
    headers: &HeaderMap,
) -> QidResult<(String, String, String)> {
    let token = bearer_token(headers)?;
    let decoded = qid_oauth::endpoints::decode_access_token(state.as_ref(), token)
        .await
        .map_err(|_| QidError::Unauthorized {
            message: "invalid verifier request access token".to_string(),
        })?;
    let realm_config = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == decoded.realm_id)
        .ok_or_else(|| QidError::Unauthorized {
            message: "invalid verifier request access token".to_string(),
        })?;
    let verifier = &realm_config.protocols.vc.verifier;
    if !verifier.enabled {
        return Err(verifier_disabled(&decoded.realm_id));
    }
    let request_audience = verifier.request_audience.clone().unwrap_or_default();
    require_target_audience(Some(request_audience.as_str()), &decoded.aud).map_err(|_| {
        QidError::Unauthorized {
            message: "verifier request requires the configured request audience".to_string(),
        }
    })?;
    let htu = format!(
        "{}/vc/v1/verifier/request",
        state.plan.public_base_url.trim_end_matches('/')
    );
    qid_oauth::endpoints::enforce_sender_constrained_access_token(
        state.as_ref(),
        headers,
        &Method::POST,
        &htu,
        token,
        &decoded,
    )?;
    let signer = state
        .vc_verifier_signers
        .get(&decoded.realm_id)
        .ok_or_else(|| bad_request("VC verifier key is not configured for this realm"))?;
    let issuer_realm_id = verifier.issuer_realm_id.clone().unwrap_or_default();
    let trusted_issuer = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == issuer_realm_id)
        .map(|realm| realm.issuer.clone())
        .ok_or_else(|| bad_request("VC verifier issuer realm is not configured"))?;
    let vct = verifier.vct.clone().unwrap_or_default();
    let client_id = verifier.client_id.clone().unwrap_or_default();
    let response_uri = verifier.response_uri.clone().unwrap_or_default();
    let request_uri_base = verifier.request_uri_base.clone().unwrap_or_default();
    let client_metadata = verifier
        .client_metadata
        .clone()
        .unwrap_or(serde_json::Value::Null);
    let requested_claims = verifier.requested_claims.clone();
    let x5c = verifier.x5c.clone();
    let ttl = verifier.session_ttl_seconds.unwrap_or(0);
    if ttl == 0 {
        return Err(bad_request("VC verifier session TTL is malformed"));
    }
    let now = qid_core::util::now_seconds();
    let exp = now
        .checked_add(ttl)
        .ok_or_else(|| bad_request("VC verifier session TTL is malformed"))?;
    let params = NewOid4VpSession {
        realm_id: &decoded.realm_id,
        issuer: trusted_issuer.as_str(),
        vct: vct.as_str(),
        client_id: client_id.as_str(),
        requester_client_id: &decoded.client_id,
        requester_user_id: &decoded.user_id,
        exp,
        requested_claims: requested_claims.as_slice(),
    };
    let tokens = create_oid4vp_session(
        state.shared_cache.as_ref(),
        &params,
        ttl,
        |fresh_state, fresh_nonce| {
            build_oid4vp_request_object(
                signer.as_ref(),
                &Oid4VpRequestParams {
                    vct: vct.as_str(),
                    client_id: client_id.as_str(),
                    response_uri: response_uri.as_str(),
                    state: fresh_state,
                    nonce: fresh_nonce,
                    client_metadata: client_metadata.clone(),
                    requested_claims: requested_claims.as_slice(),
                    iat: now,
                    exp,
                    x5c: x5c.as_slice(),
                },
            )
        },
    )?;
    let result_params = NewOid4VpResult {
        realm_id: &decoded.realm_id,
        requester_client_id: &decoded.client_id,
        requester_user_id: &decoded.user_id,
        requested_claims: requested_claims.as_slice(),
        exp,
    };
    if exp <= qid_core::util::now_seconds() {
        delete_oid4vp_session(state.shared_cache.as_ref(), &tokens.state);
        return Err(bad_request("VC verifier session expired during creation"));
    }
    if let Err(error) = create_pending_oid4vp_result(
        state.shared_cache.as_ref(),
        &tokens.state,
        &result_params,
        ttl,
    ) {
        delete_oid4vp_session(state.shared_cache.as_ref(), &tokens.state);
        return Err(error);
    }
    Ok((
        format!(
            "{}/{}",
            request_uri_base.trim_end_matches('/'),
            tokens.state
        ),
        client_id,
        tokens.state,
    ))
}

/// Public request-object retrieval: validates the state token, resolves the
/// stored session's realm binding against the enabled verifier config, and
/// serves only the stored request object without consuming it.
pub(crate) async fn request_object_endpoint<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(state_param): Path<String>,
) -> Response {
    match serve_request_object(&state, &state_param) {
        Ok(request_object) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, OID4VP_REQUEST_OBJECT_TYP_JWT),
                (header::CACHE_CONTROL, "no-store"),
                (header::PRAGMA, "no-cache"),
            ],
            request_object,
        )
            .into_response(),
        Err(error) => error_response(error),
    }
}

const OID4VP_REQUEST_OBJECT_TYP_JWT: &str = "application/oauth-authz-req+jwt";

fn serve_request_object<R: Repository>(
    state: &Arc<SharedState<R>>,
    state_param: &str,
) -> QidResult<String> {
    let session = peek_oid4vp_session(state.shared_cache.as_ref(), state_param)
        .map_err(|_| missing_or_used())?;
    if session.exp <= qid_core::util::now_seconds()
        || !crate::oid4vp_result::has_pending_oid4vp_result(
            state.shared_cache.as_ref(),
            state_param,
            &session,
        )
    {
        // A finalized, missing or mismatched result means this request cannot
        // complete; do not serve a request object that could not be committed.
        return Err(missing_or_used());
    }
    let realm_config = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == session.realm_id)
        .ok_or_else(missing_or_used)?;
    let verifier = &realm_config.protocols.vc.verifier;
    if !verifier.enabled {
        return Err(missing_or_used());
    }
    let issuer_realm_id = verifier.issuer_realm_id.clone().unwrap_or_default();
    let trusted_issuer = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == issuer_realm_id)
        .map(|realm| realm.issuer.clone())
        .ok_or_else(missing_or_used)?;
    let matches_config = session.issuer == trusted_issuer
        && Some(session.vct.as_str()) == verifier.vct.as_deref()
        && Some(session.client_id.as_str()) == verifier.client_id.as_deref()
        && session.requested_claims == verifier.requested_claims;
    if !matches_config {
        return Err(missing_or_used());
    }
    if session.request_object.is_empty() {
        return Err(missing_or_used());
    }
    // The stored object was built by `build_oid4vp_request_object`, whose
    // header `typ` is `oauth-authz-req+jwt`; the content type above names
    // that representation. Keep this unit free of response parsing: the
    // object is served verbatim.
    let _ = OID4VP_REQUEST_OBJECT_TYP;
    Ok(session.request_object)
}
