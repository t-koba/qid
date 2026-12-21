//! HTTP Negotiate endpoint for inbound Kerberos/SPNEGO federation.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header::AUTHORIZATION, header::WWW_AUTHENTICATE},
    response::{IntoResponse, Response},
};
use base64::{
    Engine,
    alphabet::STANDARD,
    engine::{
        DecodePaddingMode,
        general_purpose::{GeneralPurpose, GeneralPurposeConfig},
    },
};
use qid_core::state::SharedState;
use qid_storage::prelude::*;
use serde::Deserialize;
use std::{collections::BTreeMap, path::Path as FsPath, sync::Arc};

use crate::{
    ExternalIdentityClaims, HomeRealmDiscoveryRequest, InboundIdentityProvider,
    InboundProviderKind, kerberos_acceptor::accept_negotiate_token,
};

use super::{
    broker_login_error_response, broker_login_plan_error_response, exec_broker_login_plan,
    plan_broker_login, providers_from_config,
};

/// Accept both padded and unpadded standard base64 Negotiate tokens.
static NEGOTIATE_BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

#[derive(Debug, Deserialize)]
pub(crate) struct SpnegoNegotiateQuery {
    #[serde(default)]
    idp: Option<String>,
}

fn error_response(status: StatusCode, error: &'static str) -> Response {
    (status, Json(serde_json::json!({ "error": error }))).into_response()
}

/// Challenge the client without revealing why the token was rejected.
fn reject(error: &'static str) -> Response {
    let mut response = error_response(StatusCode::UNAUTHORIZED, error);
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Negotiate"));
    response
}

/// Add the acceptor's AP-REP so the client can verify mutual completion.
fn with_mutual_reply(mut response: Response, reply: Option<Vec<u8>>) -> Response {
    if let Some(reply) = reply {
        let value = format!("Negotiate {}", NEGOTIATE_BASE64.encode(reply));
        // The scheme and standard base64 are visible ASCII, so an acceptor
        // reply always yields a valid header; skip it if that invariant breaks
        // rather than emitting an unchecked value.
        if let Ok(value) = HeaderValue::from_str(&value) {
            response.headers_mut().insert(WWW_AUTHENTICATE, value);
        }
    }
    response
}

fn negotiate_token(headers: &HeaderMap, max_bytes: u64) -> Result<Vec<u8>, &'static str> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Err("negotiate_required");
    };
    if values.next().is_some() {
        return Err("negotiate_required");
    }
    let Ok(raw) = value.to_str() else {
        return Err("negotiate_required");
    };
    let Some((scheme, encoded)) = raw.split_once(' ') else {
        return Err("negotiate_required");
    };
    if !scheme.eq_ignore_ascii_case("Negotiate") || encoded.trim().is_empty() {
        return Err("negotiate_required");
    }
    // Bound the input before decoding so a large header cannot allocate a
    // proportionally large token.
    if encoded.len() as u128 > u128::from(max_bytes) * 4 / 3 + 4 {
        return Err("invalid_token");
    }
    let token = NEGOTIATE_BASE64
        .decode(encoded.as_bytes())
        .map_err(|_| "invalid_token")?;
    if token.is_empty() || token.len() as u64 > max_bytes {
        return Err("invalid_token");
    }
    Ok(token)
}

/// Validate one inbound Negotiate token and feed its identity through the
/// federation broker. Multi-leg SPNEGO is not supported: an incomplete
/// exchange fails closed, and no negotiation state is kept. On success the
/// acceptor's AP-REP is returned so the client can verify mutual completion.
pub async fn spnego_negotiate<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    Query(params): Query<SpnegoNegotiateQuery>,
    headers: HeaderMap,
) -> Response {
    let realm_config = match state.config.realms.iter().find(|r| r.id == realm) {
        Some(config) => config,
        None => return error_response(StatusCode::NOT_FOUND, "realm_not_found"),
    };
    if !realm_config.protocols.federation.enabled {
        return error_response(StatusCode::NOT_FOUND, "federation_disabled");
    }

    let providers = providers_from_config(&realm_config.protocols.federation.inbound_providers);
    let candidates: Vec<&InboundIdentityProvider> = providers
        .iter()
        .filter(|provider| {
            provider.enabled
                && provider.kind == InboundProviderKind::KerberosSpnego
                && params.idp.as_deref().is_none_or(|idp| provider.id == idp)
        })
        .collect();
    let provider = match candidates.as_slice() {
        [provider] => *provider,
        [] => return error_response(StatusCode::BAD_REQUEST, "provider_not_found"),
        _ => return error_response(StatusCode::BAD_REQUEST, "ambiguous_provider"),
    };
    let Some(kerberos) = &provider.kerberos_spnego else {
        return error_response(StatusCode::BAD_REQUEST, "kerberos_not_configured");
    };

    let token = match negotiate_token(&headers, kerberos.negotiate_token_max_bytes) {
        Ok(token) => token,
        Err(error) => return reject(error),
    };
    // The acceptor checks ticket, authenticator, time, replay, service and
    // client realm; its errors never leave this module.
    let accepted = match accept_negotiate_token(
        FsPath::new(&kerberos.keytab_path),
        kerberos.keytab_max_bytes,
        &kerberos.service_principal,
        &kerberos.realm,
        Arc::clone(&state.shared_cache),
        &token,
    ) {
        Ok(accepted) => accepted,
        Err(_) => return reject("ticket_rejected"),
    };
    let identity = accepted.identity;

    let claims = ExternalIdentityClaims {
        issuer: provider.issuer.clone(),
        subject: identity.client_principal.clone(),
        claims: BTreeMap::from([
            (
                "realm".to_string(),
                serde_json::Value::String(identity.client_realm),
            ),
            (
                "principal".to_string(),
                serde_json::Value::String(identity.client_principal),
            ),
        ]),
    };
    let plan = match plan_broker_login(
        state.repo.as_ref(),
        &realm,
        &provider.id,
        &providers,
        &HomeRealmDiscoveryRequest {
            idp_hint: Some(provider.id.clone()),
            login_hint: None,
            domain: None,
            social_provider: None,
        },
        &claims,
    )
    .await
    {
        Ok(plan) => plan,
        Err(error) => return broker_login_plan_error_response(error),
    };

    match exec_broker_login_plan(state.repo.as_ref(), &realm, &provider.id, &claims, &plan).await {
        Ok(uid) => with_mutual_reply(
            Json(serde_json::json!({
                "status": "linked",
                "provider": provider.id,
                "provider_kind": provider.kind.as_str(),
                "local_user_id": uid,
            }))
            .into_response(),
            accepted.reply,
        ),
        Err(error) => broker_login_error_response(error, "login_plan_execution_failed"),
    }
}

#[cfg(test)]
#[path = "spnego/tests.rs"]
mod tests;
