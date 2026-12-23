use axum::http::{HeaderMap, Method};
use qid_core::{
    error::{QidError, QidResult},
    state::SharedState,
};
use qid_storage::prelude::*;
use std::collections::HashSet;
use std::sync::Arc;

use crate::bearer_token;

/// Shared bearer/audience/sender-constraint/scope gate for all three
/// credential issuance profiles (private, `jwt_vc_json`, `dc+sd-jwt`).
///
/// Decodes the access token, requires the realm-configured VC consumer
/// audience, enforces sender-constrained binding on
/// `POST {base}/vc/v1/credential`, and requires the `qid_identity` scope.
/// Semantics match the previously duplicated blocks exactly.
pub(super) async fn validate_credential_access_token<R: Repository>(
    state: &Arc<SharedState<R>>,
    headers: &HeaderMap,
) -> QidResult<qid_oauth::endpoints::DecodedAccessToken> {
    let token = bearer_token(headers)?;
    let decoded = qid_oauth::endpoints::decode_access_token(state, token)
        .await
        .map_err(|_| QidError::Unauthorized {
            message: "invalid credential access token".to_string(),
        })?;
    crate::require_target_audience(
        state
            .realm(&decoded.realm_id)
            .and_then(|realm| realm.vc_credential_audience.as_deref()),
        &decoded.aud,
    )?;
    let htu = format!(
        "{}/vc/v1/credential",
        state.plan.public_base_url.trim_end_matches('/')
    );
    qid_oauth::endpoints::enforce_sender_constrained_access_token(
        state,
        headers,
        &Method::POST,
        &htu,
        token,
        &decoded,
    )?;
    let scopes = decoded
        .scope
        .split(' ')
        .filter(|scope| !scope.is_empty())
        .collect::<HashSet<_>>();
    if !scopes.contains("qid_identity") {
        return Err(QidError::Unauthorized {
            message: "credential issuance requires qid_identity scope".to_string(),
        });
    }
    Ok(decoded)
}
