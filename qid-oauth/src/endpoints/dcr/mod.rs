use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use qid_core::oauth::{bearer_token, is_supported_grant_type};
use qid_core::web::JsonObject;
use qid_core::{
    config::{DynamicClientRegistrationConfig, RealmConfig},
    error::{QidError, QidResult},
    jwt::{Audience, JwtClaims},
    models::{Client, ClientType},
    plan::RuntimeRealm,
    state::SharedState,
    tenant::RealmId,
};
use qid_storage::{DcrInitialAccessTokenUse, prelude::*};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::Arc};

use super::{extract_basic_client_auth, oauth_feature_enabled, verify_client_secret};

#[derive(Debug, Deserialize)]
pub struct DynamicClientRegistrationRequest {
    pub client_id: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    // Recognize this metadata so registration cannot silently discard it.
    pub introspection_signed_response_alg: Option<String>,
    #[serde(default)]
    pub mtls_certificate_thumbprints: Vec<String>,
    #[serde(
        default = "qid_core::models::default_client_jwks",
        deserialize_with = "qid_core::web::deserialize_preserved_value"
    )]
    pub jwks: serde_json::Value,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub client_uri: Option<String>,
    #[serde(default)]
    pub logo_uri: Option<String>,
    #[serde(default)]
    pub contacts: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub default_max_age: Option<u64>,
    #[serde(default)]
    pub require_auth_time: bool,
    #[serde(default)]
    pub sector_identifier_uri: Option<String>,
    #[serde(default)]
    pub subject_type: Option<String>,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub backchannel_client_notification_endpoint: Option<String>,
    #[serde(default)]
    pub require_pushed_authorization_requests: bool,
}

#[derive(Debug, Serialize)]
pub struct DynamicClientRegistrationResponse {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id_issued_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_access_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_client_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<u64>,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub mtls_certificate_thumbprints: Vec<String>,
    pub jwks: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contacts: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_max_age: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_auth_time: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sector_identifier_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_client_notification_endpoint: Option<String>,
    pub require_pushed_authorization_requests: bool,
}

#[derive(Debug)]
struct DynamicClientMetadata {
    client_type: ClientType,
    auth_method: String,
    grant_types: Vec<String>,
}

mod admission;
mod context;
mod management;
use admission::validate_callback_destinations;
use context::resolve_registration_context;
pub use management::{
    dynamic_client_registration_delete, dynamic_client_registration_get,
    dynamic_client_registration_update,
};
use management::{validate_dynamic_client_metadata, validate_pairwise_membership};
use registration::{
    ensure_client_id_available, generated_client_secret, new_client_record, registration_response,
    reject_unsupported_par_metadata, requested_or_generated_client_id,
};
mod registration;

pub async fn dynamic_client_registration<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<DynamicClientRegistrationRequest>,
) -> Response {
    let (realm, token_use, open_registration_max_clients) =
        super::error_response_or_return!(resolve_registration_context(&state, &headers));
    let metadata = super::error_response_or_return!(validate_dynamic_client_metadata(&req));
    if let Some(response) = validate_callback_destinations(&state, &realm.id, &req) {
        return response;
    }
    if let Some(response) = reject_unsupported_par_metadata(&state, &realm.id, &req) {
        return response;
    }
    let client_id = requested_or_generated_client_id(&req);
    let generated_secret = generated_client_secret(&metadata);
    let client = new_client_record(
        &realm.id,
        client_id.clone(),
        &metadata,
        &req,
        generated_secret.as_deref(),
    );
    super::error_response_or_return!(validate_pairwise_membership(&state, &client));
    if let Err(error) = ensure_client_id_available(&state, &client).await {
        return qid_http::error_response(error);
    }
    let response = super::error_response_or_return!(registration_response(
        &state,
        &realm.issuer,
        client_id,
        &client,
        generated_secret,
        metadata,
        req,
    ));
    super::error_response_or_return!(
        state
            .repo
            .create_client_with_dcr_admission(&client, token_use, open_registration_max_clients)
            .await
    );
    Json(response).into_response()
}

#[cfg(test)]
mod tests;
