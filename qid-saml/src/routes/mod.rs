use axum::{
    Json, Router,
    extract::{Form, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use qid_core::{
    config::{PairwiseSubjectSecret, RealmConfig, SamlProtocolConfig, SamlServiceProviderConfig},
    models::{SamlPersistentNameIdBinding, Session, User},
    plan::RuntimeRealm,
    state::SharedState,
};
use qid_http::extract_cookie;
use qid_storage::prelude::*;
use std::sync::Arc;

use crate::{
    ARTIFACT_BINDING, EMAIL_NAME_ID_FORMAT, PERSISTENT_NAME_ID_FORMAT, SamlAssertionRequest,
    SamlAuthnRequest, SamlBrowserSubject, SamlIssuedResponse, SamlLogoutRequest,
    SamlPostBindingForm, SamlRelayStatePolicy, SamlServiceProviderMetadata, SamlSubject,
    bind_session_index_to_sp, build_assertion_request_from_authn, build_saml_logout_post_response,
    build_saml_logout_response, build_saml_post_response, build_saml_response,
    pairwise_secret_fingerprint, parse_post_binding_authn_request,
    parse_post_binding_logout_request, persistent_lookup_key, persistent_name_id_value,
    resolve_session_index_for_sp, service_provider_from_config, subject_from_browser_session,
    validate_authn_request_for_sp, validate_logout_request_for_sp,
};

mod metadata;
mod slo;
mod slo_initiate;
mod sso;

use metadata::metadata;
#[cfg(test)]
pub(crate) use metadata::metadata_name_id_formats;
use slo::slo;
use slo_initiate::{artifact_resolve, attribute_query, slo_initiate};
use sso::sso;

pub fn saml_routes<R: Repository>() -> Router<Arc<SharedState<R>>> {
    Router::new()
        .route("/saml/:realm/metadata", get(metadata::<R>))
        .route("/saml/:realm/attribute-query", post(attribute_query::<R>))
        .route("/saml/:realm/sso", post(sso::<R>))
        .route("/saml/:realm/slo", post(slo::<R>))
        .route("/saml/:realm/slo/initiate", get(slo_initiate::<R>))
        .route("/saml/:realm/artifact", post(artifact_resolve::<R>))
}

async fn revoke_logout_session<R: SessionRepository>(
    repo: &R,
    session_id: &str,
    validated_realm: &str,
) -> qid_core::error::QidResult<bool> {
    let realm_scope = Some(validated_realm);
    #[cfg(test)]
    logout_tests::record_revoke_scope(realm_scope);
    repo.revoke_session(session_id, realm_scope).await
}

fn saml_config_error(message: &str) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": message })),
    )
        .into_response()
}

fn load_session_index_key(
    config: &qid_core::config::SamlProtocolConfig,
) -> Result<Vec<u8>, String> {
    let path = config
        .idp_signing_key_pem_path
        .as_deref()
        .ok_or_else(|| "SAML SessionIndex binding requires idp_signing_key_pem_path".to_owned())?;
    std::fs::read(path).map_err(|err| format!("failed to read SAML IdP signing key: {err}"))
}

pub(crate) fn is_active_session_for_realm(session: &Session, realm: &str) -> bool {
    let now = qid_core::util::now_seconds();
    session.realm_id == realm
        && !session.revoked
        && session.idle_expires_at >= now
        && session.absolute_expires_at >= now
}

/// Bind the value just issued at SSO to the SP, subject and session. The
/// binding dies with the issuing session's absolute expiry; the writer also
/// sweeps expired rows before adding one, so no session scan happens at query
/// time. Failure fails SSO closed: an unresolvable NameID is never issued.
async fn record_persistent_name_id<R: Repository>(
    repo: &R,
    realm: &str,
    issuer: &str,
    sp_entity_id: &str,
    session: &Session,
    secret: &PairwiseSubjectSecret,
) -> qid_core::error::QidResult<()> {
    let name_id = persistent_name_id_value(issuer, &session.user_id, sp_entity_id, Some(secret))?;
    let now = qid_core::util::now_seconds();
    repo.cleanup_expired_saml_persistent_name_ids(now, 100)
        .await?;
    repo.store_saml_persistent_name_id(
        &SamlPersistentNameIdBinding {
            lookup_key: persistent_lookup_key(realm, sp_entity_id, &name_id),
            realm_id: realm.to_owned(),
            sp_entity_id: sp_entity_id.to_owned(),
            name_id,
            user_id: session.user_id.clone(),
            session_id: session.id.clone(),
            pairwise_secret_fingerprint: pairwise_secret_fingerprint(secret),
            created_at: now,
            expires_at: session.absolute_expires_at,
        },
        now,
    )
    .await
}

#[cfg(test)]
#[path = "../routes/tests.rs"]
mod tests;

#[cfg(test)]
mod attribute_query_tests;

#[cfg(test)]
mod artifact_tests;

#[cfg(test)]
mod logout_tests;
