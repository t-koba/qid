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
use serde::Deserialize;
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

/// NameID formats advertised in realm metadata. Email is always supported;
/// persistent is advertised when a configured SP can request it and the realm
/// has a usable secret to key the pairwise value.
fn metadata_name_id_formats(
    providers: &[SamlServiceProviderConfig],
    pairwise_secret: Option<&PairwiseSubjectSecret>,
) -> Vec<&'static str> {
    let mut formats = vec![EMAIL_NAME_ID_FORMAT];
    let persistent_supported = pairwise_secret.is_some_and(|secret| {
        secret.as_bytes().len() >= qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES
    });
    if persistent_supported
        && providers.iter().any(|sp| {
            sp.name_id_formats
                .iter()
                .any(|format| format == PERSISTENT_NAME_ID_FORMAT)
        })
    {
        formats.push(PERSISTENT_NAME_ID_FORMAT);
    }
    formats
}

async fn metadata<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
) -> Response {
    let Some(realm_config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return (StatusCode::NOT_FOUND, "realm not found").into_response();
    };
    if !realm_config.protocols.saml.enabled {
        return (StatusCode::NOT_FOUND, "saml disabled").into_response();
    }

    let entity_id = &realm_config.issuer;
    let sso_url = format!(
        "{}/saml/{}/sso",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(&realm)
    );
    let slo_url = format!(
        "{}/saml/{}/slo",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(&realm)
    );
    let artifact_url = format!(
        "{}/saml/{}/artifact",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(&realm),
    );
    let metadata_id = format!("metadata-{}", ulid::Ulid::new());
    let name_id_formats = metadata_name_id_formats(
        &realm_config.protocols.saml.service_providers,
        realm_config.pairwise_subject_secret.as_ref(),
    )
    .iter()
    .map(|format| format!("    <NameIDFormat>{format}</NameIDFormat>"))
    .collect::<Vec<_>>()
    .join("\n");
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" ID="{metadata_id}" entityID="{entity_id}">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAuthnRequestsSigned="true">
{name_id_formats}
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{sso_url}"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact" Location="{sso_url}"/>
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{slo_url}"/>
    <ArtifactResolutionService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="{artifact_url}" index="0"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#
    );
    if realm_config.protocols.saml.sign_metadata {
        let key_path = match realm_config
            .protocols
            .saml
            .idp_signing_key_pem_path
            .as_deref()
        {
            Some(path) => path,
            None => {
                return saml_config_error(
                    "SAML metadata signing requires idp_signing_key_pem_path",
                );
            }
        };
        let private_key_pem = match std::fs::read(key_path) {
            Ok(key) => key,
            Err(e) => {
                return saml_config_error(&format!(
                    "failed to read SAML metadata signing key: {e}"
                ));
            }
        };
        match crate::xmldsig::sign_saml_document_with_key(
            &xml,
            crate::xmldsig::SamlSigningElement::EntityDescriptor,
            &metadata_id,
            crate::xmldsig::SamlXmlSignatureAlgorithm::RsaSha256,
            &private_key_pem,
        ) {
            Ok(signed) => xml = signed,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": "metadata_signing_failed",
                        "message": e.to_string(),
                    })),
                )
                    .into_response();
            }
        }
    }
    (
        [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
        xml,
    )
        .into_response()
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

async fn sso<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Form(form): Form<SamlPostBindingForm>,
) -> Result<Response, Response> {
    let Some(realm_config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return Err((StatusCode::NOT_FOUND, "realm not found").into_response());
    };
    if realm_config.protocols.saml.enabled {
        let expected_destination = sso_expected_destination(&state, &realm);
        let req = parse_sso_authn_request(&form)?;
        let sp_config = resolve_sso_service_provider(realm_config, &req)?;
        let sp = service_provider_from_config(sp_config);
        validate_sso_authn_request(&req, &sp, &expected_destination)?;
        let runtime_realm = resolve_sso_runtime_realm(&state, &realm)?;
        let session_id =
            require_sso_session_cookie(&headers, &runtime_realm.browser_session.cookie_name, &req)?;
        let session = load_sso_session(&state, &session_id, &realm, &req).await?;
        let user = load_sso_user(&state, &session, &req).await?;
        let private_key_pem = load_sso_signing_key(&realm_config.protocols.saml)?;
        let session_index = bind_sso_session_index(&session_id, &sp, &private_key_pem)?;
        let issued_session = session.clone();
        let subject = sso_subject(session, user);
        let assertion_req =
            build_sso_assertion_request(&req, &sp, realm_config, subject, session_index)?;
        let issued = build_sso_issued_response(&assertion_req, realm_config)?;
        record_sso_persistent_name_id(
            &state,
            &realm,
            realm_config,
            &sp,
            &issued_session,
            &assertion_req,
        )
        .await?;
        let should_sign = sso_should_sign(realm_config, &sp);
        let issued = sign_sso_assertion(issued, &sp, should_sign, &private_key_pem)?;
        let issued = encrypt_sso_assertion(issued, realm_config, sp_config)?;
        let issued = sign_sso_response(issued, should_sign, &private_key_pem)?;
        deliver_sso_response(&issued, &req, &sp, &realm, realm_config)
    } else {
        Ok((StatusCode::NOT_FOUND, "saml disabled").into_response())
    }
}

fn sso_expected_destination<R: Repository>(state: &SharedState<R>, realm: &str) -> String {
    format!(
        "{}/saml/{}/sso",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(realm)
    )
}

#[allow(clippy::result_large_err)]
fn parse_sso_authn_request(form: &SamlPostBindingForm) -> Result<SamlAuthnRequest, Response> {
    parse_post_binding_authn_request(form, &SamlRelayStatePolicy::default()).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_saml_request",
                "message": err.to_string(),
            })),
        )
            .into_response()
    })
}

#[allow(clippy::result_large_err)]
fn resolve_sso_service_provider<'a>(
    realm_config: &'a RealmConfig,
    req: &SamlAuthnRequest,
) -> Result<&'a SamlServiceProviderConfig, Response> {
    let Some(sp_config) = realm_config
        .protocols
        .saml
        .service_providers
        .iter()
        .find(|sp| sp.entity_id == req.issuer)
    else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "untrusted_saml_service_provider",
                "message": "SAML AuthnRequest issuer is not configured for this realm",
                "request_id": req.id.as_str(),
                "issuer": req.issuer.as_str(),
            })),
        )
            .into_response());
    };
    Ok(sp_config)
}

#[allow(clippy::result_large_err)]
fn validate_sso_authn_request(
    req: &SamlAuthnRequest,
    sp: &SamlServiceProviderMetadata,
    expected_destination: &str,
) -> Result<(), Response> {
    if let Err(err) = validate_authn_request_for_sp(req, sp, Some(expected_destination)) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_saml_request",
                "message": err.to_string(),
                "request_id": req.id.as_str(),
                "issuer": req.issuer.as_str(),
            })),
        )
            .into_response());
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn resolve_sso_runtime_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm: &str,
) -> Result<&'a RuntimeRealm, Response> {
    let Some(runtime_realm) = state.realm(realm) else {
        return Err((StatusCode::NOT_FOUND, "realm not found").into_response());
    };
    Ok(runtime_realm)
}

#[allow(clippy::result_large_err)]
fn require_sso_session_cookie(
    headers: &HeaderMap,
    cookie_name: &str,
    req: &SamlAuthnRequest,
) -> Result<String, Response> {
    let Some(session_id) = extract_cookie(headers, cookie_name) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "saml_authentication_required",
                "message": "SAML SSO requires an authenticated browser session",
                "request_id": req.id.as_str(),
                "issuer": req.issuer.as_str(),
            })),
        )
            .into_response());
    };
    Ok(session_id)
}

async fn load_sso_session<R: Repository>(
    state: &SharedState<R>,
    session_id: &str,
    realm: &str,
    req: &SamlAuthnRequest,
) -> Result<Session, Response> {
    match state.repo.get_session(session_id).await {
        Ok(Some(session)) if is_active_session_for_realm(&session, realm) => Ok(session),
        Ok(_) => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "saml_authentication_required",
                "message": "SAML SSO session is invalid or expired",
                "request_id": req.id.as_str(),
                "issuer": req.issuer.as_str(),
            })),
        )
            .into_response()),
        Err(err) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "saml_session_lookup_failed",
                "message": err.to_string(),
            })),
        )
            .into_response()),
    }
}

async fn load_sso_user<R: Repository>(
    state: &SharedState<R>,
    session: &Session,
    req: &SamlAuthnRequest,
) -> Result<User, Response> {
    match state.repo.get_user_by_id(&session.user_id).await {
        Ok(Some(user)) => Ok(user),
        Ok(None) => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "saml_authentication_required",
                "message": "SAML SSO session subject no longer exists",
                "request_id": req.id.as_str(),
                "issuer": req.issuer.as_str(),
            })),
        )
            .into_response()),
        Err(err) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "saml_user_lookup_failed",
                "message": err.to_string(),
            })),
        )
            .into_response()),
    }
}

#[allow(clippy::result_large_err)]
fn load_sso_signing_key(config: &SamlProtocolConfig) -> Result<Vec<u8>, Response> {
    match load_session_index_key(config) {
        Ok(key) => Ok(key),
        Err(message) => Err(saml_config_error(&message)),
    }
}

#[allow(clippy::result_large_err)]
fn bind_sso_session_index(
    session_id: &str,
    sp: &SamlServiceProviderMetadata,
    private_key_pem: &[u8],
) -> Result<String, Response> {
    match bind_session_index_to_sp(session_id, &sp.entity_id, private_key_pem) {
        Ok(index) => Ok(index),
        Err(err) => Err(saml_config_error(&err.to_string())),
    }
}

fn sso_subject(session: Session, user: User) -> SamlSubject {
    subject_from_browser_session(&SamlBrowserSubject { session, user })
}

#[allow(clippy::result_large_err)]
fn build_sso_assertion_request(
    req: &SamlAuthnRequest,
    sp: &SamlServiceProviderMetadata,
    realm_config: &RealmConfig,
    subject: SamlSubject,
    session_index: String,
) -> Result<SamlAssertionRequest, Response> {
    build_assertion_request_from_authn(
        req,
        sp,
        &realm_config.issuer,
        subject,
        qid_core::util::now_seconds(),
        300,
        Some(session_index),
    )
    .map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_saml_request",
                "message": err.to_string(),
            })),
        )
            .into_response()
    })
}

#[allow(clippy::result_large_err)]
fn build_sso_issued_response(
    assertion_req: &SamlAssertionRequest,
    realm_config: &RealmConfig,
) -> Result<SamlIssuedResponse, Response> {
    match build_saml_response(assertion_req, realm_config.pairwise_subject_secret.as_ref()) {
        Ok(issued) => {
            metrics::counter!("qid_saml_assertions_issued_total").increment(1);
            Ok(issued)
        }
        Err(err) => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "saml_response_failed",
                "message": err.to_string(),
            })),
        )
            .into_response()),
    }
}

async fn record_sso_persistent_name_id<R: Repository>(
    state: &SharedState<R>,
    realm: &str,
    realm_config: &RealmConfig,
    sp: &SamlServiceProviderMetadata,
    issued_session: &Session,
    assertion_req: &SamlAssertionRequest,
) -> Result<(), Response> {
    if assertion_req.name_id_format == PERSISTENT_NAME_ID_FORMAT {
        let secret = realm_config
            .pairwise_subject_secret
            .as_ref()
            .filter(|secret| {
                secret.as_bytes().len() >= qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES
            });
        let Some(secret) = secret else {
            return Err(saml_config_error(
                "SAML persistent NameID requires a usable pairwise secret",
            ));
        };
        if record_persistent_name_id(
            state.repo.as_ref(),
            realm,
            &realm_config.issuer,
            &sp.entity_id,
            issued_session,
            secret,
        )
        .await
        .is_err()
        {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "saml_persistent_binding_failed",
                    "message": "unable to record the issued persistent NameID",
                })),
            )
                .into_response());
        }
    }
    Ok(())
}

fn sso_should_sign(realm_config: &RealmConfig, sp: &SamlServiceProviderMetadata) -> bool {
    realm_config.protocols.saml.sign_assertions || sp.want_assertions_signed
}

#[allow(clippy::result_large_err)]
fn sign_sso_assertion(
    issued: SamlIssuedResponse,
    sp: &SamlServiceProviderMetadata,
    should_sign: bool,
    private_key_pem: &[u8],
) -> Result<SamlIssuedResponse, Response> {
    if should_sign {
        match crate::signature::sign_saml_response_with_key(
            &issued,
            sp,
            &crate::SamlSigningPolicy {
                sign_response: false,
                sign_assertion: true,
            },
            private_key_pem,
            crate::xmldsig::SamlXmlSignatureAlgorithm::RsaSha256,
        ) {
            Ok(signed) => Ok(signed),
            Err(err) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "saml_signing_failed",
                    "message": err.to_string(),
                })),
            )
                .into_response()),
        }
    } else {
        Ok(issued)
    }
}

#[allow(clippy::result_large_err)]
fn encrypt_sso_assertion(
    issued: SamlIssuedResponse,
    realm_config: &RealmConfig,
    sp_config: &SamlServiceProviderConfig,
) -> Result<SamlIssuedResponse, Response> {
    if realm_config.protocols.saml.encrypt_assertions.as_deref() == Some("required")
        || realm_config.protocols.saml.encrypt_assertions.as_deref() == Some("optional")
    {
        if let Some(encryption_cert) = sp_config.encryption_certificates.first() {
            match crate::encryption::encrypt_saml_response(&issued, encryption_cert) {
                Ok(encrypted) => Ok(encrypted),
                Err(err) => {
                    if realm_config.protocols.saml.encrypt_assertions.as_deref() == Some("required")
                    {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({
                                "error": "saml_encryption_failed",
                                "message": err.to_string(),
                            })),
                        )
                            .into_response());
                    }
                    tracing::warn!(
                        "SAML assertion encryption failed for SP {}: {err}",
                        sp_config.entity_id
                    );
                    Ok(issued)
                }
            }
        } else {
            if realm_config.protocols.saml.encrypt_assertions.as_deref() == Some("required") {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "saml_encryption_required",
                        "message": "SAML encrypted assertion requires SP encryption certificate"
                    })),
                )
                    .into_response());
            }
            Ok(issued)
        }
    } else {
        Ok(issued)
    }
}

#[allow(clippy::result_large_err)]
fn sign_sso_response(
    issued: SamlIssuedResponse,
    should_sign: bool,
    private_key_pem: &[u8],
) -> Result<SamlIssuedResponse, Response> {
    if should_sign {
        match crate::xmldsig::sign_saml_document_with_key(
            &issued.xml,
            crate::xmldsig::SamlSigningElement::Response,
            &issued.response_id,
            crate::xmldsig::SamlXmlSignatureAlgorithm::RsaSha256,
            private_key_pem,
        ) {
            Ok(xml) => Ok(crate::SamlIssuedResponse { xml, ..issued }),
            Err(err) => Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "saml_signing_failed",
                    "message": err.to_string(),
                })),
            )
                .into_response()),
        }
    } else {
        Ok(issued)
    }
}

#[allow(clippy::result_large_err)]
fn deliver_sso_response(
    issued: &SamlIssuedResponse,
    req: &SamlAuthnRequest,
    sp: &SamlServiceProviderMetadata,
    realm: &str,
    realm_config: &RealmConfig,
) -> Result<Response, Response> {
    if req.protocol_binding.as_deref() == Some(ARTIFACT_BINDING) {
        let artifact = crate::artifact::store_artifact(
            &issued.xml,
            300,
            realm,
            &sp.entity_id,
            &realm_config.issuer,
        )
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "saml_artifact_store_failed",
                    "message": err.message(),
                })),
            )
                .into_response()
        })?;
        let redirect = format!(
            "{}?SAMLart={}&RelayState={}",
            sp.acs_url,
            urlencoding::encode(&artifact.artifact),
            req.relay_state
                .as_deref()
                .map(urlencoding::encode)
                .unwrap_or_default(),
        );
        Ok((
            StatusCode::SEE_OTHER,
            [(header::LOCATION, redirect.as_str())],
        )
            .into_response())
    } else {
        let post_response =
            build_saml_post_response(issued, &sp.acs_url, req.relay_state.as_deref());
        Ok((
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            post_response.html,
        )
            .into_response())
    }
}

async fn slo<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    Form(form): Form<SamlPostBindingForm>,
) -> Response {
    let realm_config = match slo_realm(&state, &realm) {
        Ok(realm_config) => realm_config,
        Err(response) => return response,
    };
    let expected_destination = slo_expected_destination(&state, &realm);
    let req = match parse_slo_logout_request(&form) {
        Ok(req) => req,
        Err(response) => return response,
    };
    let sp_config = match resolve_slo_service_provider(realm_config, &req) {
        Ok(sp_config) => sp_config,
        Err(response) => return response,
    };
    let sp = service_provider_from_config(sp_config);
    if let Err(response) = validate_slo_logout_request(&req, &sp, &expected_destination) {
        return response;
    }
    let private_key_pem = match load_sso_signing_key(&realm_config.protocols.saml) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let name_id = match require_slo_name_id(&req) {
        Ok(name_id) => name_id,
        Err(response) => return response,
    };
    let realm_id = qid_core::tenant::RealmId::from(realm.as_str());
    let selected_sessions =
        match select_slo_sessions(&state, &req, &sp, &private_key_pem, &realm).await {
            Ok(sessions) => sessions,
            Err(response) => return response,
        };
    if let Err(response) = verify_slo_subject(
        &state,
        &req,
        &sp,
        realm_config,
        &realm,
        &realm_id,
        name_id,
        &selected_sessions,
    )
    .await
    {
        return response;
    }
    let revoked_sessions = revoked_session_ids(selected_sessions);
    if let Err(response) = revoke_slo_sessions(&state, &revoked_sessions, &realm).await {
        return response;
    }
    if let Some(response) = build_slo_sp_response(&req, &sp, realm_config) {
        return response;
    }
    slo_received_response(&req, revoked_sessions)
}

#[allow(clippy::result_large_err)]
fn slo_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm: &str,
) -> Result<&'a RealmConfig, Response> {
    let Some(realm_config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return Err((StatusCode::NOT_FOUND, "realm not found").into_response());
    };
    if !realm_config.protocols.saml.enabled {
        return Err((StatusCode::NOT_FOUND, "saml disabled").into_response());
    }
    Ok(realm_config)
}

fn slo_expected_destination<R: Repository>(state: &SharedState<R>, realm: &str) -> String {
    format!(
        "{}/saml/{}/slo",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(realm)
    )
}

#[allow(clippy::result_large_err)]
fn parse_slo_logout_request(form: &SamlPostBindingForm) -> Result<SamlLogoutRequest, Response> {
    parse_post_binding_logout_request(form, &SamlRelayStatePolicy::default()).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_saml_logout_request",
                "message": err.to_string(),
            })),
        )
            .into_response()
    })
}

#[allow(clippy::result_large_err)]
fn resolve_slo_service_provider<'a>(
    realm_config: &'a RealmConfig,
    req: &SamlLogoutRequest,
) -> Result<&'a SamlServiceProviderConfig, Response> {
    let Some(sp_config) = realm_config
        .protocols
        .saml
        .service_providers
        .iter()
        .find(|sp| sp.entity_id == req.issuer)
    else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "untrusted_saml_service_provider",
                "message": "SAML LogoutRequest issuer is not configured for this realm",
                "request_id": req.id,
                "issuer": req.issuer,
            })),
        )
            .into_response());
    };
    Ok(sp_config)
}

#[allow(clippy::result_large_err)]
fn validate_slo_logout_request(
    req: &SamlLogoutRequest,
    sp: &SamlServiceProviderMetadata,
    expected_destination: &str,
) -> Result<(), Response> {
    if let Err(err) = validate_logout_request_for_sp(req, sp, Some(expected_destination)) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_saml_logout_request",
                "message": err.to_string(),
                "request_id": req.id,
                "issuer": req.issuer,
            })),
        )
            .into_response());
    }
    Ok(())
}

fn invalid_logout_subject() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "invalid_saml_logout_subject",
            "message": "SAML LogoutRequest NameID must identify the selected sessions' subject",
        })),
    )
        .into_response()
}

#[allow(clippy::result_large_err)]
fn require_slo_name_id(req: &SamlLogoutRequest) -> Result<&str, Response> {
    let Some(name_id) = req.name_id.as_deref().filter(|name| !name.is_empty()) else {
        return Err(invalid_logout_subject());
    };
    Ok(name_id)
}

#[allow(clippy::result_large_err)]
async fn select_slo_sessions<R: Repository>(
    state: &SharedState<R>,
    req: &SamlLogoutRequest,
    sp: &SamlServiceProviderMetadata,
    private_key_pem: &[u8],
    realm: &str,
) -> Result<Vec<(String, String)>, Response> {
    // A persistent NameID is not invertible. Resolve the signed, SP-bound
    // SessionIndexes first so the subject comes from the selected sessions,
    // never from a scan of realm users or from the NameID text itself.
    let mut selected_sessions = Vec::new();
    for session_index in &req.session_indexes {
        let Some(session_id) =
            resolve_session_index_for_sp(session_index, &sp.entity_id, private_key_pem)
        else {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid_saml_logout_session_index",
                    "message": "SAML SessionIndex must be bound to the requesting SP",
                })),
            )
                .into_response());
        };
        match state.repo.get_session(&session_id).await {
            Ok(Some(session)) if session.realm_id == realm => {
                if selected_sessions
                    .first()
                    .is_some_and(|(_, user_id): &(String, String)| *user_id != session.user_id)
                {
                    return Err(invalid_logout_subject());
                }
                selected_sessions.push((session_id, session.user_id));
            }
            Ok(_) => {}
            Err(err) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": "saml_logout_lookup_failed",
                        "message": err.to_string(),
                    })),
                )
                    .into_response());
            }
        }
    }
    Ok(selected_sessions)
}

#[allow(clippy::result_large_err, clippy::too_many_arguments)]
async fn verify_slo_subject<R: Repository>(
    state: &SharedState<R>,
    req: &SamlLogoutRequest,
    sp: &SamlServiceProviderMetadata,
    realm_config: &RealmConfig,
    realm: &str,
    realm_id: &qid_core::tenant::RealmId,
    name_id: &str,
    selected_sessions: &[(String, String)],
) -> Result<(), Response> {
    if req.name_id_format.as_deref() == Some(crate::PERSISTENT_NAME_ID_FORMAT) {
        verify_slo_persistent_subject(realm_config, sp, name_id, selected_sessions)
    } else {
        verify_slo_user_subject(state, req, realm, realm_id, name_id, selected_sessions).await
    }
}

#[allow(clippy::result_large_err)]
fn verify_slo_persistent_subject(
    realm_config: &RealmConfig,
    sp: &SamlServiceProviderMetadata,
    name_id: &str,
    selected_sessions: &[(String, String)],
) -> Result<(), Response> {
    // Every selected session belongs to one subject; its pairwise value
    // must equal the supplied NameID, compared without early exit.
    let Some((_, user_id)) = selected_sessions.first() else {
        return Err(invalid_logout_subject());
    };
    let expected = match persistent_name_id_value(
        &realm_config.issuer,
        user_id,
        &sp.entity_id,
        realm_config.pairwise_subject_secret.as_ref(),
    ) {
        Ok(expected) => expected,
        Err(err) => return Err(saml_config_error(&err.to_string())),
    };
    if !qid_core::util::constant_time_eq(name_id.as_bytes(), expected.as_bytes()) {
        return Err(invalid_logout_subject());
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
async fn verify_slo_user_subject<R: Repository>(
    state: &SharedState<R>,
    req: &SamlLogoutRequest,
    realm: &str,
    realm_id: &qid_core::tenant::RealmId,
    name_id: &str,
    selected_sessions: &[(String, String)],
) -> Result<(), Response> {
    // Email NameIDs carry email; unformatted NameIDs carry the user id.
    let user = match req.name_id_format.as_deref() {
        Some(EMAIL_NAME_ID_FORMAT) => state.repo.get_user_by_email(realm_id, name_id).await,
        None => state.repo.get_user_by_id_in_realm(realm_id, name_id).await,
        Some(_) => return Err(invalid_logout_subject()),
    };
    let user = match user {
        Ok(Some(user)) if user.realm_id == realm => user,
        Ok(_) => return Err(invalid_logout_subject()),
        Err(err) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "saml_logout_lookup_failed",
                    "message": err.to_string(),
                })),
            )
                .into_response());
        }
    };
    if selected_sessions
        .iter()
        .any(|(_, user_id)| *user_id != user.id)
    {
        return Err(invalid_logout_subject());
    }
    Ok(())
}

fn revoked_session_ids(selected_sessions: Vec<(String, String)>) -> Vec<String> {
    selected_sessions
        .into_iter()
        .map(|(session_id, _)| session_id)
        .collect()
}

#[allow(clippy::result_large_err)]
async fn revoke_slo_sessions<R: Repository>(
    state: &SharedState<R>,
    revoked_sessions: &[String],
    realm: &str,
) -> Result<(), Response> {
    for session_id in revoked_sessions {
        if let Err(err) = revoke_logout_session(state.repo.as_ref(), session_id, realm).await {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "saml_logout_failed",
                    "message": err.to_string(),
                })),
            )
                .into_response());
        }
    }
    Ok(())
}

fn build_slo_sp_response(
    req: &SamlLogoutRequest,
    sp: &SamlServiceProviderMetadata,
    realm_config: &RealmConfig,
) -> Option<Response> {
    let slo_url = sp.slo_url.as_ref()?;
    let issued = match build_saml_logout_response(
        &realm_config.issuer,
        slo_url,
        &req.id,
        qid_core::util::now_seconds(),
    ) {
        Ok(issued) => issued,
        Err(err) => {
            return Some(
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "saml_logout_response_failed",
                        "message": err.to_string(),
                    })),
                )
                    .into_response(),
            );
        }
    };
    let post_response =
        build_saml_logout_post_response(&issued, slo_url, req.relay_state.as_deref());
    Some(
        (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            post_response.html,
        )
            .into_response(),
    )
}

fn slo_received_response(req: &SamlLogoutRequest, revoked_sessions: Vec<String>) -> Response {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "result": "logout_received",
            "request_id": req.id,
            "issuer": req.issuer,
            "name_id": req.name_id,
            "revoked_sessions": revoked_sessions,
            "response": "no_sp_slo_url",
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct SloInitiateQuery {
    #[serde(default)]
    redirect_uri: Option<String>,
}

async fn slo_initiate<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Query(query): Query<SloInitiateQuery>,
) -> Response {
    let realm_config = match slo_realm_config(&state, &realm) {
        Ok(realm_config) => realm_config,
        Err(response) => return response,
    };
    if let Err(response) = require_saml_enabled(realm_config) {
        return response;
    }
    let runtime_realm = match slo_runtime_realm(&state, &realm) {
        Ok(runtime_realm) => runtime_realm,
        Err(response) => return response,
    };
    let session_id = match slo_session_cookie_id(&headers, runtime_realm) {
        Ok(session_id) => session_id,
        Err(response) => return response,
    };
    if let Err(response) =
        validate_slo_redirect_uri(state.repo.as_ref(), &realm, query.redirect_uri.as_deref()).await
    {
        return response;
    }
    let session = match slo_session(state.repo.as_ref(), &session_id, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    if let Err(response) = revoke_slo_session(state.repo.as_ref(), &session.id, &realm).await {
        return response;
    }
    if let Some(response) = slo_requested_redirect(query.redirect_uri.as_deref()) {
        return response;
    }
    if let Some(response) = slo_sp_redirect(realm_config) {
        return response;
    }
    slo_logged_out_response(session)
}

/// Finds the configured realm for a SAML SLO initiation, or the 404 response.
#[allow(clippy::result_large_err)]
fn slo_realm_config<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm: &str,
) -> Result<&'a RealmConfig, Response> {
    let Some(realm_config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return Err((StatusCode::NOT_FOUND, "realm not found").into_response());
    };
    Ok(realm_config)
}

/// Rejects SLO initiation in a realm where SAML is disabled.
#[allow(clippy::result_large_err)]
fn require_saml_enabled(realm_config: &RealmConfig) -> Result<(), Response> {
    if !realm_config.protocols.saml.enabled {
        return Err((StatusCode::NOT_FOUND, "saml disabled").into_response());
    }
    Ok(())
}

/// Resolves the runtime realm, or the 404 response.
#[allow(clippy::result_large_err)]
fn slo_runtime_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm: &str,
) -> Result<&'a RuntimeRealm, Response> {
    let Some(runtime_realm) = state.realm(realm) else {
        return Err((StatusCode::NOT_FOUND, "realm not found").into_response());
    };
    Ok(runtime_realm)
}

/// Reads the browser session cookie, or the 401 response when it is absent.
#[allow(clippy::result_large_err)]
fn slo_session_cookie_id(
    headers: &HeaderMap,
    runtime_realm: &RuntimeRealm,
) -> Result<String, Response> {
    match extract_cookie(headers, &runtime_realm.browser_session.cookie_name) {
        Some(cookie_session_id) => Ok(cookie_session_id),
        None => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "saml_logout_required",
                "message": "SAML SLO initiation requires an authenticated browser session",
            })),
        )
            .into_response()),
    }
}

/// Checks a requested post logout redirect_uri against the realm's registered clients.
async fn validate_slo_redirect_uri<R: Repository>(
    repo: &R,
    realm: &str,
    redirect_uri: Option<&str>,
) -> Result<(), Response> {
    let Some(redirect_uri) = redirect_uri else {
        return Ok(());
    };
    match repo.list_clients(&realm.to_owned().into()).await {
        Ok(clients)
            if clients.iter().any(|client| {
                client
                    .post_logout_redirect_uris
                    .iter()
                    .any(|registered| registered == redirect_uri)
            }) =>
        {
            Ok(())
        }
        Ok(_) => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_redirect_uri",
                "message": "post logout redirect_uri is not registered",
            })),
        )
            .into_response()),
        Err(err) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "saml_client_lookup_failed",
                "message": err.to_string(),
            })),
        )
            .into_response()),
    }
}

/// Loads an unrevoked, unexpired session belonging to the realm, or the 401/500 response.
async fn slo_session<R: SessionRepository>(
    repo: &R,
    session_id: &str,
    realm: &str,
) -> Result<Session, Response> {
    match repo.get_session(session_id).await {
        Ok(Some(session))
            if session.realm_id == realm
                && !session.revoked
                && session.idle_expires_at > qid_core::util::now_seconds()
                && session.absolute_expires_at > qid_core::util::now_seconds() =>
        {
            Ok(session)
        }
        Ok(_) => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "saml_logout_required",
                "message": "session is invalid or expired",
            })),
        )
            .into_response()),
        Err(err) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "saml_session_lookup_failed",
                "message": err.to_string(),
            })),
        )
            .into_response()),
    }
}

/// Revokes the SLO session, or returns the 500 response on failure.
async fn revoke_slo_session<R: SessionRepository>(
    repo: &R,
    session_id: &str,
    realm: &str,
) -> Result<(), Response> {
    if let Err(err) = revoke_logout_session(repo, session_id, realm).await {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "saml_logout_failed",
                "message": err.to_string(),
            })),
        )
            .into_response());
    }
    Ok(())
}

/// Redirects to the caller's redirect_uri when one was supplied.
fn slo_requested_redirect(redirect_uri: Option<&str>) -> Option<Response> {
    redirect_uri.map(|redirect_uri| Redirect::to(redirect_uri).into_response())
}

/// Redirects to the first service provider SLO URL, when one is configured.
fn slo_sp_redirect(realm_config: &RealmConfig) -> Option<Response> {
    let slo_sp = realm_config
        .protocols
        .saml
        .service_providers
        .iter()
        .find(|sp| sp.slo_url.is_some());
    if let Some(sp) = slo_sp
        && let Some(slo_url) = &sp.slo_url
    {
        return Some(Redirect::to(slo_url).into_response());
    }
    None
}

/// Reports the completed logout.
fn slo_logged_out_response(session: Session) -> Response {
    Json(serde_json::json!({
        "result": "logged_out",
        "session_id": session.id,
        "user_id": session.user_id,
    }))
    .into_response()
}

async fn artifact_resolve<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let Some(realm_config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return (StatusCode::NOT_FOUND, "realm not found").into_response();
    };
    if !realm_config.protocols.saml.enabled {
        return (StatusCode::NOT_FOUND, "saml disabled").into_response();
    }
    let body_str = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid_utf8",
                    "message": "SOAP request body must be valid UTF-8"
                })),
            )
                .into_response();
        }
    };
    // Destination (when present) must match this external endpoint URL, never Host.
    let expected_destination = format!(
        "{}/saml/{}/artifact",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(&realm)
    );
    let (resolve, sp) = match crate::artifact::authenticate_artifact_resolve(
        body_str,
        &realm_config.protocols.saml.service_providers,
        &expected_destination,
    ) {
        Ok(request) => request,
        Err(_) => {
            // Never reflect unverified IDs or return stored data on auth failure.
            return (
                StatusCode::UNAUTHORIZED,
                [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
                artifact_error_soap(
                    "",
                    &realm_config.issuer,
                    "SAML ArtifactResolve request denied".into(),
                ),
            )
                .into_response();
        }
    };
    let saml_response = match crate::artifact::resolve_artifact(
        &resolve.artifact,
        &realm,
        &sp.entity_id,
        &realm_config.issuer,
    ) {
        Ok(response) => response,
        Err(e) => {
            let error_xml = artifact_error_soap(&resolve.id, &realm_config.issuer, e.to_string());
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
                error_xml,
            )
                .into_response();
        }
    };
    let soap =
        crate::artifact::build_artifact_response(&resolve.id, &realm_config.issuer, &saml_response);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
        soap,
    )
        .into_response()
}

async fn attribute_query<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    use crate::attribute_query::{
        attribute_query_error_soap, authenticate_attribute_query, build_attribute_query_response,
    };
    let Some(config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return (StatusCode::NOT_FOUND, "realm not found").into_response();
    };
    if !config.protocols.saml.enabled {
        return (StatusCode::NOT_FOUND, "saml disabled").into_response();
    }
    // Errors are deliberately constant: no parser/storage detail or request
    // values (including IDs and subjects) are reflected on failure.
    let error = |http_status, code: &str, message| {
        (
            http_status,
            [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
            attribute_query_error_soap(
                "unknown",
                &config.issuer,
                &format!("urn:oasis:names:tc:SAML:2.0:status:{code}"),
                message,
            ),
        )
            .into_response()
    };
    let denied = || error(StatusCode::FORBIDDEN, "RequestDenied", "request denied");
    let authenticated = std::str::from_utf8(&body).ok().and_then(|xml| {
        authenticate_attribute_query(xml, &config.protocols.saml.service_providers).ok()
    });
    let Some((query, sp)) = authenticated else {
        return denied();
    };
    let realm_id = qid_core::tenant::RealmId(realm.clone());
    // Preserve lookup normalization while returning the exact verified NameID.
    let subject_lookup = query.name_id.trim();
    let user = if query.name_id_format.as_deref() == Some(PERSISTENT_NAME_ID_FORMAT) {
        // A persistent value cannot name a user by itself. Only the reverse
        // binding written at SSO can, and every check below fails closed with
        // the same constant denial: no value, realm, SP or subject is reflected.
        let Some(secret) = config.pairwise_subject_secret.as_ref().filter(|secret| {
            secret.as_bytes().len() >= qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES
        }) else {
            return denied();
        };
        let lookup_key = persistent_lookup_key(&realm, &sp.entity_id, subject_lookup);
        let now = qid_core::util::now_seconds();
        let binding = match state
            .repo
            .get_saml_persistent_name_id(&realm_id, &sp.entity_id, &lookup_key, now)
            .await
        {
            Ok(Some(binding)) => binding,
            _ => return denied(),
        };
        let fingerprint = pairwise_secret_fingerprint(secret);
        if !qid_core::util::constant_time_eq(binding.name_id.as_bytes(), subject_lookup.as_bytes())
            || !qid_core::util::constant_time_eq(
                binding.pairwise_secret_fingerprint.as_bytes(),
                fingerprint.as_bytes(),
            )
            || binding.realm_id != realm
            || binding.sp_entity_id != sp.entity_id
            || binding.expires_at <= now
        {
            return denied();
        }
        let session = match state.repo.get_session(&binding.session_id).await {
            Ok(Some(session)) => session,
            _ => return denied(),
        };
        if session.realm_id != realm
            || session.user_id != binding.user_id
            || !session.is_active(now)
        {
            return denied();
        }
        match state
            .repo
            .get_user_by_id_in_realm(&realm_id, &binding.user_id)
            .await
        {
            Ok(Some(user)) if user.realm_id == realm => Ok(Some(user)),
            _ => return denied(),
        }
    } else if query.name_id_format.as_deref() == Some(EMAIL_NAME_ID_FORMAT) {
        state
            .repo
            .get_user_by_email(&realm_id, subject_lookup)
            .await
    } else {
        state
            .repo
            .get_user_by_id_in_realm(&realm_id, subject_lookup)
            .await
    };
    let user = match user {
        Ok(Some(user)) => user,
        Ok(None) => return error(StatusCode::OK, "UnknownPrincipal", "user not found"),
        Err(_) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Responder",
                "query failed",
            );
        }
    };
    // Preserve AttributeQuery's existing release policy (empty means all of
    // its supported attributes); this does not change SSO release semantics.
    let allowed = |name: &str| {
        sp.attribute_release_policy.is_empty()
            || sp.attribute_release_policy.iter().any(|item| item == name)
    };
    let mut attributes_xml = String::new();
    for (name, value) in [
        ("email", user.email.as_deref()),
        ("displayName", user.display_name.as_deref()),
    ] {
        if let Some(value) = value
            && allowed(name)
        {
            attributes_xml.push_str(&format!(
                r#"<saml:Attribute Name="{}"><saml:AttributeValue>{}</saml:AttributeValue></saml:Attribute>"#,
                crate::xml::xml_escape(name), crate::xml::xml_escape(value)));
        }
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
        build_attribute_query_response(
            &query.id,
            &config.issuer,
            &query.name_id,
            query.name_id_format.as_deref(),
            &attributes_xml,
        ),
    )
        .into_response()
}

fn artifact_error_soap(in_response_to: &str, issuer: &str, error_message: String) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <samlp:ArtifactResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
        xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
        ID="_{}" Version="2.0"
        IssueInstant="{}"
        InResponseTo="{}">
      <saml:Issuer>{}</saml:Issuer>
      <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Requester"/>
        <samlp:StatusMessage>{}</samlp:StatusMessage>
      </samlp:Status>
    </samlp:ArtifactResponse>
  </soap:Body>
</soap:Envelope>"#,
        ulid::Ulid::new(),
        crate::artifact::iso_now_utc(),
        crate::xml::xml_escape_preserving_whitespace(in_response_to),
        crate::xml::xml_escape_preserving_whitespace(issuer),
        crate::xml::xml_escape_preserving_whitespace(&error_message),
    )
}

#[cfg(test)]
mod tests {
    use qid_core::config::SamlServiceProviderConfig;

    fn sp_with_formats(formats: &[&str]) -> SamlServiceProviderConfig {
        SamlServiceProviderConfig {
            entity_id: "https://sp.example".to_string(),
            acs_url: "https://sp.example/acs".to_string(),
            name_id_formats: formats.iter().map(|format| (*format).to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn metadata_advertises_formats_the_realm_can_issue() {
        let secret =
            qid_core::config::PairwiseSubjectSecret::new("0123456789abcdef0123456789abcdef");
        let persistent_sp = sp_with_formats(&[super::PERSISTENT_NAME_ID_FORMAT]);
        assert_eq!(
            super::metadata_name_id_formats(&[], Some(&secret)),
            vec![super::EMAIL_NAME_ID_FORMAT]
        );
        assert_eq!(
            super::metadata_name_id_formats(
                &[sp_with_formats(&[super::EMAIL_NAME_ID_FORMAT])],
                Some(&secret)
            ),
            vec![super::EMAIL_NAME_ID_FORMAT]
        );
        // Without a usable secret the realm cannot issue a pairwise NameID.
        assert_eq!(
            super::metadata_name_id_formats(std::slice::from_ref(&persistent_sp), None),
            vec![super::EMAIL_NAME_ID_FORMAT]
        );
        let short_secret = qid_core::config::PairwiseSubjectSecret::new("too-short");
        assert_eq!(
            super::metadata_name_id_formats(
                std::slice::from_ref(&persistent_sp),
                Some(&short_secret)
            ),
            vec![super::EMAIL_NAME_ID_FORMAT]
        );
        assert_eq!(
            super::metadata_name_id_formats(&[persistent_sp], Some(&secret)),
            vec![
                super::EMAIL_NAME_ID_FORMAT,
                super::PERSISTENT_NAME_ID_FORMAT
            ]
        );
        assert_eq!(
            super::metadata_name_id_formats(
                &[
                    sp_with_formats(&[super::EMAIL_NAME_ID_FORMAT]),
                    sp_with_formats(&[super::PERSISTENT_NAME_ID_FORMAT]),
                ],
                Some(&secret)
            ),
            vec![
                super::EMAIL_NAME_ID_FORMAT,
                super::PERSISTENT_NAME_ID_FORMAT
            ]
        );
    }

    pub(super) use qid_core::test_helpers::TestSigner;
}

#[cfg(test)]
mod attribute_query_tests;

#[cfg(test)]
mod artifact_tests;

#[cfg(test)]
mod logout_tests;
