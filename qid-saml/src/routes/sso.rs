use super::*;

pub(super) async fn sso<R: Repository>(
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
pub(super) fn load_sso_signing_key(config: &SamlProtocolConfig) -> Result<Vec<u8>, Response> {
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
