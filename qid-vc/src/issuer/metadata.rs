use super::*;

pub(super) fn issuer_metadata<R>(state: &SharedState<R>, request_path: &str) -> Response {
    let mut realms = state.plan.realms.iter().filter(|realm| {
        state.vc_issuer_signers.contains_key(&realm.id)
            && issuer_metadata_path(&realm.issuer).as_deref() == Some(request_path)
    });
    let Some(realm) = realms.next() else {
        return error_response(bad_request("VC issuer metadata path is not configured"));
    };
    if realms.next().is_some() {
        return error_response(bad_request(
            "VC issuer metadata path is ambiguous; configure distinct issuer paths",
        ));
    }
    let base = state.plan.public_base_url.trim_end_matches('/');
    let issuer_alg = state
        .vc_issuer_signers
        .get(&realm.id)
        .map(|signer| signer.algorithm())
        .unwrap_or("unknown");
    let credential_configurations_supported =
        credential_configurations_for_issuer(&state.plan.public_base_url, issuer_alg)
            .into_iter()
            .map(|configuration| (configuration.id.clone(), configuration))
            .collect::<BTreeMap<_, _>>();
    let display_name = if realm.display_name.trim().is_empty() {
        &realm.id
    } else {
        &realm.display_name
    };
    let mut metadata = serde_json::json!({
        "credential_issuer": realm.issuer,
        "credential_endpoint": format!("{base}/vc/v1/credential"),
        "jwks_uri": format!("{base}{}", state.paths.jwks),
        "credential_configurations_supported": credential_configurations_supported,
        "display": [{ "name": display_name }]
    });
    // The Nonce Endpoint is stable per issuer and advertised when the realm
    // can issue either standard format with its current asymmetric signer.
    if credential_configurations_supported
        .contains_key(crate::QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID)
        && let Some(nonce_endpoint) = nonce_endpoint_for_issuer(base, &realm.issuer)
    {
        metadata["nonce_endpoint"] = serde_json::Value::String(nonce_endpoint);
    }
    Json(metadata).into_response()
}

pub(super) fn resolve_nonce_realm<R>(
    state: &SharedState<R>,
    request_path: &str,
) -> QidResult<String> {
    let mut matches = state.plan.realms.iter().filter(|realm| {
        state.vc_issuer_signers.contains_key(&realm.id)
            && nonce_request_path_for_issuer(&realm.issuer).as_deref() == Some(request_path)
            && state
                .vc_issuer_signers
                .get(&realm.id)
                .is_some_and(|signer| is_supported_vc_issuer_signing_alg(signer.algorithm()))
    });
    let Some(realm) = matches.next() else {
        return Err(bad_request("VC nonce endpoint is not configured"));
    };
    if matches.next().is_some() {
        return Err(bad_request(
            "VC nonce endpoint is ambiguous; configure distinct issuer paths",
        ));
    }
    Ok(realm.id.clone())
}

/// OID4VCI Nonce Endpoint for standard credential proof replay protection.
///
/// The OID4VCI 1.0 Nonce Endpoint (§7) mints an unpredictable single-use
/// `c_nonce` scoped to the resolved issuer/realm and returns the bounded
/// `c_nonce_expires_in`. The wallet presents the value as the proof `nonce`;
/// the credential endpoint consumes it atomically exactly once.
pub(crate) async fn credential_nonce<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let realm_id = match resolve_nonce_realm(&state, uri.path()) {
        Ok(realm_id) => realm_id,
        Err(error) => return error_response(error),
    };
    // Admission precedes generation and any shared-cache write, so a denied
    // request allocates nothing. The key is the configured realm alone: no
    // `X-Forwarded-For` or peer address participates.
    let Some(realm) = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
    else {
        return error_response(bad_request("VC nonce endpoint is not configured"));
    };
    if let Err(error) = nonce_limit::enforce(&state, &realm.id, &realm.protocols.vc) {
        return error_response(error);
    }
    let now = qid_core::util::now_seconds();
    match issue_oid4vci_nonce_value(&state, &realm_id, now) {
        Ok(nonce) => (
            StatusCode::OK,
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({
                "c_nonce": nonce,
                "c_nonce_expires_in": OID4VCI_NONCE_TTL_SECONDS
            })),
        )
            .into_response(),
        Err(error) => error_response(error),
    }
}

/// Draft-28 SD-JWT VC Type Metadata document for the `dc+sd-jwt` identity
/// credential. The `vct` is the same deployment-specific URL advertised
/// in issuer metadata and embedded in issued tokens. Served only when the
/// public base is a valid HTTPS URL; otherwise the endpoint hides the type
/// with a sanitized 404 so an `http` base never leaks its URL. Issuance
/// keeps its own `BadRequest` gate via [`crate::ensure_dc_sd_jwt_available`].
pub(crate) async fn dc_sd_jwt_type_metadata_endpoint<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
) -> Response {
    if !qid_core::config::oid4vci_dc_sd_jwt_base_is_https(&state.plan.public_base_url) {
        return error_response(QidError::NotFound {
            resource: "Credential type metadata".to_string(),
        });
    }
    Json(crate::dc_sd_jwt_type_metadata(&state.plan.public_base_url)).into_response()
}

pub(super) fn issuer_metadata_path(issuer: &str) -> Option<String> {
    if issuer.contains('?') || issuer.contains('#') {
        return None;
    }
    let (_, authority_and_path) = issuer.split_once("://")?;
    let path = authority_and_path
        .find('/')
        .map(|path_start| &authority_and_path[path_start..])
        .unwrap_or("");
    Some(format!("/.well-known/openid-credential-issuer{path}"))
}

pub(crate) async fn credential_endpoint<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(request): JsonObject<Value>,
) -> Response {
    let is_dc_sd_jwt = request
        .get("credential_configuration_id")
        .and_then(Value::as_str)
        == Some(crate::QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID)
        || request.get("format").and_then(Value::as_str) == Some("dc+sd-jwt");
    if is_dc_sd_jwt {
        let request = match serde_json::from_value::<DcSdJwtCredentialRequest>(request) {
            Ok(request) => request,
            Err(error) => {
                return error_response(bad_request(format!(
                    "Invalid dc+sd-jwt credential request: {error}"
                )));
            }
        };
        return match issue_dc_sd_jwt_from_bearer(&state, &headers, request).await {
            Ok(credential) => (
                StatusCode::OK,
                [(axum::http::header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({ "credentials": [{ "credential": credential }] })),
            )
                .into_response(),
            Err(error) => error_response(error),
        };
    }
    let is_standard = request.get("proofs").is_some()
        || request.get("format").and_then(Value::as_str) == Some("jwt_vc_json")
        || request
            .get("credential_configuration_id")
            .and_then(Value::as_str)
            == Some(crate::QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID);
    if is_standard {
        let request = match serde_json::from_value::<JwtVcJsonCredentialRequest>(request) {
            Ok(request) => request,
            Err(error) => {
                return error_response(bad_request(format!(
                    "Invalid jwt_vc_json credential request: {error}"
                )));
            }
        };
        return match issue_jwt_vc_json_from_bearer(&state, &headers, request).await {
            Ok(credential) => (
                StatusCode::OK,
                [(axum::http::header::CACHE_CONTROL, "no-store")],
                Json(serde_json::json!({ "credentials": [{ "credential": credential }] })),
            )
                .into_response(),
            Err(error) => error_response(error),
        };
    }
    let request = match serde_json::from_value::<CredentialRequest>(request) {
        Ok(request) => request,
        Err(error) => {
            return error_response(bad_request(format!(
                "Invalid private credential request: {error}"
            )));
        }
    };
    match issue_credential_from_bearer(&state, &headers, request).await {
        Ok(response) => (
            StatusCode::OK,
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(response),
        )
            .into_response(),
        Err(error) => error_response(error),
    }
}
