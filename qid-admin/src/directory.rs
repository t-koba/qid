use super::AdminPermission as Perm;
use super::*;
use qid_core::oauth::{RedirectUriError, is_supported_grant_type, validate_redirect_uri};
use qid_core::web::JsonObject;

pub(crate) async fn list_realms<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_read!(state, &headers, Perm::RealmAdmin, None);
    match state.repo.list_realms().await {
        Ok(realms) => {
            let items: Vec<serde_json::Value> = realms
                .into_iter()
                .map(|(id, issuer)| serde_json::json!({ "id": id, "issuer": issuer }))
                .collect();
            (StatusCode::OK, Json(serde_json::json!(items))).into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

#[derive(Deserialize)]
pub(crate) struct CreateRealmRequest {
    id: String,
    issuer: String,
    display_name: Option<String>,
}

pub(crate) async fn create_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<CreateRealmRequest>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::RealmAdmin, None);
    let realm_id = RealmId(req.id.clone());
    match state
        .repo
        .create_realm(
            &TenantId::from(_admin.tenant_id.clone()),
            &realm_id,
            &req.issuer,
            req.display_name.as_deref(),
        )
        .await
    {
        Ok(()) => {
            if let Err(e) = append_admin_audit(
                &state,
                &headers,
                &_admin,
                &_elevation,
                Some(req.id.clone()),
                "realm.create",
                "realm",
                &req.id,
                serde_json::json!({ "issuer": req.issuer, "display_name": req.display_name }),
            )
            .await
            {
                return qid_http::error_response(e);
            }
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "id": req.id, "issuer": req.issuer })),
            )
                .into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

pub(crate) async fn get_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_read!(state, &headers, Perm::RealmAdmin, Some(&realm));
    match state.repo.get_realm_issuer(&RealmId(realm.clone())).await {
        Ok(Some(issuer)) => {
            let display_name = state
                .config
                .realms
                .iter()
                .find(|r| r.id == realm)
                .and_then(|r| r.display_name.clone());
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "id": realm,
                    "issuer": issuer,
                    "display_name": display_name,
                })),
            )
                .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "realm not found" })),
        )
            .into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

pub(crate) async fn delete_realm<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::RealmAdmin, Some(&realm));
    audit_no_content(
        state
            .repo
            .delete_realm(&RealmId(realm.clone()), &_admin.tenant_id.clone().into())
            .await,
        &state,
        &headers,
        &_admin,
        &_elevation,
        Some(realm.clone()),
        "realm.delete",
        "realm",
        &realm,
        serde_json::json!({}),
    )
    .await
}

// ── User handlers ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(crate) struct DirectoryListQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

fn directory_page(query: &DirectoryListQuery) -> (usize, usize) {
    (
        query.offset.unwrap_or(0),
        query.limit.unwrap_or(100).min(500),
    )
}

pub(crate) async fn list_users<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
    Query(query): Query<DirectoryListQuery>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_read!(state, &headers, Perm::DirectoryAdmin, Some(&realm));
    let (offset, limit) = directory_page(&query);
    match state
        .repo
        .list_users_page(&RealmId(realm), offset, limit)
        .await
    {
        Ok(users) => {
            let items: Vec<serde_json::Value> = users
                .into_iter()
                .map(|u| {
                    serde_json::json!({
                        "id": u.id,
                        "realm_id": u.realm_id,
                        "email": u.email,
                        "email_verified": u.email_verified,
                        "display_name": u.display_name,
                    })
                })
                .collect();
            (StatusCode::OK, Json(serde_json::json!(items))).into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

#[derive(Deserialize)]
pub(crate) struct CreateUserRequest {
    id: Option<String>,
    email: String,
    display_name: Option<String>,
}

pub(crate) async fn create_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<CreateUserRequest>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::DirectoryAdmin, Some(&realm));
    let user_id = req.id.unwrap_or_else(|| Ulid::new().to_string());
    let user = User {
        id: user_id.clone(),
        realm_id: realm.clone(),
        email: Some(req.email),
        email_verified: false,
        display_name: req.display_name,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    match state.repo.create_user(&user).await {
        Ok(()) => {
            if let Err(e) = append_admin_audit(
                &state,
                &headers,
                &_admin,
                &_elevation,
                Some(realm.clone()),
                "user.create",
                "user",
                &user_id,
                serde_json::json!({ "email": user.email, "display_name": user.display_name }),
            )
            .await
            {
                return qid_http::error_response(e);
            }
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "id": user_id,
                    "realm_id": realm,
                    "email": user.email,
                    "email_verified": false,
                    "display_name": user.display_name,
                })),
            )
                .into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

pub(crate) async fn get_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path((realm, user_id)): Path<(String, String)>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_read!(state, &headers, Perm::DirectoryAdmin, Some(&realm));
    match state.repo.get_user_by_id(&user_id).await {
        Ok(Some(u)) => {
            if u.realm_id != realm {
                return qid_http::error_response(QidError::NotFound {
                    resource: format!("user {user_id}"),
                });
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "id": u.id,
                    "realm_id": u.realm_id,
                    "email": u.email,
                    "email_verified": u.email_verified,
                    "display_name": u.display_name,
                })),
            )
                .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "user not found" })),
        )
            .into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

#[derive(Deserialize)]
pub(crate) struct UpdateUserRequest {
    email: Option<String>,
    display_name: Option<String>,
    email_verified: Option<bool>,
}

pub(crate) async fn update_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path((realm, user_id)): Path<(String, String)>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<UpdateUserRequest>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::DirectoryAdmin, Some(&realm));
    let existing = match state.repo.get_user_by_id(&user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "user not found" })),
            )
                .into_response();
        }
        Err(e) => return qid_http::error_response(e),
    };
    if existing.realm_id != realm {
        return qid_http::error_response(QidError::NotFound {
            resource: format!("user {user_id}"),
        });
    }

    let email_changed = req.email.is_some();
    let display_name_changed = req.display_name.is_some();
    let email_verified_changed = req.email_verified.is_some();
    let updated = User {
        id: user_id.clone(),
        realm_id: existing.realm_id.clone(),
        email: req.email.or(existing.email),
        email_verified: req.email_verified.unwrap_or(existing.email_verified),
        display_name: req.display_name.or(existing.display_name),
        failed_login_attempts: existing.failed_login_attempts,
        locked_until: existing.locked_until,
        org: existing.org,
    };
    let target_realm = realm.clone();

    match state.repo.update_user(&updated, Some(&realm)).await {
        Ok(()) => {
            if let Err(e) = append_admin_audit(
                &state,
                &headers,
                &_admin,
                &_elevation,
                Some(target_realm),
                "user.update",
                "user",
                &user_id,
                serde_json::json!({
                    "email_changed": email_changed,
                    "display_name_changed": display_name_changed,
                    "email_verified_changed": email_verified_changed,
                }),
            )
            .await
            {
                return qid_http::error_response(e);
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "id": updated.id,
                    "realm_id": updated.realm_id,
                    "email": updated.email,
                    "email_verified": updated.email_verified,
                    "display_name": updated.display_name,
                })),
            )
                .into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PutAttestation {
    trust_framework: String,
    expires_at_epoch_seconds: u64,
    claims: std::collections::BTreeMap<String, String>,
}

pub(crate) async fn put_attestation<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(target): Path<(String, String)>,
    body: Result<JsonObject<PutAttestation>, QidError>,
) -> impl IntoResponse {
    // Typed deserialization diagnostics can contain submitted values.
    let Ok(JsonObject(request)) = body else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    mutate_attestation(state, headers, target, Some(request)).await
}

pub(crate) async fn revoke_attestation<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(target): Path<(String, String)>,
) -> impl IntoResponse {
    mutate_attestation(state, headers, target, None).await
}

async fn mutate_attestation<R: Repository>(
    state: Arc<SharedState<R>>,
    headers: HeaderMap,
    (realm, user_id): (String, String),
    request: Option<PutAttestation>,
) -> axum::response::Response {
    let (admin, elevation) = admin_mutation!(state, &headers, Perm::DirectoryAdmin, Some(&realm));
    let Some(config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let ciam = &config.protocols.ciam;
    let policy = &ciam.attestation;
    // Elevation binds subject to the live source session's user, not the admin ID.
    if admin.subject == user_id
        || !policy.trusted_admin_ids.contains(&admin.id)
        || request.as_ref().is_some_and(|req| {
            !ciam.identity_proofing
                || !policy.allowed_frameworks.contains(&req.trust_framework)
                || req
                    .claims
                    .keys()
                    .any(|name| !policy.allowed_claims.contains(name))
        })
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    match state.repo.get_user_by_id(&user_id).await {
        Ok(Some(user)) if user.realm_id == realm => (),
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(error) => return qid_http::error_response(error),
    }
    let action = if request.is_some() {
        "ciam.attestation.put"
    } else {
        "ciam.attestation.revoke"
    };
    let audit = match admin_audit_event(
        &state,
        &headers,
        &admin,
        &elevation,
        Some(realm.clone()),
        action,
        "user",
        &user_id,
        serde_json::json!({}),
    ) {
        Ok(event) => event,
        Err(error) => return qid_http::error_response(error),
    };
    let result = if let Some(req) = request {
        let snapshot = qid_core::identity_assurance::Attestation {
            realm_id: realm,
            user_id,
            trust_framework: req.trust_framework,
            verified_at_epoch_seconds: audit.created_at,
            expires_at_epoch_seconds: req.expires_at_epoch_seconds,
            claims: req.claims,
        };
        state
            .repo
            .put_ciam_attestation(&snapshot, audit.created_at, &audit)
            .await
    } else {
        state
            .repo
            .revoke_ciam_attestation(&RealmId(realm), &user_id, &audit)
            .await
    };
    match result {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(error) => {
            StatusCode::from_u16(error.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
    .into_response()
}

pub(crate) async fn delete_user<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path((realm, user_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::DirectoryAdmin, Some(&realm));
    let existing = match state.repo.get_user_by_id(&user_id).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "user not found" })),
            )
                .into_response();
        }
        Err(error) => return qid_http::error_response(error),
    };
    if existing.realm_id != realm {
        return qid_http::error_response(QidError::NotFound {
            resource: format!("user {user_id}"),
        });
    }
    audit_no_content(
        state.repo.delete_user(&user_id, Some(&realm)).await,
        &state,
        &headers,
        &_admin,
        &_elevation,
        Some(realm),
        "user.delete",
        "user",
        &user_id,
        serde_json::json!({}),
    )
    .await
}

// ── Client handlers ───────────────────────────────────────────────────────────

pub(crate) async fn list_clients<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(realm): Path<String>,
    Query(query): Query<DirectoryListQuery>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_read!(state, &headers, Perm::TenantAdmin, Some(&realm));
    let (offset, limit) = directory_page(&query);
    match state
        .repo
        .list_clients_page(&RealmId(realm), offset, limit)
        .await
    {
        Ok(clients) => {
            let items: Vec<serde_json::Value> = clients
                .into_iter()
                .map(|c| {
                    serde_json::json!({
                        "id": c.id,
                        "realm_id": c.realm_id,
                        "client_id": c.client_id,
                        "client_type": c.client_type,
                        "redirect_uris": c.redirect_uris,
                        "grant_types": c.grant_types,
                    })
                })
                .collect();
            (StatusCode::OK, Json(serde_json::json!(items))).into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

fn validate_client_grant_types(
    realm: &str,
    client_id: &str,
    grant_types: &[String],
) -> QidResult<()> {
    if let Some(grant) = grant_types
        .iter()
        .find(|grant| !is_supported_grant_type(grant))
    {
        return Err(QidError::BadRequest {
            message: format!(
                "realm {realm} client {client_id} has unsupported grant_type: {grant}"
            ),
        });
    }
    Ok(())
}

fn validate_client_redirect_uris(
    realm: &str,
    client_id: &str,
    redirect_uris: &[String],
) -> QidResult<()> {
    for uri in redirect_uris {
        let reason = match validate_redirect_uri(uri) {
            Ok(()) => continue,
            Err(RedirectUriError::Wildcard) => "must not contain wildcards".to_string(),
            Err(RedirectUriError::Fragment) => "must not contain a fragment".to_string(),
            Err(RedirectUriError::InsecureScheme) => {
                "must use https except loopback http".to_string()
            }
            Err(RedirectUriError::InvalidUrl(detail)) => format!("is not valid: {detail}"),
        };
        return Err(QidError::BadRequest {
            message: format!("realm {realm} client {client_id} redirect_uri {uri} {reason}"),
        });
    }
    Ok(())
}

#[derive(Deserialize)]
pub(crate) struct CreateClientRequest {
    client_id: String,
    client_type: ClientType,
    client_secret: Option<String>,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
}

pub(crate) async fn create_client<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<CreateClientRequest>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::AppAdmin, Some(&realm));
    if let Err(e) = validate_client_grant_types(&realm, &req.client_id, &req.grant_types) {
        return qid_http::error_response(e);
    }
    if let Err(e) = validate_client_redirect_uris(&realm, &req.client_id, &req.redirect_uris) {
        return qid_http::error_response(e);
    }
    let token_endpoint_auth_method = match req.client_type {
        ClientType::Public => "none".to_string(),
        ClientType::Confidential => qid_core::models::default_token_endpoint_auth_method(),
    };
    let client_secret_hash = match req.client_type {
        ClientType::Public => {
            if req.client_secret.is_some() {
                return qid_http::error_response(QidError::BadRequest {
                    message: "public clients must not declare client_secret".to_string(),
                });
            }
            None
        }
        ClientType::Confidential => {
            let Some(secret) = req.client_secret.as_deref() else {
                return qid_http::error_response(QidError::BadRequest {
                    message: "confidential clients require client_secret".to_string(),
                });
            };
            Some(qid_core::util::client_secret_hash(secret))
        }
    };
    let client = Client {
        id: Ulid::new().to_string(),
        realm_id: realm.clone(),
        client_id: req.client_id,
        client_type: req.client_type,
        token_endpoint_auth_method,
        client_secret_hash,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: req.redirect_uris,
        grant_types: req.grant_types,
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    };
    match state.repo.create_client(&client).await {
        Ok(()) => {
            if let Err(e) = append_admin_audit(
                &state,
                &headers,
                &_admin,
                &_elevation,
                Some(realm),
                "client.create",
                "client",
                &client.client_id,
                serde_json::json!({
                    "client_type": client.client_type,
                    "redirect_uris": client.redirect_uris,
                    "grant_types": client.grant_types,
                }),
            )
            .await
            {
                return qid_http::error_response(e);
            }
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "id": client.id,
                    "realm_id": client.realm_id,
                    "client_id": client.client_id,
                    "client_type": client.client_type,
                    "redirect_uris": client.redirect_uris,
                    "grant_types": client.grant_types,
                })),
            )
                .into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

pub(crate) async fn delete_client<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path((realm, client_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::AppAdmin, Some(&realm));
    let client = match state
        .repo
        .get_client_by_client_id(&RealmId(realm.clone()), &client_id)
        .await
    {
        Ok(Some(c)) => c,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "client not found" })),
            )
                .into_response();
        }
        Err(e) => return qid_http::error_response(e),
    };
    audit_no_content(
        state
            .repo
            .delete_client(&RealmId::from(realm.clone()), &client.id)
            .await,
        &state,
        &headers,
        &_admin,
        &_elevation,
        Some(realm),
        "client.delete",
        "client",
        &client_id,
        serde_json::json!({ "client_internal_id": client.id }),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_client_grant_validation_accepts_extension_grant() {
        let grants = vec!["urn:ietf:params:oauth:grant-type:jwt-bearer".to_string()];
        assert!(validate_client_grant_types("corp", "worker", &grants).is_ok());
    }

    #[test]
    fn admin_client_grant_validation_rejects_typo() {
        let grants = vec!["authorization_codee".to_string()];
        let err = validate_client_grant_types("corp", "worker", &grants).unwrap_err();
        assert!(matches!(err, QidError::BadRequest { .. }));
        assert!(
            err.message().contains(
                "realm corp client worker has unsupported grant_type: authorization_codee"
            ),
            "{}",
            err.message()
        );
    }
}
