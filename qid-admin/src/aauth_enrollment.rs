//! Admin-managed AAuth agent enrollment lifecycle.
//!
//! Fresh deployments onboard agents through these endpoints; no database edits
//! are needed. Reads require `security.admin`, mutations require
//! `security.admin` via the shared `admin_read!`/`admin_mutation!` gates
//! (session elevation bound to the path realm tenant, step-up assurance,
//! optional reason/approval per `AdminSecurityConfig`), exactly like the
//! session and token-family handlers in `identity.rs`. Audit uses
//! `admin_audit_event` with the storage-required actions
//! `aauth.agent_enrollment.put` / `aauth.agent_enrollment.revoke`
//! (target type `user`, target id = bound user) so the write and its audit
//! commit atomically in storage.
use super::AdminPermission as Perm;
use super::*;
use qid_core::aauth::AgentEnrollment;
use qid_core::tenant::RealmId;
use qid_core::web::JsonObject;

const DEFAULT_ENROLLMENT_TTL_SECONDS: u64 = 365 * 24 * 60 * 60;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateAauthEnrollmentRequest {
    issuer: String,
    agent_id: String,
    user_id: String,
    public_jwk: serde_json::Value,
    expires_at: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListAauthEnrollmentsQuery {
    issuer: Option<String>,
    user_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RevokeAauthEnrollmentRequest {
    issuer: String,
}

#[derive(Debug, Serialize)]
struct AauthEnrollmentView {
    realm: String,
    issuer: String,
    agent_id: String,
    user_id: String,
    thumbprint: Option<String>,
    created_at: u64,
    expires_at: u64,
    revoked_at: Option<u64>,
    revoked: bool,
}

fn enrollment_view(enrollment: &AgentEnrollment) -> AauthEnrollmentView {
    AauthEnrollmentView {
        realm: enrollment.realm_id.clone(),
        issuer: enrollment.person_server_issuer.clone(),
        agent_id: enrollment.agent_id.clone(),
        user_id: enrollment.user_id.clone(),
        thumbprint: qid_core::aauth::jwk_thumbprint(&enrollment.public_key_jwk),
        created_at: enrollment.created_at_epoch_seconds,
        expires_at: enrollment.expires_at_epoch_seconds,
        revoked_at: enrollment.revoked_at_epoch_seconds,
        revoked: enrollment.revoked_at_epoch_seconds.is_some(),
    }
}

pub(crate) async fn create_aauth_enrollment_handler<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<CreateAauthEnrollmentRequest>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::SecurityAdmin, Some(&realm));
    match state.repo.get_user_by_id(&req.user_id).await {
        Ok(Some(user)) if user.realm_id == realm => (),
        Ok(_) => {
            return qid_http::error_response(QidError::NotFound {
                resource: format!("user {}", req.user_id),
            });
        }
        Err(e) => return qid_http::error_response(e),
    }
    // Admin-surface authenticatability gate on top of core validation:
    // `AgentEnrollment::validate` (enforced again inside storage) keeps its
    // legacy semantics and still accepts synthetic JWKs elsewhere; here the
    // verifier-grade `validate_aauth_agent_public_jwk` additionally rejects
    // every key shape that could never authenticate (RSA/other `kty`, other
    // curves, wrong lengths, off-curve points, private members, `alg`
    // mismatch). It reuses the verifier's exact key-parsing constructors
    // and the shared RFC 7638 thumbprint, without forking either formula.
    if qid_crypto::jwk::validate_aauth_agent_public_jwk(&req.public_jwk).is_err() {
        return qid_http::error_response(QidError::BadRequest {
            message: "invalid aauth agent enrollment public key".to_string(),
        });
    }
    let audit = match admin_audit_event(
        &state,
        &headers,
        &_admin,
        &_elevation,
        Some(realm.clone()),
        "aauth.agent_enrollment.put",
        "user",
        &req.user_id,
        serde_json::json!({
            "issuer": req.issuer,
            "agent_id": req.agent_id,
        }),
    ) {
        Ok(event) => event,
        Err(e) => return qid_http::error_response(e),
    };
    let expires_at = req.expires_at.unwrap_or_else(|| {
        audit
            .created_at
            .saturating_add(DEFAULT_ENROLLMENT_TTL_SECONDS)
    });
    let enrollment = AgentEnrollment {
        realm_id: realm.clone(),
        person_server_issuer: req.issuer,
        agent_id: req.agent_id,
        user_id: req.user_id,
        public_key_jwk: req.public_jwk,
        created_at_epoch_seconds: audit.created_at,
        expires_at_epoch_seconds: expires_at,
        revoked_at_epoch_seconds: None,
    };
    // Issuer shape is enforced by `AgentEnrollment::validate` inside storage
    // (`normalize_person_server_origin`: https, lowercase host, no
    // port/path); no separate realm-config check is applied.
    match state
        .repo
        .put_aauth_agent_enrollment(&enrollment, &audit)
        .await
    {
        Ok(()) => (StatusCode::CREATED, Json(enrollment_view(&enrollment))).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

pub(crate) async fn list_aauth_enrollments_handler<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Query(query): Query<ListAauthEnrollmentsQuery>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_read!(state, &headers, Perm::SecurityAdmin, Some(&realm));
    let Some(issuer) = query.issuer.filter(|issuer| !issuer.trim().is_empty()) else {
        return qid_http::error_response(QidError::BadRequest {
            message: "issuer query parameter is required".to_string(),
        });
    };
    let realm_id = RealmId(realm);
    if let Some(user_id) = query.user_id {
        qid_http::list_handler!(
            state
                .repo
                .list_aauth_agent_enrollments(&realm_id, &issuer, &user_id),
            |enrollment| enrollment_view(&enrollment)
        )
    } else {
        qid_http::list_handler!(
            state
                .repo
                .list_aauth_agent_enrollments_by_issuer(&realm_id, &issuer),
            |enrollment| enrollment_view(&enrollment)
        )
    }
}

pub(crate) async fn revoke_aauth_enrollment_handler<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path((realm, agent_id)): Path<(String, String)>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<RevokeAauthEnrollmentRequest>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::SecurityAdmin, Some(&realm));
    let existing = match state
        .repo
        .aauth_agent_enrollment(&RealmId(realm.clone()), &req.issuer, &agent_id)
        .await
    {
        Ok(Some(enrollment)) => enrollment,
        Ok(None) => {
            return qid_http::error_response(QidError::NotFound {
                resource: format!("aauth enrollment {agent_id}"),
            });
        }
        Err(e) => return qid_http::error_response(e),
    };
    let audit = match admin_audit_event(
        &state,
        &headers,
        &_admin,
        &_elevation,
        Some(realm.clone()),
        "aauth.agent_enrollment.revoke",
        "user",
        &existing.user_id,
        serde_json::json!({
            "issuer": req.issuer,
            "agent_id": existing.agent_id,
        }),
    ) {
        Ok(event) => event,
        Err(e) => return qid_http::error_response(e),
    };
    match state
        .repo
        .revoke_aauth_agent_enrollment(
            &RealmId(realm),
            &req.issuer,
            &agent_id,
            audit.created_at,
            &audit,
        )
        .await
    {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => qid_http::error_response(QidError::NotFound {
            resource: format!("aauth enrollment {agent_id}"),
        }),
        Err(e) => qid_http::error_response(e),
    }
}
