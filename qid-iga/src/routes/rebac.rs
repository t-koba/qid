use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use qid_core::web::JsonObject;
use qid_core::{
    models::{
        CheckRequest, CheckResponse, ExpandRequest, ExpandResponse, ReadRequest, ReadResponse,
        RelationshipTuple, TupleDeleteRequest, TupleWriteRequest,
    },
    state::SharedState,
};
use qid_storage::prelude::*;
use std::sync::Arc;

use crate::rebac;

use super::require_admin_session;

pub fn rebac_routes<R: Repository>() -> Router<Arc<SharedState<R>>> {
    Router::new()
        .route("/iga/v1/rebac/check", post(check_handler::<R>))
        .route("/iga/v1/rebac/expand", post(expand_handler::<R>))
        .route("/iga/v1/rebac/tuples", post(write_tuples_handler::<R>))
        .route(
            "/iga/v1/rebac/tuples/delete",
            post(delete_tuples_handler::<R>),
        )
        .route("/iga/v1/rebac/tuples/read", post(read_tuples_handler::<R>))
}

async fn check_handler<
    R: AdminRepository + SessionRepository + UserRepository + RealmRepository + RebacRepository,
>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<CheckRequest>,
) -> impl IntoResponse {
    let admin = match require_admin_session(&headers, &state).await {
        Ok(admin) => admin,
        Err(e) => return e,
    };
    let namespace = scoped_namespace(&admin.tenant_id, &req.namespace);
    let subject_namespace = scoped_namespace(&admin.tenant_id, &req.subject.namespace);
    let allowed = match rebac::check(
        &*state.repo,
        &namespace,
        &req.object_id,
        &req.relation,
        &subject_namespace,
        &req.subject.subject_id,
    )
    .await
    {
        Ok(allowed) => allowed,
        Err(error) => return rebac_error_response(error),
    };
    Json(CheckResponse { allowed }).into_response()
}

async fn expand_handler<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<ExpandRequest>,
) -> impl IntoResponse {
    let admin = match require_admin_session(&headers, &state).await {
        Ok(admin) => admin,
        Err(e) => return e,
    };
    let namespace = scoped_namespace(&admin.tenant_id, &req.namespace);
    let tree = match rebac::expand(
        &*state.repo,
        &namespace,
        &req.object_id,
        &req.relation,
        state.config.iga.rebac.expand_max_response_bytes.get(),
        state.config.iga.rebac.expand_max_tuples.get(),
    )
    .await
    {
        Ok(tree) => tree,
        Err(rebac::ExpandError::Repository(error)) => return rebac_error_response(error),
        Err(rebac::ExpandError::TooManyTuples { limit_tuples }) => {
            let body = serde_json::json!({
                "error": "expand_too_many_tuples",
                "limit_tuples": limit_tuples,
            });
            return (StatusCode::PAYLOAD_TOO_LARGE, Json(body)).into_response();
        }
        Err(rebac::ExpandError::ResponseTooLarge { limit_bytes }) => {
            let body = serde_json::json!({
                "error": "expand_response_too_large",
                "limit_bytes": limit_bytes,
            });
            return (StatusCode::PAYLOAD_TOO_LARGE, Json(body)).into_response();
        }
    };
    Json(ExpandResponse { tree }).into_response()
}

async fn write_tuples_handler<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<TupleWriteRequest>,
) -> impl IntoResponse {
    let admin = match require_admin_session(&headers, &state).await {
        Ok(admin) => admin,
        Err(e) => return e,
    };
    let tuples = scoped_tuples(&admin.tenant_id, req.tuples);
    if let Err(error) = rebac::write_tuples(&*state.repo, &tuples).await {
        return rebac_error_response(error);
    }
    Json(serde_json::json!({"status": "created"})).into_response()
}

async fn delete_tuples_handler<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<TupleDeleteRequest>,
) -> impl IntoResponse {
    let admin = match require_admin_session(&headers, &state).await {
        Ok(admin) => admin,
        Err(e) => return e,
    };
    let tuples = scoped_tuples(&admin.tenant_id, req.tuples);
    if let Err(error) = rebac::delete_tuples(&*state.repo, &tuples).await {
        return rebac_error_response(error);
    }
    Json(serde_json::json!({"status": "deleted"})).into_response()
}

fn rebac_error_response(error: qid_core::error::QidError) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({
            "error": "rebac_storage_error",
            "message": error.to_string(),
        })),
    )
        .into_response()
}

async fn read_tuples_handler<
    R: AdminRepository + SessionRepository + UserRepository + RealmRepository + RebacRepository,
>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<ReadRequest>,
) -> impl IntoResponse {
    let admin = match require_admin_session(&headers, &state).await {
        Ok(admin) => admin,
        Err(e) => return e,
    };
    let relation = if req.relation.is_empty() {
        None
    } else {
        Some(req.relation.as_str())
    };
    let namespace = scoped_namespace(&admin.tenant_id, &req.namespace);
    let tuples = match state
        .repo
        .list_relationship_tuples(&namespace, &req.object_id, relation)
        .await
    {
        Ok(tuples) => tuples,
        Err(error) => return rebac_error_response(error),
    };
    Json(ReadResponse {
        tuples: unscoped_tuples(&admin.tenant_id, tuples),
    })
    .into_response()
}

fn scoped_namespace(tenant_id: &str, namespace: &str) -> String {
    format!("{tenant_id}::{namespace}")
}

fn unscoped_namespace<'a>(tenant_id: &str, namespace: &'a str) -> &'a str {
    let prefix = format!("{tenant_id}::");
    namespace.strip_prefix(&prefix).unwrap_or(namespace)
}

fn scoped_tuples(tenant_id: &str, tuples: Vec<RelationshipTuple>) -> Vec<RelationshipTuple> {
    tuples
        .into_iter()
        .map(|mut tuple| {
            tuple.namespace = scoped_namespace(tenant_id, &tuple.namespace);
            tuple.subject_namespace = scoped_namespace(tenant_id, &tuple.subject_namespace);
            tuple
        })
        .collect()
}

fn unscoped_tuples(tenant_id: &str, tuples: Vec<RelationshipTuple>) -> Vec<RelationshipTuple> {
    tuples
        .into_iter()
        .map(|mut tuple| {
            tuple.namespace = unscoped_namespace(tenant_id, &tuple.namespace).to_string();
            tuple.subject_namespace =
                unscoped_namespace(tenant_id, &tuple.subject_namespace).to_string();
            tuple
        })
        .collect()
}

#[cfg(test)]
mod read_and_check_tests {
    use super::{check_handler, read_tuples_handler};
    use async_trait::async_trait;
    use axum::{
        Router,
        body::Body,
        http::{Method, Request, StatusCode},
        routing::post,
    };
    use http_body_util::BodyExt;
    use qid_core::tenant::{RealmId, TenantId};
    use qid_core::{
        error::{QidError, QidResult},
        models::{
            Admin, AdminApproval, AdminElevation, PasswordCredential, RelationshipTuple, Session,
            User,
        },
        state::SharedState,
    };
    use qid_storage::prelude::*;
    use std::sync::Arc;
    use tower::ServiceExt;

    enum ReadMode {
        Empty,
        Fail,
    }

    struct FakeReadRepo {
        admin: Admin,
        elevation: AdminElevation,
        source: Session,
        user: User,
        mode: ReadMode,
    }

    #[async_trait]
    impl AdminRepository for FakeReadRepo {
        async fn get_admin(&self, _tenant_id: &str, _subject: &str) -> QidResult<Option<Admin>> {
            Ok(None)
        }

        async fn get_admin_by_id(&self, id: &str) -> QidResult<Option<Admin>> {
            if id == self.admin.id {
                Ok(Some(self.admin.clone()))
            } else {
                Ok(None)
            }
        }

        async fn upsert_admin(&self, _admin: &Admin) -> QidResult<()> {
            Ok(())
        }

        async fn get_admin_elevation(&self, id: &str) -> QidResult<Option<AdminElevation>> {
            if id == self.elevation.id {
                Ok(Some(self.elevation.clone()))
            } else {
                Ok(None)
            }
        }

        async fn store_admin_elevation(&self, _elevation: &AdminElevation) -> QidResult<()> {
            Ok(())
        }

        async fn cleanup_expired_admin_elevations(&self, _now: u64, _limit: u32) -> QidResult<u64> {
            Ok(0)
        }

        async fn get_admin_approval(&self, id: &str) -> QidResult<Option<AdminApproval>> {
            let _ = id;
            Ok(None)
        }

        async fn store_admin_approval(&self, _approval: &AdminApproval) -> QidResult<()> {
            Ok(())
        }

        async fn consume_admin_approval_if_unconsumed(&self, id: &str) -> QidResult<bool> {
            let _ = id;
            Ok(false)
        }
    }

    #[async_trait]
    impl SessionRepository for FakeReadRepo {
        async fn get_session(&self, id: &str) -> QidResult<Option<Session>> {
            Ok((id == self.source.id).then(|| self.source.clone()))
        }
        async fn create_session(&self, _: &Session) -> QidResult<()> {
            unreachable!()
        }
        async fn update_session_idle_expiry(
            &self,
            _: &str,
            _: u64,
            _: Option<&str>,
        ) -> QidResult<bool> {
            unreachable!()
        }
        async fn revoke_session(&self, _: &str, _: Option<&str>) -> QidResult<bool> {
            unreachable!()
        }

        async fn list_sessions(
            &self,
            realm_id: &str,
            user_id: Option<&str>,
        ) -> QidResult<Vec<Session>> {
            Ok(
                if self.source.realm_id == realm_id
                    && user_id.is_none_or(|user| self.source.user_id == user)
                {
                    vec![self.source.clone()]
                } else {
                    Vec::new()
                },
            )
        }
    }

    #[async_trait]
    impl UserRepository for FakeReadRepo {
        async fn get_user_by_id(&self, id: &str) -> QidResult<Option<User>> {
            Ok((id == self.user.id).then(|| self.user.clone()))
        }
        async fn create_user(&self, _: &User) -> QidResult<()> {
            unreachable!()
        }
        async fn get_user_by_id_in_realm(&self, _: &RealmId, _: &str) -> QidResult<Option<User>> {
            unreachable!()
        }
        async fn get_user_by_email(&self, _: &RealmId, _: &str) -> QidResult<Option<User>> {
            unreachable!()
        }
        async fn list_user_ids_after(
            &self,
            _: &RealmId,
            _: Option<&str>,
            _: usize,
        ) -> QidResult<Vec<String>> {
            unreachable!()
        }
        async fn list_user_emails_after(
            &self,
            _: &RealmId,
            _: Option<&str>,
            _: usize,
        ) -> QidResult<Vec<String>> {
            unreachable!()
        }
        async fn list_users_page(&self, _: &RealmId, _: usize, _: usize) -> QidResult<Vec<User>> {
            unreachable!()
        }
        async fn delete_user(&self, _: &str, _: Option<&str>) -> QidResult<()> {
            unreachable!()
        }
        async fn update_user(&self, _: &User, _: Option<&str>) -> QidResult<()> {
            unreachable!()
        }
        async fn store_password_credential(&self, _: &PasswordCredential) -> QidResult<()> {
            unreachable!()
        }
        async fn update_password_credential_in_realm(
            &self,
            _: &PasswordCredential,
            _: &str,
        ) -> QidResult<()> {
            unreachable!()
        }
        async fn get_password_credential(&self, _: &str) -> QidResult<Option<PasswordCredential>> {
            unreachable!()
        }
    }

    #[async_trait]
    impl RealmRepository for FakeReadRepo {
        async fn get_realm_tenant(&self, id: &RealmId) -> QidResult<Option<String>> {
            Ok((id.as_str() == self.source.realm_id).then(|| self.admin.tenant_id.clone()))
        }
        async fn create_realm(
            &self,
            _: &TenantId,
            _: &RealmId,
            _: &str,
            _: Option<&str>,
        ) -> QidResult<()> {
            unreachable!()
        }
        async fn get_realm_issuer(&self, _: &RealmId) -> QidResult<Option<String>> {
            unreachable!()
        }
        async fn list_realms(&self) -> QidResult<Vec<(String, String)>> {
            unreachable!()
        }
        async fn delete_realm(&self, _: &RealmId, _: &TenantId) -> QidResult<()> {
            unreachable!()
        }
    }

    #[async_trait]
    impl RebacRepository for FakeReadRepo {
        async fn create_relationship_tuple(&self, _tuple: &RelationshipTuple) -> QidResult<()> {
            Ok(())
        }

        async fn delete_relationship_tuple(&self, _tuple: &RelationshipTuple) -> QidResult<()> {
            Ok(())
        }

        async fn list_relationship_tuples_bounded(
            &self,
            _namespace: &str,
            _object_id: &str,
            _relation: Option<&str>,
            _limit: usize,
        ) -> QidResult<Vec<RelationshipTuple>> {
            match self.mode {
                ReadMode::Empty => Ok(Vec::new()),
                ReadMode::Fail => Err(QidError::Storage {
                    message: "tuple read failed".to_string(),
                }),
            }
        }

        async fn list_relationship_tuples_by_subject(
            &self,
            _namespace: &str,
            _object_id: &str,
            _relation: &str,
            _subject_namespace: &str,
            _subject_id: &str,
            _subject_relation: Option<&str>,
        ) -> QidResult<Vec<RelationshipTuple>> {
            Ok(Vec::new())
        }
    }

    fn test_app(mode: ReadMode) -> (Router, String) {
        let now = qid_core::util::now_seconds();
        let admin = Admin {
            id: "admin-1".to_string(),
            tenant_id: "test-tenant".to_string(),
            subject: "test-admin".to_string(),
            roles: vec!["security.admin".to_string()],
            created_at: now,
        };
        let elevation = AdminElevation {
            id: "session-1".to_string(),
            tenant_id: "test-tenant".to_string(),
            admin_id: admin.id.clone(),
            source_session_id: Some("source".into()),
            acr: Some("phr".to_string()),
            amr: vec!["webauthn".to_string()],
            elevation_expires_at: now + 300,
            created_at: now,
        };
        let session_id = elevation.id.clone();
        let source = Session {
            id: "source".into(),
            realm_id: "test".into(),
            user_id: admin.subject.clone(),
            auth_time: now,
            acr: Some("phr".into()),
            amr: vec!["webauthn".into()],
            idle_expires_at: now + 600,
            absolute_expires_at: now + 600,
            revoked: false,
            created_at: now,
            cnf: None,
        };
        let user = User {
            id: admin.subject.clone(),
            realm_id: "test".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        };
        let repo = Arc::new(FakeReadRepo {
            admin,
            elevation,
            source,
            user,
            mode,
        });
        let config = qid_core::test_helpers::test_config();
        let signer = Arc::new(qid_crypto::LocalSigner::from_secret("test", b"test-secret"));
        let state =
            Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap());
        let app = Router::new()
            .route(
                "/iga/v1/rebac/tuples/read",
                post(read_tuples_handler::<FakeReadRepo>),
            )
            .route("/iga/v1/rebac/check", post(check_handler::<FakeReadRepo>))
            .with_state(state);
        (app, session_id)
    }

    async fn post_read(app: Router, session_id: &str) -> (StatusCode, serde_json::Value) {
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/iga/v1/rebac/tuples/read")
                    .header("Content-Type", "application/json")
                    .header("x-qid-admin-session-id", session_id)
                    .body(Body::from(
                        r#"{"namespace":"document","object_id":"doc-1","relation":""}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (status, body)
    }

    #[tokio::test]
    async fn read_returns_storage_error_when_repository_fails() {
        let (app, session_id) = test_app(ReadMode::Fail);
        let (status, body) = post_read(app, &session_id).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["error"], "rebac_storage_error");
    }

    #[tokio::test]
    async fn read_returns_empty_list_on_successful_empty_read() {
        let (app, session_id) = test_app(ReadMode::Empty);
        let (status, body) = post_read(app, &session_id).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["tuples"], serde_json::json!([]));
    }

    async fn post_check(app: Router, session_id: &str) -> (StatusCode, serde_json::Value) {
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/iga/v1/rebac/check")
                    .header("Content-Type", "application/json")
                    .header("x-qid-admin-session-id", session_id)
                    .body(Body::from(
                        r#"{"namespace":"document","object_id":"doc-1","relation":"viewer","subject":{"namespace":"user","subject_id":"alice"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (status, body)
    }

    #[tokio::test]
    async fn check_returns_storage_error_when_tuple_read_fails() {
        let (app, session_id) = test_app(ReadMode::Fail);
        let (status, body) = post_check(app, &session_id).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["error"], "rebac_storage_error");
    }

    #[tokio::test]
    async fn check_returns_denied_on_successful_negative_check() {
        let (app, session_id) = test_app(ReadMode::Empty);
        let (status, body) = post_check(app, &session_id).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["allowed"], serde_json::json!(false));
    }
}
