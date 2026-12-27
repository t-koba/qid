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
        Admin, AdminApproval, AdminElevation, PasswordCredential, RelationshipTuple, Session, User,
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
        _: &str,
        _: u64,
        _: u64,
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
    async fn count_users(&self, _: &RealmId) -> QidResult<u64> {
        unreachable!()
    }
    async fn delete_user(&self, _: &str, _: Option<&str>) -> QidResult<()> {
        unreachable!()
    }
    async fn update_user(
        &self,
        _: &str,
        _: &str,
        _: qid_storage::UserPatch,
    ) -> QidResult<(User, User)> {
        unreachable!()
    }
    async fn store_password_credential(&self, _: &PasswordCredential) -> QidResult<()> {
        unreachable!()
    }
    async fn finish_password_login(
        &self,
        _: qid_storage::PasswordAttempt,
    ) -> QidResult<Option<User>> {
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
    let state = Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap());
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
