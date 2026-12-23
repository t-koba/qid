#![cfg(test)]

use axum::{
    Router,
    body::Body,
    http::{HeaderValue, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use qid_core::{
    config::{DirectoryProviderConfig, DirectoryWebhookConfig},
    models::{Admin, AdminElevation, Session, User},
    state::SharedState,
    test_helpers,
    util::now_seconds,
};
use qid_storage::{AnyRepository, SqlRepository, prelude::*};
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};
use tower::ServiceExt;

static SQLITE_SCHEMA: tokio::sync::OnceCell<Vec<u8>> = tokio::sync::OnceCell::const_new();

async fn sqlite_schema_bytes() -> &'static [u8] {
    SQLITE_SCHEMA
        .get_or_init(|| async {
            let dir = std::env::temp_dir().join(format!("qid-hr-schema-{}", ulid::Ulid::new()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("schema.db");
            let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
                .await
                .unwrap();
            repo.migrate().await.unwrap();
            repo.close().await;
            for suffix in ["-wal", "-shm", "-journal"] {
                let sidecar = PathBuf::from(format!("{}{}", path.display(), suffix));
                assert!(
                    !sidecar.exists(),
                    "schema template sidecar remains: {sidecar:?}"
                );
            }
            let bytes = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            remove_fixture_dir(dir, true).await;
            bytes
        })
        .await
}

async fn remove_fixture_dir(dir: PathBuf, sql: bool) {
    for attempt in 0..40 {
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => return,
            Err(_) if cfg!(windows) && attempt < 39 => {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            Err(error) => panic!(
                "failed to remove fixture directory {dir:?} (sql={sql}) after {attempt} retries: {error}"
            ),
        }
    }
}

fn record(key: &str, event: &str) -> Value {
    json!({"external_id":key,"user_name":key,"event":event})
}

fn body(sequence: u64, records: Vec<Value>) -> String {
    json!({"sequence":sequence,"records":records}).to_string()
}

struct Fixture {
    app: Router,
    state: Arc<SharedState<AnyRepository>>,
    session: String,
    dir: PathBuf,
}
impl Fixture {
    async fn new(sql: bool, configure: impl FnOnce(&mut qid_core::config::QidConfig)) -> Self {
        let dir = std::env::temp_dir().join(format!("qid-hr-route-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store");
        let url = if sql {
            format!("sqlite:{}", path.display())
        } else {
            path.to_str().unwrap().into()
        };
        let repo = Arc::new(if sql {
            std::fs::write(&path, sqlite_schema_bytes().await).unwrap();
            AnyRepository::Sql(SqlRepository::connect(&url).await.unwrap())
        } else {
            AnyRepository::connect(&url).await.unwrap()
        });
        repo.create_realm(
            &"tenant".into(),
            &"test".into(),
            "https://id.example.com/test",
            None,
        )
        .await
        .unwrap();
        let mut config = test_helpers::test_config();
        let realm = &mut config.realms[0];
        realm.tenant_id = Some("tenant".into());
        realm.protocols.directory.enabled = true;
        realm.protocols.directory.providers = vec![DirectoryProviderConfig {
            id: "hr".into(),
            provider_type: "webhook".into(),
            enabled: true,
            connection: Default::default(),
            sync: Default::default(),
            attribute_mapping: Default::default(),
            webhook: Some(DirectoryWebhookConfig {
                max_request_bytes: 2048,
                max_records: 2,
            }),
        }];
        configure(&mut config);
        let state = Arc::new(
            SharedState::new(
                config,
                repo,
                Arc::new(qid_core::jwt::NoSigningKey),
                json!({}),
            )
            .unwrap(),
        );
        let now = now_seconds();
        state
            .repo
            .upsert_admin(&Admin {
                id: "admin".into(),
                tenant_id: "tenant".into(),
                subject: "admin".into(),
                roles: vec!["directory.admin".into()],
                created_at: now,
            })
            .await
            .unwrap();
        seed_source_session(&state.repo, "test", "admin", "source").await;
        let elevation = AdminElevation {
            id: "elevated".into(),
            tenant_id: "tenant".into(),
            admin_id: "admin".into(),
            source_session_id: Some("source".into()),
            acr: Some("phr".into()),
            amr: vec!["webauthn".into()],
            elevation_expires_at: now + 300,
            created_at: now,
        };
        state.repo.store_admin_elevation(&elevation).await.unwrap();
        let app = qid_directory::directory_routes().with_state(state.clone());
        Self {
            app,
            state,
            session: elevation.id,
            dir,
        }
    }
    async fn call(
        &self,
        uri: &str,
        body: impl Into<Body>,
        session: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut request = Request::post(uri).header("content-type", "application/json");
        if let Some(session) = session {
            request = request.header("x-qid-admin-session-id", session);
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(body.into()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }
    async fn post(&self, body: &str) -> (StatusCode, Value) {
        self.call(
            "/directory/v1/providers/hr/hr?realm=test",
            body.to_owned(),
            Some(&self.session),
        )
        .await
    }
    async fn post_with_content_types(
        &self,
        body: &str,
        content_types: impl IntoIterator<Item = HeaderValue>,
    ) -> (StatusCode, Value) {
        let mut request = Request::post("/directory/v1/providers/hr/hr?realm=test")
            .header("x-qid-admin-session-id", &self.session);
        for value in content_types {
            request = request.header(header::CONTENT_TYPE, value);
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(body.to_owned()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }
    async fn post_as(&self, body: &str, content_type: &str) -> (StatusCode, Value) {
        self.post_with_content_types(body, [HeaderValue::from_str(content_type).unwrap()])
            .await
    }
    async fn assert_empty(&self) {
        assert!(
            self.state
                .repo
                .list_scim_users(&"test".into())
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            self.state
                .repo
                .get_hr_receipt("test", "hr")
                .await
                .unwrap()
                .is_none()
        );
    }
    async fn close(self) {
        let Self {
            app,
            state,
            session: _,
            dir,
        } = self;
        drop(app);
        let repo = state.repo.clone();
        drop(state);
        let repo = Arc::try_unwrap(repo).unwrap_or_else(|_| panic!("repository reference leaked"));
        let sql = matches!(&repo, AnyRepository::Sql(_));
        match repo {
            AnyRepository::Sql(r) => r.close().await,
            AnyRepository::File(r) => drop(r),
        }
        remove_fixture_dir(dir, sql).await;
    }
}

/// Windows cleanup has intermittently returned OS error 32; the cause is
/// unknown. Retry for a bounded time, then report the directory and backend so
/// a persistent lock still fails the test.
async fn seed_source_session(repo: &AnyRepository, realm: &str, subject: &str, id: &str) {
    let now = qid_core::util::now_seconds();
    repo.create_user(&User {
        id: subject.into(),
        realm_id: realm.into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.create_session(&Session {
        id: id.into(),
        realm_id: realm.into(),
        user_id: subject.into(),
        auth_time: now,
        acr: Some("phr".into()),
        amr: vec!["webauthn".into()],
        idle_expires_at: now + 600,
        absolute_expires_at: now + 600,
        revoked: false,
        created_at: now,
        cnf: None,
    })
    .await
    .unwrap();
}

mod authorization;
mod effects;
mod preflight;
mod source_sessions;
