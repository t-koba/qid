#![cfg(test)]

#[path = "../support/webauthn_login.rs"]
mod webauthn_login;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
};
use qid_admin::admin_routes;
use qid_core::{
    config::QidConfig,
    models::{Admin, AdminApproval, PasswordCredential, Session, User},
    state::SharedState,
    test_helpers::test_config,
    util::now_seconds,
};
use qid_crypto::{ARGON2ID_ALGORITHM, Argon2idParams, LocalSigner, hash_password_with_params};
use qid_storage::{AnyRepository, prelude::*};
use serde_json::{Value, json};
#[path = "../support/sqlite_fixture.rs"]
#[allow(dead_code)]
mod sqlite_fixture;
use sqlite_fixture::{SqliteTestFixture, TestDatabase};
use sqlx::{Connection, SqliteConnection};
use std::sync::Arc;
use tower::ServiceExt;

const SOURCE: &str = "opaque-browser-cookie-never-audit";
const EXCHANGE: &str = "/admin/api/v1/test/elevation";
const MUTATION: &str = "/admin/api/v1/test/sessions/target/revoke";

static DATABASES: SqliteTestFixture = SqliteTestFixture::new("admin_elevation");

enum FixtureDirectory {
    Sqlite(TestDatabase),
    File(tempfile::TempDir),
}

struct Fixture {
    state: Arc<SharedState<AnyRepository>>,
    directory: FixtureDirectory,
    location: String,
    source: Session,
    admin: Admin,
}

impl Fixture {
    async fn new(sqlite: bool, config: QidConfig, binding: Option<&str>) -> Self {
        let (directory, path, location, mut repo) = if sqlite {
            let db = DATABASES.repository().await;
            let path = db.dir().join("test.db");
            let location = format!("sqlite:{}", path.display());
            let repo = AnyRepository::Sql(db.repo().clone());
            (FixtureDirectory::Sqlite(db), path, location, repo)
        } else {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("repo.json");
            let location = path.to_str().unwrap().to_owned();
            let repo = AnyRepository::connect(&location).await.unwrap();
            (FixtureDirectory::File(dir), path, location, repo)
        };
        for realm in ["test", "other", "unconfigured"] {
            repo.create_realm(
                &"tenant".into(),
                &realm.into(),
                &format!("https://example.com/{realm}"),
                None,
            )
            .await
            .unwrap();
        }
        for (id, realm) in [
            ("operator", "test"),
            ("ordinary", "test"),
            ("foreign", "other"),
        ] {
            repo.create_user(&User {
                id: id.into(),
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
        }
        let now = now_seconds();
        let admin = Admin {
            id: "admin".into(),
            tenant_id: "tenant".into(),
            subject: "operator".into(),
            roles: vec!["security.admin".into()],
            created_at: now,
        };
        repo.upsert_admin(&admin).await.unwrap();
        let source = Session {
            id: SOURCE.into(),
            realm_id: "test".into(),
            user_id: "operator".into(),
            auth_time: now - 86400,
            acr: Some("phr".into()),
            amr: vec!["pwd".into(), "webauthn".into()],
            idle_expires_at: now + 3600,
            absolute_expires_at: now + 7200,
            revoked: false,
            created_at: now - 86400,
            cnf: None,
        };
        repo.create_session(&source).await.unwrap();
        let mut target = source.clone();
        target.id = "target".into();
        repo.create_session(&target).await.unwrap();
        // Model missing/stale stored bindings without cascading away the source.
        if binding != Some("tenant") {
            if sqlite {
                let mut conn = SqliteConnection::connect(&location).await.unwrap();
                sqlx::query("PRAGMA foreign_keys = OFF")
                    .execute(&mut conn)
                    .await
                    .unwrap();
                if let Some(tenant) = binding {
                    sqlx::query("UPDATE realms SET tenant_id = ? WHERE id = 'test'")
                        .bind(tenant)
                        .execute(&mut conn)
                        .await
                        .unwrap();
                } else {
                    sqlx::query("DELETE FROM realms WHERE id = 'test'")
                        .execute(&mut conn)
                        .await
                        .unwrap();
                }
                conn.close().await.unwrap();
            } else {
                repo.flush().await.unwrap();
                drop(repo);
                let mut data: Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                if let Some(tenant) = binding {
                    data["store"]["realm_tenants"]["test"] = json!(tenant);
                } else {
                    data["store"]["realm_tenants"]
                        .as_object_mut()
                        .unwrap()
                        .remove("test");
                }
                std::fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();
                repo = AnyRepository::connect(&location).await.unwrap();
            }
        }
        let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
        let state = Arc::new(SharedState::new(config, Arc::new(repo), signer, json!({})).unwrap());
        Self {
            state,
            directory,
            location,
            source,
            admin,
        }
    }

    fn cookie(&self, id: &str) -> String {
        format!(
            "{}={id}",
            self.state
                .require_realm("test")
                .unwrap()
                .browser_session
                .cookie_name
        )
    }

    async fn request(
        &self,
        path: &str,
        cookie: Option<&str>,
        elevation: Option<&str>,
        reason: bool,
        approval: Option<&str>,
    ) -> Response {
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            // None of these caller claims may establish assurance or identity.
            .header("x-qid-admin-acr", "phr")
            .header("x-qid-admin-amr", "webauthn")
            .header("x-qid-admin-roles", "breakglass");
        if let Some(value) = cookie {
            request = request.header("cookie", value);
        }
        if let Some(value) = elevation {
            request = request.header("x-qid-admin-session-id", value);
        }
        if reason {
            request = request.header("x-qid-admin-reason", " ticket-42 ");
        }
        if let Some(value) = approval {
            request = request.header("x-qid-admin-approval-id", value);
        }
        let claims = json!({
            "user_id": "operator", "roles": ["breakglass"], "acr": "phr",
            "amr": ["webauthn"], "session_id": SOURCE, "auth_time": now_seconds(),
        });
        let request = request.body(Body::from(claims.to_string())).unwrap();
        admin_routes(&self.state.paths)
            .with_state(self.state.clone())
            .oneshot(request)
            .await
            .unwrap()
    }

    async fn exchange(&self, id: &str) -> Response {
        self.request(EXCHANGE, Some(&self.cookie(id)), None, true, None)
            .await
    }

    async fn elevation_count(&self) -> usize {
        match &*self.state.repo {
            AnyRepository::Sql(_) => {
                let mut conn = SqliteConnection::connect(&self.location).await.unwrap();
                let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admin_elevations")
                    .fetch_one(&mut conn)
                    .await
                    .unwrap();
                conn.close().await.unwrap();
                count as usize
            }
            AnyRepository::File(_) => {
                self.state.repo.flush().await.unwrap();
                let data: Value =
                    serde_json::from_slice(&std::fs::read(&self.location).unwrap()).unwrap();
                data["store"]["admin_elevations"].as_object().unwrap().len()
            }
        }
    }

    async fn close(self) {
        let repo = self.state.repo.clone();
        drop(self.state);
        let Ok(repo) = Arc::try_unwrap(repo) else {
            panic!("repository still referenced")
        };
        drop(repo);
        match self.directory {
            FixtureDirectory::Sqlite(db) => db.close().await,
            FixtureDirectory::File(dir) => dir.close().unwrap(),
        }
    }
}

async fn body(response: Response) -> Value {
    serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 16384)
            .await
            .unwrap(),
    )
    .unwrap()
}

fn no_store(response: &Response) {
    assert_eq!(response.headers()["cache-control"], "no-store");
}

mod exchange;
mod failure;
mod webauthn;
